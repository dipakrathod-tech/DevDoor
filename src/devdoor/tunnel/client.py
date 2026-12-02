"""Resilient WebSocket tunnel client with heartbeat watchdog and backoff reconnect."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import contextlib
import inspect
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

import aiohttp

from devdoor import __version__
from devdoor.core.events import TrafficEventBus
from devdoor.core.protocol import (
    CLOSE_AUTH_REVOKED,
    CLOSE_PROTOCOL_ERROR,
    CLOSE_TTL_EXPIRED,
    CLOSE_TUNNEL_DROPPED,
    HEADER_SIZE,
    MAX_CONTROL_PAYLOAD,
    FrameType,
    ProtocolError,
    RegistrationRequest,
    RegistrationResponse,
    decode_frame,
    decode_heartbeat,
    decode_registration_response,
    encode_frame,
    encode_heartbeat,
    encode_registration_request,
)
from devdoor.core.router import Router
from devdoor.proxy.forwarder import Forwarder
from devdoor.tunnel.auth_client import relay_ws_url
from devdoor.tunnel.mux import StreamMux

TERMINAL_CLOSE_CODES: frozenset[int] = frozenset(
    {
        CLOSE_TTL_EXPIRED,
        CLOSE_TUNNEL_DROPPED,
        CLOSE_AUTH_REVOKED,
        CLOSE_PROTOCOL_ERROR,
    }
)


class TunnelRejectionError(RuntimeError):
    """Raised when the relay rejects tunnel registration (non-retryable)."""


class TunnelTerminatedError(RuntimeError):
    """Raised when the relay terminates the tunnel with a terminal close code."""

    def __init__(self, close_code: int, message: str = "") -> None:
        self.close_code = close_code
        detail = f": {message}" if message else ""
        super().__init__(f"Tunnel terminated by relay (close code {close_code}{detail})")


@dataclass(frozen=True, slots=True)
class TunnelConfig:
    """Configuration parameters for a persistent tunnel connection."""

    relay_url: str
    token: str
    subdomain: str | None = None
    domain: str | None = None
    password: str | None = None
    ttl_seconds: int | None = None
    target_domain: str | None = None
    preserve_host: bool = False
    heartbeat_interval: float = 20.0
    watchdog_timeout: float = 45.0
    backoff_base: float = 1.0
    backoff_max: float = 30.0
    backoff_jitter: float = 0.2
    allow_insecure: bool = False
    record_secrets: bool = False
    cors_allowed_origins: tuple[str, ...] = ()
    cors_allow_credentials: bool | None = None


MAX_TUNNEL_WS_MSG_BYTES = HEADER_SIZE + MAX_CONTROL_PAYLOAD


def compute_backoff_delay(
    attempt: int,
    *,
    base: float = 1.0,
    max_delay: float = 30.0,
    jitter_ratio: float = 0.0,
) -> float:
    """Compute exponential backoff delay capped at ``max_delay`` seconds."""
    safe_base = max(0.0, base)
    safe_max = max(0.0, max_delay)
    exponent = min(60, max(0, attempt))
    delay = float(min(safe_max, safe_base * (2**exponent)))
    clamped = max(0.0, min(1.0, jitter_ratio))
    if clamped <= 0.0 or delay <= 0.0:
        return delay
    return delay * (1.0 - clamped * (secrets.randbelow(10_001) / 10_000.0))


ConnectedHook = Callable[[RegistrationResponse], Awaitable[None] | None]
ReconnectHook = Callable[[int, float, str], Awaitable[None] | None]


async def _invoke_hook(result: Awaitable[None] | None) -> None:
    if inspect.isawaitable(result):
        await result


class TunnelClient:
    """Maintains an authenticated WebSocket tunnel loop to ``devdoor-relay``."""

    def __init__(
        self,
        *,
        config: TunnelConfig,
        router: Router,
        forwarder: Forwarder,
        event_bus: TrafficEventBus,
        on_connected: ConnectedHook | None = None,
        on_reconnecting: ReconnectHook | None = None,
    ) -> None:
        self._config = config
        self._router = router
        self._forwarder = forwarder
        self._event_bus = event_bus
        self._on_connected = on_connected
        self._on_reconnecting = on_reconnecting
        self._stop_event = asyncio.Event()
        self._active_subdomain = config.subdomain

    def request_stop(self) -> None:
        """Signal the tunnel loop and active streams to shut down gracefully."""
        self._stop_event.set()

    async def _sleep_or_stop(self, seconds: float) -> bool:
        if self._stop_event.is_set():
            return True
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=seconds)
            return True
        except TimeoutError:
            return False

    async def run(self) -> None:
        """Connect, register, multiplex streams, and reconnect until stopped or terminated."""
        ws_url = relay_ws_url(
            self._config.relay_url,
            allow_insecure=self._config.allow_insecure,
        )
        timeout = aiohttp.ClientTimeout(total=None, connect=10.0, sock_connect=10.0, sock_read=None)
        attempt = 0

        async with aiohttp.ClientSession(timeout=timeout) as session:
            while not self._stop_event.is_set():
                disconnect_reason = "disconnected"
                try:
                    async with session.ws_connect(
                        ws_url,
                        headers={"Authorization": f"Bearer {self._config.token}"},
                        autoping=True,
                        autoclose=False,
                        max_msg_size=MAX_TUNNEL_WS_MSG_BYTES + 1,
                    ) as ws:
                        reg = RegistrationRequest(
                            token=self._config.token,
                            subdomain="" if self._config.domain else (self._active_subdomain or ""),
                            domain=self._config.domain or "",
                            password=self._config.password or "",
                            ttl_seconds=self._config.ttl_seconds,
                            client_version=__version__,
                        )
                        await ws.send_str(encode_registration_request(reg))
                        first_msg = await asyncio.wait_for(ws.receive(), timeout=15.0)
                        if first_msg.type in {
                            aiohttp.WSMsgType.CLOSE,
                            aiohttp.WSMsgType.CLOSING,
                            aiohttp.WSMsgType.CLOSED,
                        }:
                            close_code = ws.close_code or 0
                            if close_code in TERMINAL_CLOSE_CODES:
                                raise TunnelTerminatedError(close_code)
                            disconnect_reason = f"closed ({close_code})"
                        elif first_msg.type == aiohttp.WSMsgType.ERROR:
                            exc = (
                                first_msg.data
                                if isinstance(first_msg.data, BaseException)
                                else ws.exception()
                            )
                            disconnect_reason = str(exc) if exc else "WebSocket handshake error"
                        elif first_msg.type != aiohttp.WSMsgType.TEXT:
                            raise ProtocolError("Expected TEXT RegistrationResponse from relay")
                        else:
                            resp = decode_registration_response(first_msg.data)
                            if not resp.ok:
                                raise TunnelRejectionError(
                                    resp.error or "Relay rejected tunnel registration."
                                )
                            if not self._config.domain and resp.subdomain:
                                self._active_subdomain = resp.subdomain

                            attempt = 0
                            if self._on_connected is not None:
                                await _invoke_hook(self._on_connected(resp))

                            public_host = urlsplit(resp.url).netloc or self._config.domain or ""
                            disconnect_reason = await self._serve_session(
                                ws, public_host=public_host
                            )
                except TunnelRejectionError, TunnelTerminatedError, ProtocolError:
                    raise
                except (aiohttp.ClientError, TimeoutError, OSError) as exc:
                    disconnect_reason = str(exc) or exc.__class__.__name__

                if self._stop_event.is_set():
                    return

                delay = compute_backoff_delay(
                    attempt,
                    base=self._config.backoff_base,
                    max_delay=self._config.backoff_max,
                    jitter_ratio=self._config.backoff_jitter,
                )
                attempt += 1
                if self._on_reconnecting is not None:
                    await _invoke_hook(self._on_reconnecting(attempt, delay, disconnect_reason))
                if await self._sleep_or_stop(delay):
                    return

    async def _serve_session(
        self,
        ws: aiohttp.ClientWebSocketResponse,
        *,
        public_host: str,
    ) -> str:
        target_domain = self._config.target_domain or (
            self._router.domains[0] if len(self._router.domains) == 1 else None
        )
        send_lock = asyncio.Lock()

        async def _send_locked(raw: bytes) -> None:
            async with send_lock:
                await ws.send_bytes(raw)

        relay_scheme = urlsplit(self._config.relay_url).scheme.lower()
        upstream_proto = "http" if relay_scheme in {"http", "ws"} else "https"
        mux = StreamMux(
            send_bytes=_send_locked,
            router=self._router,
            forwarder=self._forwarder,
            event_bus=self._event_bus,
            public_domain=public_host,
            target_domain=target_domain,
            preserve_host=self._config.preserve_host,
            upstream_proto=upstream_proto,
            record_secrets=self._config.record_secrets,
            cors_allowed_origins=self._config.cors_allowed_origins,
            cors_allow_credentials=self._config.cors_allow_credentials,
        )
        session_done = asyncio.Event()
        last_seen = time.monotonic()
        terminal_error: TunnelTerminatedError | None = None
        disconnect_reason = "connection dropped"

        async def _reader() -> None:
            nonlocal disconnect_reason, last_seen, terminal_error
            try:
                while not session_done.is_set() and not self._stop_event.is_set():
                    msg = await ws.receive()
                    if msg.type == aiohttp.WSMsgType.BINARY:
                        last_seen = time.monotonic()
                        frame = decode_frame(bytes(msg.data))
                        if frame.frame_type == FrameType.HEARTBEAT:
                            nonce = decode_heartbeat(frame)
                            await _send_locked(encode_frame(encode_heartbeat(nonce, ack=True)))
                        elif frame.frame_type == FrameType.HEARTBEAT_ACK:
                            continue
                        else:
                            await mux.handle_frame(frame)
                    elif msg.type == aiohttp.WSMsgType.TEXT:
                        raise ProtocolError("Unexpected TEXT frame on binary tunnel stream")
                    elif msg.type in {
                        aiohttp.WSMsgType.CLOSE,
                        aiohttp.WSMsgType.CLOSING,
                        aiohttp.WSMsgType.CLOSED,
                    }:
                        raw_code = msg.data if isinstance(msg.data, int) else ws.close_code
                        code = int(raw_code) if raw_code else 0
                        if disconnect_reason == "connection dropped":
                            disconnect_reason = f"closed ({code})"
                        if code in TERMINAL_CLOSE_CODES:
                            terminal_error = TunnelTerminatedError(code)
                        return
                    elif msg.type == aiohttp.WSMsgType.ERROR:
                        raise aiohttp.ClientError("WebSocket transport error")
            finally:
                session_done.set()

        async def _heartbeat() -> None:
            nonlocal disconnect_reason
            while not session_done.is_set() and not self._stop_event.is_set():
                elapsed = time.monotonic() - last_seen
                remaining = self._config.watchdog_timeout - elapsed
                if remaining <= 0:
                    disconnect_reason = "heartbeat watchdog timeout"
                    session_done.set()
                    with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError):
                        await asyncio.wait_for(
                            ws.close(code=aiohttp.WSCloseCode.GOING_AWAY),
                            timeout=2.0,
                        )
                    return
                wait_slice = min(self._config.heartbeat_interval, remaining)
                try:
                    await asyncio.wait_for(session_done.wait(), timeout=wait_slice)
                    return
                except TimeoutError:
                    pass
                if time.monotonic() - last_seen > self._config.watchdog_timeout:
                    disconnect_reason = "heartbeat watchdog timeout"
                    session_done.set()
                    with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError):
                        await asyncio.wait_for(
                            ws.close(code=aiohttp.WSCloseCode.GOING_AWAY),
                            timeout=2.0,
                        )
                    return
                nonce = int(time.time() * 1000)
                with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError):
                    await asyncio.wait_for(
                        _send_locked(encode_frame(encode_heartbeat(nonce))),
                        timeout=min(self._config.heartbeat_interval, self._config.watchdog_timeout),
                    )

        async def _stop_watch() -> None:
            stop_task = asyncio.create_task(self._stop_event.wait())
            done_task = asyncio.create_task(session_done.wait())
            try:
                done, _ = await asyncio.wait(
                    {stop_task, done_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if stop_task in done:
                    session_done.set()
                    with contextlib.suppress(aiohttp.ClientError, OSError):
                        await ws.close(code=aiohttp.WSCloseCode.GOING_AWAY)
            finally:
                for pending in (stop_task, done_task):
                    if not pending.done():
                        pending.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await pending

        try:
            async with asyncio.TaskGroup() as group:
                group.create_task(_reader())
                group.create_task(_heartbeat())
                group.create_task(_stop_watch())
        except* ProtocolError as eg:
            raise eg.exceptions[0] from eg
        except* (aiohttp.ClientError, OSError, TimeoutError) as eg:
            raise eg.exceptions[0] from eg
        finally:
            session_done.set()
            await mux.close_all()

        if terminal_error is not None:
            raise terminal_error
        return disconnect_reason
