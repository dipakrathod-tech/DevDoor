"""Client-side multiplexed stream manager with window backpressure."""

from __future__ import annotations

import asyncio
import contextlib
import struct
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field

import aiohttp

from devdoor.core.events import BodyTapBuffer, TrafficEventBus
from devdoor.core.protocol import (
    INITIAL_STREAM_WINDOW,
    MAX_FRAME_PAYLOAD,
    WINDOW_UPDATE_THRESHOLD,
    BinaryFrame,
    FrameType,
    ProtocolError,
    StreamOpenRequest,
    StreamOpenResponse,
    WsOpcode,
    WsOpenOk,
    decode_stream_open,
    decode_window_update,
    encode_frame,
    encode_rst,
    encode_stream_open_response,
    encode_window_update,
    encode_ws_open_ok,
)
from devdoor.core.router import RouteMatch, Router
from devdoor.proxy.forwarder import (
    Forwarder,
    build_downstream_headers,
    build_upstream_headers,
)

SendBytesFn = Callable[[bytes], Awaitable[None]]


class StreamWindow:
    """Sliding byte-credit flow control window for a single multiplexed stream."""

    def __init__(self, initial_credits: int = INITIAL_STREAM_WINDOW) -> None:
        self._credits = initial_credits
        self._closed = False
        self._event = asyncio.Event()
        if self._credits > 0:
            self._event.set()

    def replenish(self, delta: int) -> None:
        """Add ``delta`` bytes of send credit and wake waiting senders."""
        if delta <= 0 or self._closed:
            return
        self._credits += delta
        self._event.set()

    def close(self) -> None:
        """Close the window and unblock any waiting writers."""
        self._closed = True
        self._event.set()

    async def consume(self, requested: int) -> int:
        """Wait for send credit and reserve up to ``requested`` bytes."""
        while self._credits <= 0 and not self._closed:
            self._event.clear()
            if self._credits <= 0 and not self._closed:
                await self._event.wait()
        if self._closed or requested <= 0:
            return 0
        granted = min(requested, self._credits)
        self._credits -= granted
        if self._credits <= 0:
            self._event.clear()
        return granted


def _new_inbound_queue() -> asyncio.Queue[BinaryFrame | None]:
    return asyncio.Queue()


@dataclass(slots=True)
class StreamContext:
    """Active per-stream queues, flow-control state, and background task handle."""

    stream_id: int
    kind: str
    inbound_queue: asyncio.Queue[BinaryFrame | None] = field(default_factory=_new_inbound_queue)
    send_window: StreamWindow = field(default_factory=StreamWindow)
    unacked_recv: int = 0
    task: asyncio.Task[None] | None = None


def _extract_header(headers: tuple[tuple[str, str], ...], name: str) -> str | None:
    target = name.lower()
    for key, value in headers:
        if key.lower() == target:
            return value
    return None


def _request_has_body(method: str, headers: tuple[tuple[str, str], ...]) -> bool:
    if method.upper() not in {"GET", "HEAD", "OPTIONS", "TRACE"}:
        return True
    if _extract_header(headers, "transfer-encoding") is not None:
        return True
    raw_len = _extract_header(headers, "content-length")
    return raw_len is not None and raw_len.strip().isdigit() and int(raw_len.strip()) > 0


async def _iter_inbound_body(
    ctx: StreamContext,
    tap: BodyTapBuffer,
) -> AsyncIterator[bytes]:
    while True:
        frame = await ctx.inbound_queue.get()
        if frame is None or frame.frame_type == FrameType.END:
            return
        if frame.frame_type == FrameType.DATA and frame.payload:
            tap.write(frame.payload)
            yield frame.payload


class StreamMux:
    """Multiplexes tunneled HTTP/WebSocket streams across ``proxy-core``."""

    def __init__(
        self,
        *,
        send_bytes: SendBytesFn,
        router: Router,
        forwarder: Forwarder,
        event_bus: TrafficEventBus,
        public_domain: str,
        target_domain: str | None = None,
        preserve_host: bool = False,
    ) -> None:
        self._send_bytes = send_bytes
        self._router = router
        self._forwarder = forwarder
        self._event_bus = event_bus
        self._public_domain = public_domain
        self._target_domain = target_domain
        self._preserve_host = preserve_host
        self._send_lock = asyncio.Lock()
        self._streams: dict[int, StreamContext] = {}

    def _match_route(self, incoming_host: str, raw_path: str) -> RouteMatch | None:
        lookup_host = (
            incoming_host
            if self._router.has_domain(incoming_host)
            else (self._target_domain or incoming_host)
        )
        return self._router.match(lookup_host, raw_path)

    @property
    def active_stream_ids(self) -> tuple[int, ...]:
        """Return stream IDs currently running inside the multiplexer."""
        return tuple(self._streams.keys())

    async def _send_frame(self, frame: BinaryFrame) -> None:
        raw = encode_frame(frame)
        async with self._send_lock:
            await self._send_bytes(raw)

    async def close_all(self) -> None:
        """Cancel and await all active stream tasks (called on tunnel disconnect)."""
        contexts = list(self._streams.values())
        self._streams.clear()
        tasks: list[asyncio.Task[None]] = []
        for ctx in contexts:
            ctx.send_window.close()
            ctx.inbound_queue.put_nowait(None)
            if ctx.task is not None and not ctx.task.done():
                ctx.task.cancel()
                tasks.append(ctx.task)
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def handle_frame(self, frame: BinaryFrame) -> None:
        """Dispatch a decoded inbound frame from ``devdoor-relay``."""
        if frame.frame_type == FrameType.STREAM_OPEN:
            opened = decode_stream_open(frame)
            if not isinstance(opened, StreamOpenRequest):
                raise ProtocolError("Relay sent response metadata on STREAM_OPEN")
            ctx = StreamContext(stream_id=frame.stream_id, kind=opened.kind)
            self._streams[frame.stream_id] = ctx
            ctx.task = asyncio.create_task(self._run_stream_safe(ctx, opened))
            return

        ctx = self._streams.get(frame.stream_id)
        if ctx is None:
            return

        if frame.frame_type == FrameType.WINDOW_UPDATE:
            ctx.send_window.replenish(decode_window_update(frame))
            return

        if frame.frame_type == FrameType.RST:
            ctx.send_window.close()
            ctx.inbound_queue.put_nowait(None)
            if ctx.task is not None and not ctx.task.done():
                ctx.task.cancel()
            self._streams.pop(frame.stream_id, None)
            return

        if frame.frame_type == FrameType.DATA and frame.payload:
            ctx.unacked_recv += len(frame.payload)
            if ctx.unacked_recv >= WINDOW_UPDATE_THRESHOLD:
                credit = ctx.unacked_recv
                ctx.unacked_recv = 0
                await self._send_frame(encode_window_update(frame.stream_id, credit))

        await ctx.inbound_queue.put(frame)

    async def _run_stream_safe(self, ctx: StreamContext, req: StreamOpenRequest) -> None:
        try:
            if req.kind == "ws":
                await self._run_ws_stream(ctx, req)
            else:
                await self._run_http_stream(ctx, req)
        except asyncio.CancelledError:
            raise
        except (aiohttp.ClientError, TimeoutError, OSError, ProtocolError) as exc:
            with contextlib.suppress(aiohttp.ClientError, OSError, ProtocolError):
                await self._send_frame(encode_rst(ctx.stream_id, "stream_error", str(exc)))
        finally:
            ctx.send_window.close()
            self._streams.pop(ctx.stream_id, None)

    async def _send_body_chunked(
        self,
        ctx: StreamContext,
        chunk: bytes,
        tap: BodyTapBuffer,
    ) -> bool:
        tap.write(chunk)
        offset = 0
        while offset < len(chunk):
            window = min(MAX_FRAME_PAYLOAD, len(chunk) - offset)
            granted = await ctx.send_window.consume(window)
            if granted <= 0:
                return False
            piece = chunk[offset : offset + granted]
            offset += granted
            await self._send_frame(
                BinaryFrame(stream_id=ctx.stream_id, frame_type=FrameType.DATA, payload=piece)
            )
        return True

    def _emit_tunnel_exchange(
        self,
        *,
        req: StreamOpenRequest,
        host: str,
        target_port: int,
        status: int,
        started: float,
        resp_headers: tuple[tuple[str, str], ...],
        req_tap: BodyTapBuffer,
        resp_tap: BodyTapBuffer,
        match: RouteMatch | None,
    ) -> None:
        req_preview, req_truncated = req_tap.snapshot()
        resp_preview, resp_truncated = resp_tap.snapshot()
        self._event_bus.emit_exchange(
            source="tunnel",
            host=host,
            method=req.method,
            path=req.raw_path or "/",
            target_port=target_port,
            status=status,
            duration_ms=(time.perf_counter() - started) * 1000.0,
            req_headers=req.headers,
            resp_headers=resp_headers,
            req_body_preview=req_preview,
            resp_body_preview=resp_preview,
            req_body_truncated=req_truncated,
            resp_body_truncated=resp_truncated,
            log_mode=match.log_mode if match is not None else "full",
        )

    async def _send_simple_http_error(
        self,
        ctx: StreamContext,
        req: StreamOpenRequest,
        *,
        host: str,
        target_port: int,
        status: int,
        reason: str,
        body: bytes,
        started: float,
        match: RouteMatch | None,
        extra_headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        headers = (("Content-Type", "text/plain; charset=utf-8"), *extra_headers)
        await self._send_frame(
            encode_stream_open_response(
                ctx.stream_id,
                StreamOpenResponse(status=status, reason=reason, headers=headers),
            )
        )
        tap_in = BodyTapBuffer()
        tap_out = BodyTapBuffer()
        if body:
            await self._send_body_chunked(ctx, body, tap_out)
        await self._send_frame(BinaryFrame(stream_id=ctx.stream_id, frame_type=FrameType.END))
        self._emit_tunnel_exchange(
            req=req,
            host=host,
            target_port=target_port,
            status=status,
            started=started,
            resp_headers=headers,
            req_tap=tap_in,
            resp_tap=tap_out,
            match=match,
        )

    async def _run_http_stream(self, ctx: StreamContext, req: StreamOpenRequest) -> None:
        started = time.perf_counter()
        incoming_host = _extract_header(req.headers, "host") or self._public_domain
        match = self._match_route(incoming_host, req.raw_path)
        if match is None:
            await self._send_simple_http_error(
                ctx,
                req,
                host=incoming_host,
                target_port=0,
                status=404,
                reason="Not Found",
                body=b"No local route matches this host.",
                started=started,
                match=None,
            )
            return

        origin = _extract_header(req.headers, "origin")
        if req.method.upper() == "OPTIONS" and match.cors and origin:
            cors_headers = tuple(
                build_downstream_headers(
                    (),
                    cors_enabled=True,
                    request_origin=origin,
                    request_headers=_extract_header(req.headers, "access-control-request-headers"),
                ).items()
            )
            await self._send_frame(
                encode_stream_open_response(
                    ctx.stream_id,
                    StreamOpenResponse(status=204, reason="No Content", headers=cors_headers),
                )
            )
            await self._send_frame(BinaryFrame(stream_id=ctx.stream_id, frame_type=FrameType.END))
            self._emit_tunnel_exchange(
                req=req,
                host=incoming_host,
                target_port=match.port,
                status=204,
                started=started,
                resp_headers=cors_headers,
                req_tap=BodyTapBuffer(),
                resp_tap=BodyTapBuffer(),
                match=match,
            )
            return

        req_tap = BodyTapBuffer()
        resp_tap = BodyTapBuffer()
        has_body = _request_has_body(req.method, req.headers)
        host_override = None if self._preserve_host else f"localhost:{match.port}"
        upstream_headers = build_upstream_headers(
            req.headers,
            client_ip=req.client_ip or None,
            proto="https",
            original_host=incoming_host,
            host_override=host_override,
            drop_content_length=has_body,
        )
        upstream_url = f"http://127.0.0.1:{match.port}{match.target_path}"
        request_data = _iter_inbound_body(ctx, req_tap) if has_body else None

        try:
            async with self._forwarder.get_session().request(
                req.method,
                upstream_url,
                headers=upstream_headers,
                data=request_data,
                allow_redirects=False,
            ) as upstream_resp:
                resp_headers = tuple(
                    build_downstream_headers(
                        upstream_resp.headers.items(),
                        cors_enabled=match.cors,
                        request_origin=origin,
                        request_headers=_extract_header(
                            req.headers, "access-control-request-headers"
                        ),
                    ).items()
                )
                await self._send_frame(
                    encode_stream_open_response(
                        ctx.stream_id,
                        StreamOpenResponse(
                            status=upstream_resp.status,
                            reason=upstream_resp.reason or "",
                            headers=resp_headers,
                        ),
                    )
                )
                async for chunk in upstream_resp.content.iter_any():
                    if chunk:
                        ok = await self._send_body_chunked(ctx, chunk, resp_tap)
                        if not ok:
                            return
                await self._send_frame(
                    BinaryFrame(stream_id=ctx.stream_id, frame_type=FrameType.END)
                )
                self._emit_tunnel_exchange(
                    req=req,
                    host=incoming_host,
                    target_port=match.port,
                    status=upstream_resp.status,
                    started=started,
                    resp_headers=resp_headers,
                    req_tap=req_tap,
                    resp_tap=resp_tap,
                    match=match,
                )
        except aiohttp.ClientError, TimeoutError, OSError:
            await self._send_simple_http_error(
                ctx,
                req,
                host=incoming_host,
                target_port=match.port,
                status=502,
                reason="Bad Gateway",
                body=f"Upstream 127.0.0.1:{match.port} is unreachable.".encode(),
                started=started,
                match=match,
                extra_headers=(("X-DevDoor-Error", "upstream-down"),),
            )

    async def _run_ws_stream(self, ctx: StreamContext, req: StreamOpenRequest) -> None:
        started = time.perf_counter()
        incoming_host = _extract_header(req.headers, "host") or self._public_domain
        match = self._match_route(incoming_host, req.raw_path)
        if match is None:
            await self._send_frame(encode_rst(ctx.stream_id, "not_found", "Unknown host"))
            return

        host_override = None if self._preserve_host else f"localhost:{match.port}"
        upstream_headers = build_upstream_headers(
            req.headers,
            client_ip=req.client_ip or None,
            proto="https",
            original_host=incoming_host,
            host_override=host_override,
            for_websocket=True,
        )
        raw_proto = _extract_header(req.headers, "sec-websocket-protocol") or ""
        protocols = [item.strip() for item in raw_proto.split(",") if item.strip()]
        ws_url = f"ws://127.0.0.1:{match.port}{match.target_path}"

        try:
            async with self._forwarder.get_session().ws_connect(
                ws_url,
                headers=upstream_headers,
                protocols=protocols,
                autoclose=False,
            ) as upstream_ws:
                ok_headers = (
                    (("Sec-WebSocket-Protocol", upstream_ws.protocol),)
                    if upstream_ws.protocol
                    else ()
                )
                await self._send_frame(
                    encode_ws_open_ok(ctx.stream_id, WsOpenOk(headers=ok_headers))
                )
                self._emit_tunnel_exchange(
                    req=req,
                    host=incoming_host,
                    target_port=match.port,
                    status=101,
                    started=started,
                    resp_headers=ok_headers,
                    req_tap=BodyTapBuffer(),
                    resp_tap=BodyTapBuffer(),
                    match=match,
                )

                async def _relay_to_upstream() -> None:
                    while True:
                        frame = await ctx.inbound_queue.get()
                        if frame is None:
                            return
                        if frame.frame_type != FrameType.WS_FRAME:
                            continue
                        if frame.flags == WsOpcode.TEXT:
                            await upstream_ws.send_str(frame.payload.decode("utf-8"))
                        elif frame.flags == WsOpcode.BINARY:
                            await upstream_ws.send_bytes(frame.payload)
                        elif frame.flags == WsOpcode.CLOSE:
                            code = (
                                struct.unpack("!H", frame.payload[:2])[0]
                                if len(frame.payload) >= 2
                                else aiohttp.WSCloseCode.OK
                            )
                            await upstream_ws.close(code=code)
                            return

                async def _upstream_to_relay() -> None:
                    async for msg in upstream_ws:
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            data = msg.data.encode("utf-8")
                            await self._send_frame(
                                BinaryFrame(
                                    stream_id=ctx.stream_id,
                                    frame_type=FrameType.WS_FRAME,
                                    flags=WsOpcode.TEXT,
                                    payload=data,
                                )
                            )
                        elif msg.type == aiohttp.WSMsgType.BINARY:
                            await self._send_frame(
                                BinaryFrame(
                                    stream_id=ctx.stream_id,
                                    frame_type=FrameType.WS_FRAME,
                                    flags=WsOpcode.BINARY,
                                    payload=bytes(msg.data),
                                )
                            )
                        elif msg.type == aiohttp.WSMsgType.CLOSE:
                            close_code = int(msg.data or aiohttp.WSCloseCode.OK)
                            await self._send_frame(
                                BinaryFrame(
                                    stream_id=ctx.stream_id,
                                    frame_type=FrameType.WS_FRAME,
                                    flags=WsOpcode.CLOSE,
                                    payload=struct.pack("!H", close_code),
                                )
                            )
                            return

                async with asyncio.TaskGroup() as group:
                    group.create_task(_relay_to_upstream())
                    group.create_task(_upstream_to_relay())
        except aiohttp.ClientError, TimeoutError, OSError:
            await self._send_frame(
                encode_rst(ctx.stream_id, "upstream_down", f"Port {match.port} refused WS")
            )
            self._emit_tunnel_exchange(
                req=req,
                host=incoming_host,
                target_port=match.port,
                status=502,
                started=started,
                resp_headers=(("X-DevDoor-Error", "upstream-down"),),
                req_tap=BodyTapBuffer(),
                resp_tap=BodyTapBuffer(),
                match=match,
            )
