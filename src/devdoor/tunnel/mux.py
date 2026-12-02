"""Client-side multiplexed stream manager with window backpressure."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import contextlib
import struct
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field

import aiohttp

from devdoor.core.config import format_host_port
from devdoor.core.events import BodyTapBuffer, TrafficEventBus, prepare_exchange_capture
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

DEFAULT_MAX_CONCURRENT_STREAMS = 128
DEFAULT_MAX_INBOUND_QUEUE_FRAMES = 4096
DEFAULT_MAX_INBOUND_QUEUE_BYTES = INITIAL_STREAM_WINDOW * 2
DEFAULT_MAX_TOTAL_INBOUND_BYTES = DEFAULT_MAX_CONCURRENT_STREAMS * INITIAL_STREAM_WINDOW


class StreamWindow:
    """Sliding byte-credit flow control window for a single multiplexed stream."""

    def __init__(self, initial_credits: int = INITIAL_STREAM_WINDOW) -> None:
        self._credits = initial_credits
        self._closed = False
        self._event = asyncio.Event()
        if self._credits > 0:
            self._event.set()

    @property
    def closed(self) -> bool:
        """Return whether the window has been closed."""
        return self._closed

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


def _new_inbound_queue(
    maxsize: int = DEFAULT_MAX_INBOUND_QUEUE_FRAMES,
) -> asyncio.Queue[BinaryFrame | None]:
    return asyncio.Queue(maxsize=maxsize)


@dataclass(slots=True)
class StreamContext:
    """Active per-stream queues, flow-control state, and background task handle."""

    stream_id: int
    kind: str
    inbound_queue: asyncio.Queue[BinaryFrame | None] = field(default_factory=_new_inbound_queue)
    send_window: StreamWindow = field(default_factory=StreamWindow)
    unacked_recv: int = 0
    inbound_bytes: int = 0
    task: asyncio.Task[None] | None = None


async def _consume_exact_send_window(ctx: StreamContext, amount: int) -> bool:
    remaining = amount
    while remaining > 0:
        granted = await ctx.send_window.consume(remaining)
        if granted <= 0:
            return False
        remaining -= granted
    return True


async def _ack_inbound_bytes(
    ctx: StreamContext,
    consumed: int,
    send_frame: Callable[[BinaryFrame], Awaitable[None]],
) -> None:
    if consumed <= 0:
        return
    ctx.unacked_recv += consumed
    if ctx.unacked_recv >= WINDOW_UPDATE_THRESHOLD:
        credit = ctx.unacked_recv
        ctx.unacked_recv = 0
        await send_frame(encode_window_update(ctx.stream_id, credit))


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
    mux: StreamMux,
    ctx: StreamContext,
    tap: BodyTapBuffer,
) -> AsyncIterator[bytes]:
    while True:
        frame = await mux.pop_inbound(ctx)
        if frame is None or frame.frame_type == FrameType.END:
            return
        if frame.frame_type == FrameType.DATA and frame.payload:
            tap.write(frame.payload)
            yield frame.payload
            await _ack_inbound_bytes(ctx, len(frame.payload), mux.send_frame)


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
        upstream_proto: str = "https",
        record_secrets: bool = False,
        cors_allowed_origins: tuple[str, ...] = (),
        cors_allow_credentials: bool | None = None,
        max_concurrent_streams: int = DEFAULT_MAX_CONCURRENT_STREAMS,
        max_inbound_queue_frames: int = DEFAULT_MAX_INBOUND_QUEUE_FRAMES,
        max_inbound_queue_bytes: int = DEFAULT_MAX_INBOUND_QUEUE_BYTES,
        max_total_inbound_bytes: int = DEFAULT_MAX_TOTAL_INBOUND_BYTES,
    ) -> None:
        if max_concurrent_streams < 1:
            raise ValueError("max_concurrent_streams must be >= 1")
        if max_inbound_queue_frames < 1:
            raise ValueError("max_inbound_queue_frames must be >= 1")
        if max_inbound_queue_bytes < 1:
            raise ValueError("max_inbound_queue_bytes must be >= 1")
        if max_total_inbound_bytes < 1:
            raise ValueError("max_total_inbound_bytes must be >= 1")
        self._send_bytes = send_bytes
        self._router = router
        self._forwarder = forwarder
        self._event_bus = event_bus
        self._public_domain = public_domain
        self._target_domain = target_domain
        self._preserve_host = preserve_host
        self._upstream_proto = "http" if upstream_proto.strip().lower() == "http" else "https"
        self._record_secrets = record_secrets
        self._cors_allowed_origins = tuple(o.strip() for o in cors_allowed_origins if o.strip())
        self._cors_allow_credentials = cors_allow_credentials
        self._max_concurrent_streams = max_concurrent_streams
        self._max_inbound_queue_frames = max_inbound_queue_frames
        self._max_inbound_queue_bytes = max_inbound_queue_bytes
        self._max_total_inbound_bytes = max_total_inbound_bytes
        self._send_lock = asyncio.Lock()
        self._streams: dict[int, StreamContext] = {}
        self._tracked_tasks: set[asyncio.Task[None]] = set()
        self._total_inbound_bytes = 0
        self._peak_inbound_queue_bytes = 0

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

    @property
    def peak_inbound_queue_bytes(self) -> int:
        """Return the high-water mark of queued inbound payload bytes across streams."""
        return self._peak_inbound_queue_bytes

    def _track_inbound_delta(self, delta: int) -> None:
        self._total_inbound_bytes = max(0, self._total_inbound_bytes + delta)
        if self._total_inbound_bytes > self._peak_inbound_queue_bytes:
            self._peak_inbound_queue_bytes = self._total_inbound_bytes

    def _track_task(self, task: asyncio.Task[None]) -> asyncio.Task[None]:
        self._tracked_tasks.add(task)
        task.add_done_callback(self._tracked_tasks.discard)
        return task

    def _schedule_frame(self, frame: BinaryFrame) -> None:
        async def _send_bg() -> None:
            with contextlib.suppress(aiohttp.ClientError, OSError, ProtocolError):
                await self._send_frame(frame)

        self._track_task(asyncio.create_task(_send_bg()))

    def _evict_largest_slow_stream(self, incoming_ctx: StreamContext, needed: int) -> bool:
        while self._total_inbound_bytes + needed > self._max_total_inbound_bytes:
            candidates = [
                c for c in self._streams.values() if c is not incoming_ctx and c.inbound_bytes > 0
            ]
            if not candidates:
                return False
            victim = max(candidates, key=lambda c: c.inbound_bytes)
            self._streams.pop(victim.stream_id, None)
            self._close_stream_context(victim)
            self._schedule_frame(
                encode_rst(
                    victim.stream_id,
                    "flow_control_error",
                    "Global inbound stream buffer limit exceeded.",
                )
            )
        return True

    def _enqueue_inbound(self, ctx: StreamContext, frame: BinaryFrame) -> bool:
        payload_len = len(frame.payload)
        if ctx.inbound_bytes + payload_len > self._max_inbound_queue_bytes:
            return False
        if (
            self._total_inbound_bytes + payload_len > self._max_total_inbound_bytes
            and not self._evict_largest_slow_stream(ctx, payload_len)
        ):
            return False
        try:
            ctx.inbound_queue.put_nowait(frame)
        except asyncio.QueueFull:
            return False
        if payload_len:
            ctx.inbound_bytes += payload_len
            self._track_inbound_delta(payload_len)
        return True

    async def pop_inbound(self, ctx: StreamContext) -> BinaryFrame | None:
        """Pop the next queued frame or sentinel and update byte tracking."""
        frame = await ctx.inbound_queue.get()
        if frame is not None and frame.payload:
            size = len(frame.payload)
            ctx.inbound_bytes = max(0, ctx.inbound_bytes - size)
            self._track_inbound_delta(-size)
        return frame

    def _drain_inbound(self, ctx: StreamContext) -> None:
        remaining = ctx.inbound_bytes
        ctx.inbound_bytes = 0
        while not ctx.inbound_queue.empty():
            with contextlib.suppress(asyncio.QueueEmpty):
                ctx.inbound_queue.get_nowait()
        if remaining:
            self._track_inbound_delta(-remaining)

    def _close_stream_context(self, ctx: StreamContext) -> None:
        ctx.send_window.close()
        self._drain_inbound(ctx)
        with contextlib.suppress(asyncio.QueueFull):
            ctx.inbound_queue.put_nowait(None)
        if ctx.task is not None and not ctx.task.done():
            ctx.task.cancel()

    async def send_frame(self, frame: BinaryFrame) -> None:
        """Encode and serialize a binary frame over the tunnel WebSocket."""
        raw = encode_frame(frame)
        async with self._send_lock:
            await self._send_bytes(raw)

    async def _send_frame(self, frame: BinaryFrame) -> None:
        await self.send_frame(frame)

    async def close_all(self) -> None:
        """Cancel and await all active and unwinding stream tasks."""
        contexts = list(self._streams.values())
        self._streams.clear()
        for ctx in contexts:
            self._close_stream_context(ctx)
        pending = list(self._tracked_tasks)
        for task in pending:
            if not task.done():
                task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    async def handle_frame(self, frame: BinaryFrame) -> None:
        """Dispatch a decoded inbound frame without blocking the tunnel reader loop."""
        if frame.frame_type == FrameType.STREAM_OPEN:
            if frame.stream_id in self._streams:
                raise ProtocolError(f"Duplicate active stream_id: {frame.stream_id}")
            opened = decode_stream_open(frame)
            if not isinstance(opened, StreamOpenRequest):
                raise ProtocolError("Relay sent response metadata on STREAM_OPEN")
            if len(self._streams) >= self._max_concurrent_streams:
                self._schedule_frame(
                    encode_rst(
                        frame.stream_id,
                        "refused_stream",
                        f"Concurrent stream limit ({self._max_concurrent_streams}) exceeded.",
                    )
                )
                return
            ctx = StreamContext(
                stream_id=frame.stream_id,
                kind=opened.kind,
                inbound_queue=_new_inbound_queue(self._max_inbound_queue_frames),
            )
            self._streams[frame.stream_id] = ctx
            ctx.task = self._track_task(asyncio.create_task(self._run_stream_safe(ctx, opened)))
            return

        ctx = self._streams.get(frame.stream_id)
        if ctx is None:
            return

        if frame.frame_type == FrameType.WINDOW_UPDATE:
            ctx.send_window.replenish(decode_window_update(frame))
            return

        if frame.frame_type == FrameType.RST:
            self._streams.pop(frame.stream_id, None)
            self._close_stream_context(ctx)
            return

        if not self._enqueue_inbound(ctx, frame):
            self._streams.pop(frame.stream_id, None)
            self._close_stream_context(ctx)
            self._schedule_frame(
                encode_rst(
                    frame.stream_id,
                    "flow_control_error",
                    "Inbound stream queue capacity exceeded.",
                )
            )
            return

    async def _run_stream_safe(self, ctx: StreamContext, req: StreamOpenRequest) -> None:
        try:
            if req.kind == "ws":
                await self._run_ws_stream(ctx, req)
            else:
                await self._run_http_stream(ctx, req)
        except asyncio.CancelledError:
            raise
        except (
            aiohttp.ClientError,
            TimeoutError,
            OSError,
            ProtocolError,
            UnicodeDecodeError,
        ) as exc:
            with contextlib.suppress(aiohttp.ClientError, OSError, ProtocolError):
                await self._send_frame(encode_rst(ctx.stream_id, "stream_error", str(exc)))
        finally:
            ctx.send_window.close()
            self._drain_inbound(ctx)
            if self._streams.get(ctx.stream_id) is ctx:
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
        log_mode = match.log_mode if match is not None else "full"
        if log_mode == "off":
            return
        prepared = prepare_exchange_capture(
            log_mode=log_mode,
            req_headers=req.headers,
            resp_headers=resp_headers,
            req_tap=req_tap,
            resp_tap=resp_tap,
            record_secrets=self._record_secrets,
        )
        if prepared is None:
            return
        self._event_bus.emit_exchange(
            source="tunnel",
            host=host,
            method=req.method,
            path=req.raw_path or "/",
            target_port=target_port,
            status=status,
            duration_ms=(time.perf_counter() - started) * 1000.0,
            req_headers=prepared.req_headers,
            resp_headers=prepared.resp_headers,
            req_body_preview=prepared.req_body_preview,
            resp_body_preview=prepared.resp_body_preview,
            req_body_truncated=prepared.req_body_truncated,
            resp_body_truncated=prepared.resp_body_truncated,
            log_mode=log_mode,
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
        tap_enabled = match is not None and match.log_mode == "full"
        tap_in = BodyTapBuffer(enabled=tap_enabled)
        tap_out = BodyTapBuffer(enabled=tap_enabled)
        body_ok = await self._send_body_chunked(ctx, body, tap_out) if body else True
        if not body_ok:
            return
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
        if self._cors_allowed_origins:
            public_allow_creds: bool | None = (
                True if self._cors_allow_credentials is None else self._cors_allow_credentials
            )
        else:
            public_allow_creds = False
        intercept_preflight = req.method.upper() == "OPTIONS" and match.cors and bool(origin)
        if intercept_preflight and self._cors_allowed_origins:
            try:
                from devdoor.core.config import normalize_cors_origin

                assert origin is not None
                intercept_preflight = normalize_cors_origin(origin) in self._cors_allowed_origins
            except ValueError:
                intercept_preflight = False

        if intercept_preflight:
            cors_headers = tuple(
                build_downstream_headers(
                    (),
                    cors_enabled=True,
                    request_origin=origin,
                    request_headers=_extract_header(req.headers, "access-control-request-headers"),
                    allowed_origins=self._cors_allowed_origins,
                    allow_credentials=public_allow_creds,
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
                req_tap=BodyTapBuffer(enabled=False),
                resp_tap=BodyTapBuffer(enabled=False),
                match=match,
            )
            return

        capture_bodies = match.log_mode == "full"
        req_tap = BodyTapBuffer(enabled=capture_bodies)
        resp_tap = BodyTapBuffer(enabled=capture_bodies)
        has_body = _request_has_body(req.method, req.headers)
        host_override = None if self._preserve_host else f"localhost:{match.port}"
        upstream_headers = build_upstream_headers(
            req.headers,
            client_ip=req.client_ip or None,
            proto=self._upstream_proto,
            original_host=incoming_host,
            host_override=host_override,
            drop_content_length=has_body,
        )
        upstream_target = format_host_port(match.upstream_host, match.port)
        upstream_url = f"http://{upstream_target}{match.target_path}"
        request_data = _iter_inbound_body(self, ctx, req_tap) if has_body else None

        headers_sent = False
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
                        allowed_origins=self._cors_allowed_origins,
                        allow_credentials=public_allow_creds,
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
                headers_sent = True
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
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            if headers_sent:
                await self._send_frame(encode_rst(ctx.stream_id, "upstream_error", str(exc)))
                return
            await self._send_simple_http_error(
                ctx,
                req,
                host=incoming_host,
                target_port=match.port,
                status=502,
                reason="Bad Gateway",
                body=f"Upstream {upstream_target} is unreachable.".encode(),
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
            proto=self._upstream_proto,
            original_host=incoming_host,
            host_override=host_override,
            for_websocket=True,
        )
        raw_proto = _extract_header(req.headers, "sec-websocket-protocol") or ""
        protocols = [item.strip() for item in raw_proto.split(",") if item.strip()]
        ws_url = f"ws://{format_host_port(match.upstream_host, match.port)}{match.target_path}"

        upgrade_ok = False
        try:
            async with self._forwarder.get_session().ws_connect(
                ws_url,
                headers=upstream_headers,
                protocols=protocols,
                autoclose=False,
                max_msg_size=MAX_FRAME_PAYLOAD + 1,
            ) as upstream_ws:
                ok_headers = (
                    (("Sec-WebSocket-Protocol", upstream_ws.protocol),)
                    if upstream_ws.protocol
                    else ()
                )
                await self._send_frame(
                    encode_ws_open_ok(ctx.stream_id, WsOpenOk(headers=ok_headers))
                )
                upgrade_ok = True
                empty_tap = BodyTapBuffer(enabled=False)
                self._emit_tunnel_exchange(
                    req=req,
                    host=incoming_host,
                    target_port=match.port,
                    status=101,
                    started=started,
                    resp_headers=ok_headers,
                    req_tap=empty_tap,
                    resp_tap=empty_tap,
                    match=match,
                )

                close_sent = False

                async def _send_ws_outbound(opcode: WsOpcode, data: bytes) -> bool:
                    if len(data) > MAX_FRAME_PAYLOAD:
                        await self._send_frame(
                            encode_rst(
                                ctx.stream_id,
                                "message_too_large",
                                "Upstream WebSocket frame exceeds max payload.",
                            )
                        )
                        await upstream_ws.close(code=aiohttp.WSCloseCode.MESSAGE_TOO_BIG)
                        return False
                    if data and not await _consume_exact_send_window(ctx, len(data)):
                        return False
                    await self._send_frame(
                        BinaryFrame(
                            stream_id=ctx.stream_id,
                            frame_type=FrameType.WS_FRAME,
                            flags=opcode,
                            payload=data,
                        )
                    )
                    return True

                async def _relay_to_upstream() -> None:
                    nonlocal close_sent
                    while True:
                        frame = await self.pop_inbound(ctx)
                        if frame is None:
                            return
                        if frame.frame_type != FrameType.WS_FRAME:
                            continue
                        if frame.flags == WsOpcode.TEXT:
                            await upstream_ws.send_str(frame.payload.decode("utf-8"))
                            await _ack_inbound_bytes(ctx, len(frame.payload), self.send_frame)
                        elif frame.flags == WsOpcode.BINARY:
                            await upstream_ws.send_bytes(frame.payload)
                            await _ack_inbound_bytes(ctx, len(frame.payload), self.send_frame)
                        elif frame.flags == WsOpcode.CLOSE:
                            close_sent = True
                            ctx.send_window.close()
                            code = (
                                struct.unpack("!H", frame.payload[:2])[0]
                                if len(frame.payload) >= 2
                                else aiohttp.WSCloseCode.OK
                            )
                            await upstream_ws.close(code=code)
                            return

                async def _upstream_to_relay() -> None:
                    nonlocal close_sent
                    async for msg in upstream_ws:
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            if not await _send_ws_outbound(WsOpcode.TEXT, msg.data.encode("utf-8")):
                                return
                        elif msg.type == aiohttp.WSMsgType.BINARY:
                            if not await _send_ws_outbound(WsOpcode.BINARY, bytes(msg.data)):
                                return
                        elif msg.type == aiohttp.WSMsgType.ERROR:
                            err = (
                                msg.data
                                if isinstance(msg.data, BaseException)
                                else upstream_ws.exception()
                            )
                            if (
                                isinstance(err, aiohttp.WebSocketError)
                                and err.code == aiohttp.WSCloseCode.MESSAGE_TOO_BIG
                            ):
                                close_sent = True
                                await self._send_frame(
                                    encode_rst(
                                        ctx.stream_id,
                                        "message_too_large",
                                        "Upstream WebSocket frame exceeds max payload.",
                                    )
                                )
                                return
                            raise aiohttp.ClientError("Upstream WebSocket error")
                    if not close_sent and not ctx.send_window.closed:
                        close_sent = True
                        close_code = int(upstream_ws.close_code or aiohttp.WSCloseCode.OK)
                        await self._send_frame(
                            BinaryFrame(
                                stream_id=ctx.stream_id,
                                frame_type=FrameType.WS_FRAME,
                                flags=WsOpcode.CLOSE,
                                payload=struct.pack("!H", close_code),
                            )
                        )

                t_in = asyncio.create_task(_relay_to_upstream())
                t_out = asyncio.create_task(_upstream_to_relay())
                try:
                    done, pending = await asyncio.wait(
                        {t_in, t_out},
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    ctx.send_window.close()
                    for rem in pending:
                        rem.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                    for finished in done:
                        exc = finished.exception()
                        if exc is not None:
                            raise exc
                finally:
                    ctx.send_window.close()
                    for task in (t_in, t_out):
                        if not task.done():
                            task.cancel()
                            with contextlib.suppress(asyncio.CancelledError):
                                await task
        except (
            aiohttp.ClientError,
            TimeoutError,
            OSError,
            UnicodeDecodeError,
            ProtocolError,
        ) as exc:
            if not upgrade_ok:
                await self._send_frame(
                    encode_rst(ctx.stream_id, "upstream_down", f"Port {match.port} refused WS")
                )
                empty_tap = BodyTapBuffer(enabled=False)
                self._emit_tunnel_exchange(
                    req=req,
                    host=incoming_host,
                    target_port=match.port,
                    status=502,
                    started=started,
                    resp_headers=(("X-DevDoor-Error", "upstream-down"),),
                    req_tap=empty_tap,
                    resp_tap=empty_tap,
                    match=match,
                )
            else:
                await self._send_frame(encode_rst(ctx.stream_id, "ws_error", str(exc)))
