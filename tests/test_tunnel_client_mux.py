# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import struct
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import ClassVar, cast

import aiohttp
import pytest
from aiohttp import web

from devdoor.core.config import ProjectConfig, RouteConfig, ServiceConfig
from devdoor.core.events import TrafficEventBus
from devdoor.core.protocol import (
    MAX_FRAME_PAYLOAD,
    WINDOW_UPDATE_THRESHOLD,
    BinaryFrame,
    FrameType,
    StreamOpenRequest,
    StreamOpenResponse,
    WsOpcode,
    decode_frame,
    decode_rst,
    decode_stream_open,
    decode_window_update,
    decode_ws_open_ok,
    encode_rst,
    encode_stream_open_request,
    encode_window_update,
)
from devdoor.core.router import Router
from devdoor.proxy.forwarder import Forwarder
from devdoor.tunnel.mux import StreamMux


@asynccontextmanager
async def _run_upstream(app: web.Application) -> AsyncGenerator[int]:
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    assert runner.addresses
    port = int(runner.addresses[0][1])
    try:
        yield port
    finally:
        await runner.cleanup()


async def test_stream_mux_http_routing_host_rewrite_and_sse() -> None:
    seen_hosts: list[tuple[str, str, str | None]] = []
    release_second = asyncio.Event()

    async def api_handler(request: web.Request) -> web.StreamResponse:
        seen_hosts.append(
            (
                request.raw_path,
                request.headers.get("Host", ""),
                request.headers.get("X-Forwarded-Host"),
            )
        )
        if request.path == "/events":
            resp = web.StreamResponse(
                status=200,
                headers={"Content-Type": "text/event-stream"},
            )
            await resp.prepare(request)
            await resp.write(b"data: one\n\n")
            await release_second.wait()
            await resp.write(b"data: two\n\n")
            await resp.write_eof()
            return resp
        body = await request.read()
        return web.Response(text=f"ok:{body.decode()}")

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", api_handler)

    async with _run_upstream(app) as upstream_port:
        router = Router.from_project(
            ProjectConfig(
                services=[
                    ServiceConfig(
                        domain="demo.devdoor.dev",
                        port=upstream_port,
                        routes=[RouteConfig(path="/api", port=upstream_port, strip_prefix=True)],
                    )
                ]
            )
        )
        bus = TrafficEventBus()
        traffic_q = bus.subscribe()
        forwarder = Forwarder(bus)
        out_frames: asyncio.Queue[BinaryFrame] = asyncio.Queue()

        async def send_bytes(raw: bytes) -> None:
            await out_frames.put(decode_frame(raw))

        mux = StreamMux(
            send_bytes=send_bytes,
            router=router,
            forwarder=forwarder,
            event_bus=bus,
            public_domain="demo.devdoor.dev",
            preserve_host=False,
        )

        try:
            # 1. POST with request body & /api prefix stripping & Host rewrite
            await mux.handle_frame(
                encode_stream_open_request(
                    1,
                    StreamOpenRequest(
                        kind="http",
                        method="POST",
                        raw_path="/api/echo",
                        headers=(("Host", "demo.devdoor.dev"), ("Content-Length", "5")),
                        client_ip="203.0.113.10",
                    ),
                )
            )
            await mux.handle_frame(
                BinaryFrame(stream_id=1, frame_type=FrameType.DATA, payload=b"hello")
            )
            await mux.handle_frame(BinaryFrame(stream_id=1, frame_type=FrameType.END))

            frames_1: list[BinaryFrame] = []
            while True:
                fr = await asyncio.wait_for(out_frames.get(), timeout=2.0)
                if fr.stream_id == 1:
                    frames_1.append(fr)
                    if fr.frame_type == FrameType.END:
                        break

            open_resp = decode_stream_open(frames_1[0])
            assert isinstance(open_resp, StreamOpenResponse)
            assert open_resp.status == 200
            body_bytes = b"".join(f.payload for f in frames_1 if f.frame_type == FrameType.DATA)
            assert body_bytes == b"ok:hello"
            assert seen_hosts[0] == (
                "/echo",
                f"localhost:{upstream_port}",
                "demo.devdoor.dev",
            )

            # 2. Live SSE chunk arrives before second chunk is released
            await mux.handle_frame(
                encode_stream_open_request(
                    3,
                    StreamOpenRequest(
                        kind="http",
                        method="GET",
                        raw_path="/events",
                        headers=(("Host", "demo.devdoor.dev"),),
                    ),
                )
            )
            await mux.handle_frame(BinaryFrame(stream_id=3, frame_type=FrameType.END))

            first_open = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            assert first_open.stream_id == 3 and first_open.frame_type == FrameType.STREAM_OPEN
            first_sse = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            assert first_sse.frame_type == FrameType.DATA and b"data: one" in first_sse.payload
            release_second.set()

            tail_sse: list[BinaryFrame] = []
            while True:
                fr = await asyncio.wait_for(out_frames.get(), timeout=2.0)
                tail_sse.append(fr)
                if fr.frame_type == FrameType.END:
                    break
            assert b"data: two" in b"".join(
                f.payload for f in tail_sse if f.frame_type == FrameType.DATA
            )

            # Verify tunnel source event emission
            ev1 = await asyncio.wait_for(traffic_q.get(), timeout=2.0)
            assert ev1.source == "tunnel"
            assert ev1.status == 200
        finally:
            await mux.close_all()
            await forwarder.close()


async def test_stream_mux_flow_control_window_and_ws_and_rst() -> None:
    payload_size = WINDOW_UPDATE_THRESHOLD * 3  # 1.5 MiB > initial 1 MiB window!

    async def large_handler(_request: web.Request) -> web.Response:
        return web.Response(body=b"x" * payload_size)

    async def ws_echo(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:
            if msg.type == aiohttp.WSMsgType.TEXT:
                await ws.send_str(f"pong:{msg.data}")
            elif msg.type == aiohttp.WSMsgType.BINARY:
                await ws.send_bytes(b"b:" + msg.data)
        return ws

    async def slow_handler(request: web.Request) -> web.Response:
        async for _chunk in request.content.iter_chunked(65_536):
            pass
        await asyncio.sleep(5.0)
        return web.Response(text="too-late")

    app = web.Application()
    app.router.add_get("/big", large_handler)
    app.router.add_get("/ws", ws_echo)
    app.router.add_route("*", "/slow", slow_handler)

    async with _run_upstream(app) as upstream_port:
        router = Router.from_project(
            ProjectConfig(services=[ServiceConfig(domain="fc.devdoor.dev", port=upstream_port)])
        )
        bus = TrafficEventBus()
        forwarder = Forwarder(bus)
        out_frames: asyncio.Queue[BinaryFrame] = asyncio.Queue()

        async def send_bytes(raw: bytes) -> None:
            await out_frames.put(decode_frame(raw))

        mux = StreamMux(
            send_bytes=send_bytes,
            router=router,
            forwarder=forwarder,
            event_bus=bus,
            public_domain="fc.devdoor.dev",
            preserve_host=True,
        )

        try:
            # 1. Send-side flow-control pause until WINDOW_UPDATE arrives
            await mux.handle_frame(
                encode_stream_open_request(
                    5,
                    StreamOpenRequest(
                        kind="http",
                        method="GET",
                        raw_path="/big",
                        headers=(("Host", "fc.devdoor.dev"),),
                    ),
                )
            )
            await mux.handle_frame(BinaryFrame(stream_id=5, frame_type=FrameType.END))

            received_body = bytearray()
            while len(received_body) < 1_048_576:
                fr = await asyncio.wait_for(out_frames.get(), timeout=2.0)
                if fr.stream_id == 5 and fr.frame_type == FrameType.DATA:
                    assert len(fr.payload) <= MAX_FRAME_PAYLOAD
                    received_body.extend(fr.payload)

            # Should pause now because send window exhausted (0 credits left)
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(out_frames.get(), timeout=0.08)

            # Replenish window -> stream completes cleanly
            await mux.handle_frame(encode_window_update(5, WINDOW_UPDATE_THRESHOLD * 2))
            while True:
                fr = await asyncio.wait_for(out_frames.get(), timeout=2.0)
                if fr.stream_id == 5:
                    if fr.frame_type == FrameType.DATA:
                        received_body.extend(fr.payload)
                    elif fr.frame_type == FrameType.END:
                        break
            assert len(received_body) == payload_size

            # 2. Receive-side WINDOW_UPDATE triggered after >= WINDOW_UPDATE_THRESHOLD upload bytes
            await mux.handle_frame(
                encode_stream_open_request(
                    7,
                    StreamOpenRequest(
                        kind="http",
                        method="POST",
                        raw_path="/slow",
                        headers=(("Host", "fc.devdoor.dev"),),
                    ),
                )
            )
            chunk = b"y" * MAX_FRAME_PAYLOAD
            num_chunks = (WINDOW_UPDATE_THRESHOLD // MAX_FRAME_PAYLOAD) + 1
            for _ in range(num_chunks):
                await mux.handle_frame(
                    BinaryFrame(stream_id=7, frame_type=FrameType.DATA, payload=chunk)
                )

            win_update = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            assert win_update.stream_id == 7
            assert win_update.frame_type == FrameType.WINDOW_UPDATE
            assert decode_window_update(win_update) >= WINDOW_UPDATE_THRESHOLD

            # Cancel slow stream cleanly via RST
            await mux.handle_frame(encode_rst(7, "cancelled", "client disconnected"))
            await asyncio.sleep(0.05)
            assert 7 not in mux.active_stream_ids

            # 3. Bidirectional WebSocket stream over StreamMux
            await mux.handle_frame(
                encode_stream_open_request(
                    9,
                    StreamOpenRequest(
                        kind="ws",
                        method="GET",
                        raw_path="/ws",
                        headers=(("Host", "fc.devdoor.dev"),),
                    ),
                )
            )
            ws_ok_frame = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            assert ws_ok_frame.stream_id == 9
            assert ws_ok_frame.frame_type == FrameType.WS_OPEN_OK
            decode_ws_open_ok(ws_ok_frame)

            await mux.handle_frame(
                BinaryFrame(
                    stream_id=9,
                    frame_type=FrameType.WS_FRAME,
                    flags=WsOpcode.TEXT,
                    payload=b"hello-mux",
                )
            )
            ws_text = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            assert ws_text.frame_type == FrameType.WS_FRAME
            assert ws_text.flags == WsOpcode.TEXT
            assert ws_text.payload == b"pong:hello-mux"

            await mux.handle_frame(
                BinaryFrame(
                    stream_id=9,
                    frame_type=FrameType.WS_FRAME,
                    flags=WsOpcode.BINARY,
                    payload=b"\x01\x02",
                )
            )
            ws_bin = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            assert ws_bin.frame_type == FrameType.WS_FRAME
            assert ws_bin.flags == WsOpcode.BINARY
            assert ws_bin.payload == b"b:\x01\x02"

            await mux.handle_frame(
                BinaryFrame(
                    stream_id=9,
                    frame_type=FrameType.WS_FRAME,
                    flags=WsOpcode.CLOSE,
                )
            )
            await asyncio.sleep(0.05)
        finally:
            await mux.close_all()
            await forwarder.close()


def _make_gated_forwarder(
    on_piece: Callable[[str, bytes], Awaitable[None]],
) -> Forwarder:
    class _MockResp:
        status = 200
        reason = "OK"
        headers: ClassVar[dict[str, str]] = {}

        class content:
            @staticmethod
            async def iter_any() -> AsyncGenerator[bytes]:
                yield b"ok"

        async def __aenter__(self) -> _MockResp:
            return self

        async def __aexit__(self, *_args: object) -> None:
            return None

    class _MockSession:
        def request(self, _method: str, url: str, **kwargs: object) -> object:
            data = kwargs.get("data")

            class _Ctx:
                async def __aenter__(self) -> _MockResp:
                    if data is not None:
                        stream_iter = cast(AsyncIterator[bytes], data)
                        async for piece in stream_iter:
                            await on_piece(url, piece)
                    return _MockResp()

                async def __aexit__(self, *_args: object) -> None:
                    return None

            return _Ctx()

    class _MockForwarder:
        def get_session(self) -> _MockSession:
            return _MockSession()

    return cast(Forwarder, _MockForwarder())


async def test_consumer_driven_window_update_bounded_queue_and_no_hol_blocking() -> None:
    """Consumer-gated WINDOW_UPDATE and bounded queue must RST slow streams cleanly."""
    chunk_allowed = asyncio.Event()
    pull_count = 0

    async def _on_piece(url: str, _piece: bytes) -> None:
        nonlocal pull_count
        if ":3001/" in url:
            pull_count += 1
            await chunk_allowed.wait()

    router = Router.from_project(
        ProjectConfig(
            services=[
                ServiceConfig(domain="slow.devdoor.dev", port=3001),
                ServiceConfig(domain="fast.devdoor.dev", port=3002),
            ]
        )
    )
    bus = TrafficEventBus()
    out_frames: asyncio.Queue[BinaryFrame] = asyncio.Queue()

    async def send_bytes(raw: bytes) -> None:
        await out_frames.put(decode_frame(raw))

    mux = StreamMux(
        send_bytes=send_bytes,
        router=router,
        forwarder=_make_gated_forwarder(_on_piece),
        event_bus=bus,
        public_domain="slow.devdoor.dev",
        max_inbound_queue_frames=6,
        max_inbound_queue_bytes=512 * 1024,
    )

    try:
        # Stream 1 stalls inside consumer before reading queued chunks
        await mux.handle_frame(
            encode_stream_open_request(
                1,
                StreamOpenRequest(
                    kind="http",
                    method="POST",
                    raw_path="/upload",
                    headers=(("Host", "slow.devdoor.dev"), ("Content-Length", "262144")),
                ),
            )
        )
        # Consumer has not finished chunk 1 -> NO premature WINDOW_UPDATE
        for _ in range(4):
            await mux.handle_frame(
                BinaryFrame(
                    stream_id=1, frame_type=FrameType.DATA, payload=b"a" * MAX_FRAME_PAYLOAD
                )
            )
        await asyncio.sleep(0.05)
        assert out_frames.empty(), "WINDOW_UPDATE must not fire while consumer is stalled"

        # Overflow Stream 1 queue (> 6 frames) -> must RST Stream 1 without blocking _reader
        for _ in range(10):
            await asyncio.wait_for(
                mux.handle_frame(
                    BinaryFrame(
                        stream_id=1,
                        frame_type=FrameType.DATA,
                        payload=b"b" * MAX_FRAME_PAYLOAD,
                    )
                ),
                timeout=0.2,
            )

        rst_frame = await asyncio.wait_for(out_frames.get(), timeout=1.0)
        assert rst_frame.stream_id == 1
        assert rst_frame.frame_type == FrameType.RST

        # Meanwhile Stream 2 finishes quickly (no head-of-line blocking)
        await mux.handle_frame(
            encode_stream_open_request(
                2,
                StreamOpenRequest(
                    kind="http",
                    method="GET",
                    raw_path="/ok",
                    headers=(("Host", "fast.devdoor.dev"),),
                ),
            )
        )
        await mux.handle_frame(BinaryFrame(stream_id=2, frame_type=FrameType.END))
        open_2 = await asyncio.wait_for(out_frames.get(), timeout=1.0)
        assert open_2.stream_id == 2 and open_2.frame_type == FrameType.STREAM_OPEN
    finally:
        chunk_allowed.set()
        await mux.close_all()


async def test_slow_consumer_streaming_credit_release_and_bounded_ram() -> None:
    """Credit release waits for upstream consumption and bounds buffered RAM."""
    gate = asyncio.Event()
    received = bytearray()

    async def _on_piece(_url: str, piece: bytes) -> None:
        await gate.wait()
        received.extend(piece)

    router = Router.from_project(
        ProjectConfig(services=[ServiceConfig(domain="stream.devdoor.dev", port=3003)])
    )
    bus = TrafficEventBus()
    out_frames: asyncio.Queue[BinaryFrame] = asyncio.Queue()

    async def send_bytes(raw: bytes) -> None:
        await out_frames.put(decode_frame(raw))

    max_buf = 768 * 1024
    mux = StreamMux(
        send_bytes=send_bytes,
        router=router,
        forwarder=_make_gated_forwarder(_on_piece),
        event_bus=bus,
        public_domain="stream.devdoor.dev",
        max_inbound_queue_frames=16,
        max_inbound_queue_bytes=max_buf,
    )

    try:
        await mux.handle_frame(
            encode_stream_open_request(
                11,
                StreamOpenRequest(
                    kind="http",
                    method="POST",
                    raw_path="/upload",
                    headers=(("Host", "stream.devdoor.dev"), ("Content-Length", "1048576")),
                ),
            )
        )
        # Queue 9 chunks (589_824 bytes >= WINDOW_UPDATE_THRESHOLD) while gate is CLOSED
        for _ in range(9):
            await mux.handle_frame(
                BinaryFrame(
                    stream_id=11, frame_type=FrameType.DATA, payload=b"z" * MAX_FRAME_PAYLOAD
                )
            )
        await asyncio.sleep(0.05)
        assert out_frames.empty(), "Must not emit WINDOW_UPDATE before consumer reads chunk 8+"
        assert mux.peak_inbound_queue_bytes <= max_buf

        # Open gate -> consumer drains & emits WINDOW_UPDATE -> feed next batch up to 2 MiB
        gate.set()
        win = await asyncio.wait_for(out_frames.get(), timeout=2.0)
        assert win.frame_type == FrameType.WINDOW_UPDATE
        assert decode_window_update(win) >= WINDOW_UPDATE_THRESHOLD

        for _ in range(23):
            await mux.handle_frame(
                BinaryFrame(
                    stream_id=11, frame_type=FrameType.DATA, payload=b"z" * MAX_FRAME_PAYLOAD
                )
            )
            await asyncio.sleep(0.005)
        await mux.handle_frame(BinaryFrame(stream_id=11, frame_type=FrameType.END))

        while True:
            fr = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            if fr.frame_type == FrameType.END:
                break
        assert len(received) == 32 * MAX_FRAME_PAYLOAD
        assert mux.peak_inbound_queue_bytes <= max_buf
    finally:
        gate.set()
        await mux.close_all()


async def test_stream_mux_concurrency_cap_duplicate_id_and_ws_send_window() -> None:
    """Enforce max_concurrent_streams, reject duplicate stream_id, and meter WS_FRAME sends."""
    payload_chunk = b"w" * MAX_FRAME_PAYLOAD
    total_ws_bytes = WINDOW_UPDATE_THRESHOLD * 3

    async def ws_blast(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        chunks = total_ws_bytes // MAX_FRAME_PAYLOAD
        for _ in range(chunks):
            await ws.send_bytes(payload_chunk)
        return ws

    async def hold(_request: web.Request) -> web.Response:
        await asyncio.sleep(5.0)
        return web.Response(text="held")

    app = web.Application()
    app.router.add_get("/ws_blast", ws_blast)
    app.router.add_get("/hold", hold)

    async with _run_upstream(app) as upstream_port:
        router = Router.from_project(
            ProjectConfig(services=[ServiceConfig(domain="cap.devdoor.dev", port=upstream_port)])
        )
        bus = TrafficEventBus()
        forwarder = Forwarder(bus)
        out_frames: asyncio.Queue[BinaryFrame] = asyncio.Queue()

        async def send_bytes(raw: bytes) -> None:
            await out_frames.put(decode_frame(raw))

        mux = StreamMux(
            send_bytes=send_bytes,
            router=router,
            forwarder=forwarder,
            event_bus=bus,
            public_domain="cap.devdoor.dev",
            max_concurrent_streams=2,
        )

        try:
            # 1. WS outbound frames must pause at INITIAL_STREAM_WINDOW (1 MiB)
            await mux.handle_frame(
                encode_stream_open_request(
                    1,
                    StreamOpenRequest(
                        kind="ws",
                        method="GET",
                        raw_path="/ws_blast",
                        headers=(("Host", "cap.devdoor.dev"),),
                    ),
                )
            )
            ws_ok = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            assert ws_ok.frame_type == FrameType.WS_OPEN_OK

            ws_bytes = 0
            while ws_bytes < 1_048_576:
                fr = await asyncio.wait_for(out_frames.get(), timeout=2.0)
                if fr.stream_id == 1 and fr.frame_type == FrameType.WS_FRAME:
                    ws_bytes += len(fr.payload)
            assert ws_bytes == 1_048_576

            with pytest.raises(TimeoutError):
                await asyncio.wait_for(out_frames.get(), timeout=0.08)

            await mux.handle_frame(encode_window_update(1, WINDOW_UPDATE_THRESHOLD * 2))
            while ws_bytes < total_ws_bytes:
                fr = await asyncio.wait_for(out_frames.get(), timeout=2.0)
                if fr.stream_id == 1 and fr.frame_type == FrameType.WS_FRAME:
                    ws_bytes += len(fr.payload)
            assert ws_bytes == total_ws_bytes
            await mux.handle_frame(encode_rst(1, "done", "done"))
            for _ in range(30):
                if 1 not in mux.active_stream_ids:
                    break
                await asyncio.sleep(0.01)
            assert 1 not in mux.active_stream_ids
            while not out_frames.empty():
                leftover = out_frames.get_nowait()
                assert leftover.stream_id == 1
                assert leftover.frame_type == FrameType.WS_FRAME
                assert leftover.flags == WsOpcode.CLOSE

            # 2. Max concurrent streams cap = 2; 3rd stream receives RST refused_stream
            for sid in (10, 12):
                await mux.handle_frame(
                    encode_stream_open_request(
                        sid,
                        StreamOpenRequest(
                            kind="http",
                            method="GET",
                            raw_path="/hold",
                            headers=(("Host", "cap.devdoor.dev"),),
                        ),
                    )
                )
            with pytest.raises(Exception, match="Duplicate"):
                await mux.handle_frame(
                    encode_stream_open_request(
                        10,
                        StreamOpenRequest(
                            kind="http",
                            method="GET",
                            raw_path="/hold",
                            headers=(("Host", "cap.devdoor.dev"),),
                        ),
                    )
                )
            await mux.handle_frame(
                encode_stream_open_request(
                    14,
                    StreamOpenRequest(
                        kind="http",
                        method="GET",
                        raw_path="/hold",
                        headers=(("Host", "cap.devdoor.dev"),),
                    ),
                )
            )
            rst_14 = await asyncio.wait_for(out_frames.get(), timeout=1.0)
            assert rst_14.stream_id == 14
            assert rst_14.frame_type == FrameType.RST
        finally:
            await mux.close_all()
            await forwarder.close()


async def test_stream_mux_ws_bidirectional_close_oversize_and_small_frames() -> None:
    small_received = 0

    async def ws_echo_close(request: web.Request) -> web.WebSocketResponse:
        nonlocal small_received
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:
            if msg.type == aiohttp.WSMsgType.BINARY:
                small_received += 1
                if small_received == 300:
                    await ws.close(code=1000, message=b"done")
                    break
        return ws

    async def ws_hang_out(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)

        async def _push() -> None:
            chunk = b"z" * 65_536
            for _ in range(20):
                if ws.closed:
                    return
                await ws.send_bytes(chunk)

        pusher = asyncio.create_task(_push())
        try:
            async for _msg in ws:
                pass
        finally:
            pusher.cancel()
            await asyncio.gather(pusher, return_exceptions=True)
        return ws

    async def ws_oversize(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.send_bytes(b"o" * (MAX_FRAME_PAYLOAD + 16))
        async for _msg in ws:
            pass
        return ws

    up_app = web.Application()
    up_app.router.add_get("/ws_small", ws_echo_close)
    up_app.router.add_get("/ws_hang", ws_hang_out)
    up_app.router.add_get("/ws_big", ws_oversize)

    async with _run_upstream(up_app) as up_port:
        router = Router.from_project(
            ProjectConfig(services=[ServiceConfig(domain="ws.devdoor.dev", port=up_port)])
        )
        bus = TrafficEventBus()
        q = bus.subscribe()
        forwarder = Forwarder(bus)
        out_frames: asyncio.Queue[BinaryFrame] = asyncio.Queue()

        async def send_bytes(raw: bytes) -> None:
            await out_frames.put(decode_frame(raw))

        mux = StreamMux(
            send_bytes=send_bytes,
            router=router,
            forwarder=forwarder,
            event_bus=bus,
            public_domain="ws.devdoor.dev",
        )

        try:
            # 1. >256 small WS frames inside 1 MiB window + upstream close -> WS_FRAME(CLOSE)
            await mux.handle_frame(
                encode_stream_open_request(
                    1,
                    StreamOpenRequest(
                        kind="ws",
                        method="GET",
                        raw_path="/ws_small",
                        headers=(("Host", "ws.devdoor.dev"),),
                    ),
                )
            )
            open_ok = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            assert open_ok.frame_type == FrameType.WS_OPEN_OK
            for _ in range(300):
                await mux.handle_frame(
                    BinaryFrame(
                        stream_id=1,
                        frame_type=FrameType.WS_FRAME,
                        flags=WsOpcode.BINARY,
                        payload=b"hello-frame!",
                    )
                )
            close_fr = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            assert close_fr.frame_type == FrameType.WS_FRAME
            assert close_fr.flags == WsOpcode.CLOSE
            assert small_received == 300
            for _ in range(20):
                if 1 not in mux.active_stream_ids:
                    break
                await asyncio.sleep(0.02)
            assert 1 not in mux.active_stream_ids

            # 2. Visitor CLOSE while outbound send_window is exhausted unblocks without deadlock
            await mux.handle_frame(
                encode_stream_open_request(
                    3,
                    StreamOpenRequest(
                        kind="ws",
                        method="GET",
                        raw_path="/ws_hang",
                        headers=(("Host", "ws.devdoor.dev"),),
                    ),
                )
            )
            ws3_ok = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            assert ws3_ok.frame_type == FrameType.WS_OPEN_OK
            ws3_bytes = 0
            while ws3_bytes < 1_048_576:
                fr = await asyncio.wait_for(out_frames.get(), timeout=2.0)
                if fr.stream_id == 3 and fr.frame_type == FrameType.WS_FRAME:
                    ws3_bytes += len(fr.payload)
            await mux.handle_frame(
                BinaryFrame(
                    stream_id=3,
                    frame_type=FrameType.WS_FRAME,
                    flags=WsOpcode.CLOSE,
                    payload=struct.pack("!H", 1000),
                )
            )
            for _ in range(30):
                if 3 not in mux.active_stream_ids:
                    break
                await asyncio.sleep(0.02)
            assert 3 not in mux.active_stream_ids

            # Drain events from streams 1 and 3 before checking stream 5
            while not q.empty():
                q.get_nowait()

            # 3. Oversized WS message > 64 KiB emits RST("message_too_large") without duplicate 502
            await mux.handle_frame(
                encode_stream_open_request(
                    5,
                    StreamOpenRequest(
                        kind="ws",
                        method="GET",
                        raw_path="/ws_big",
                        headers=(("Host", "ws.devdoor.dev"),),
                    ),
                )
            )
            ws5_ok = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            assert ws5_ok.frame_type == FrameType.WS_OPEN_OK
            ws5_rst = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            assert ws5_rst.stream_id == 5
            assert ws5_rst.frame_type == FrameType.RST
            assert decode_rst(ws5_rst)[0] == "message_too_large"
            await asyncio.sleep(0.05)
            ws5_statuses: list[int] = []
            while not q.empty():
                ws5_statuses.append(q.get_nowait().status)
            assert ws5_statuses == [101]
        finally:
            await mux.close_all()
            await forwarder.close()


async def test_stream_mux_global_eviction_spares_fast_stream() -> None:
    slow_started = asyncio.Event()
    release_slow = asyncio.Event()

    async def _on_piece(url: str, _piece: bytes) -> None:
        if "/slow" in url:
            slow_started.set()
            await release_slow.wait()

    router = Router.from_project(
        ProjectConfig(services=[ServiceConfig(domain="evict.devdoor.dev", port=3001)])
    )
    bus = TrafficEventBus()
    forwarder = _make_gated_forwarder(_on_piece)
    out_frames: asyncio.Queue[BinaryFrame] = asyncio.Queue()

    async def send_bytes(raw: bytes) -> None:
        await out_frames.put(decode_frame(raw))

    mux = StreamMux(
        send_bytes=send_bytes,
        router=router,
        forwarder=forwarder,
        event_bus=bus,
        public_domain="evict.devdoor.dev",
        max_total_inbound_bytes=64 * 1024,
    )

    try:
        # 1. Start slow stream /slow and block inside _on_piece so subsequent chunks queue
        await mux.handle_frame(
            encode_stream_open_request(
                1,
                StreamOpenRequest(
                    kind="http",
                    method="POST",
                    raw_path="/slow",
                    headers=(("Host", "evict.devdoor.dev"),),
                ),
            )
        )
        await mux.handle_frame(
            BinaryFrame(stream_id=1, frame_type=FrameType.DATA, payload=b"s" * (16 * 1024))
        )
        await asyncio.wait_for(slow_started.wait(), timeout=2.0)

        # Now queue 48 KiB on stream 1 while _on_piece is stalled
        for _ in range(2):
            await mux.handle_frame(
                BinaryFrame(stream_id=1, frame_type=FrameType.DATA, payload=b"s" * (24 * 1024))
            )

        # 2. Fast stream sends 24 KiB -> exceeds 64 KiB global budget & evicts slow stream 1
        await mux.handle_frame(
            encode_stream_open_request(
                3,
                StreamOpenRequest(
                    kind="http",
                    method="POST",
                    raw_path="/fast",
                    headers=(("Host", "evict.devdoor.dev"),),
                ),
            )
        )
        await mux.handle_frame(
            BinaryFrame(stream_id=3, frame_type=FrameType.DATA, payload=b"f" * (24 * 1024))
        )
        await mux.handle_frame(BinaryFrame(stream_id=3, frame_type=FrameType.END))

        seen_rst_1 = False
        fast_status: int | None = None
        while not (seen_rst_1 and fast_status == 200):
            fr = await asyncio.wait_for(out_frames.get(), timeout=2.0)
            if fr.stream_id == 1 and fr.frame_type == FrameType.RST:
                assert decode_rst(fr)[0] == "flow_control_error"
                seen_rst_1 = True
            elif fr.stream_id == 3 and fr.frame_type == FrameType.STREAM_OPEN:
                resp = decode_stream_open(fr)
                assert isinstance(resp, StreamOpenResponse)
                fast_status = resp.status

        assert seen_rst_1 and fast_status == 200
    finally:
        release_slow.set()
        await mux.close_all()
