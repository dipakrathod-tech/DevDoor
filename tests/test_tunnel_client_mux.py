from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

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

    async def slow_handler(_request: web.Request) -> web.Response:
        await asyncio.sleep(5.0)
        return web.Response(text="too-late")

    app = web.Application()
    app.router.add_get("/big", large_handler)
    app.router.add_get("/ws", ws_echo)
    app.router.add_get("/slow", slow_handler)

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
