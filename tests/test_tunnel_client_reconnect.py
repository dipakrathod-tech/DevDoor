from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import aiohttp
import pytest
from aiohttp import web

from devdoor.core.config import ProjectConfig, ServiceConfig
from devdoor.core.events import TrafficEventBus
from devdoor.core.protocol import (
    CLOSE_AUTH_REVOKED,
    CLOSE_PROTOCOL_ERROR,
    CLOSE_TTL_EXPIRED,
    CLOSE_TUNNEL_DROPPED,
    BinaryFrame,
    FrameType,
    RegistrationResponse,
    StreamOpenRequest,
    StreamOpenResponse,
    decode_frame,
    decode_registration_request,
    decode_stream_open,
    encode_frame,
    encode_heartbeat,
    encode_registration_response,
    encode_stream_open_request,
)
from devdoor.core.router import Router
from devdoor.proxy.forwarder import Forwarder
from devdoor.tunnel.client import (
    TunnelClient,
    TunnelConfig,
    TunnelRejectionError,
    TunnelTerminatedError,
    compute_backoff_delay,
)


@asynccontextmanager
async def _run_app(app: web.Application) -> AsyncGenerator[int]:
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


def test_compute_backoff_delay_exponential_with_cap() -> None:
    delays = [compute_backoff_delay(attempt, base=1.0, max_delay=30.0) for attempt in range(7)]
    assert delays == [1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0]


async def test_tunnel_client_reconnects_preserving_random_subdomain_and_handles_http() -> None:
    async def hello_handler(_request: web.Request) -> web.Response:
        return web.Response(text="from-local-service")

    upstream_app = web.Application()
    upstream_app.router.add_get("/ping", hello_handler)

    seen_registrations: list[str | None] = []
    seen_responses: list[int] = []
    connection_num = 0
    heartbeat_acked = asyncio.Event()
    second_done = asyncio.Event()

    async def mock_relay_ws(request: web.Request) -> web.WebSocketResponse:
        nonlocal connection_num
        connection_num += 1
        current = connection_num

        ws = web.WebSocketResponse()
        await ws.prepare(request)
        reg_msg = await ws.receive_str()
        reg_req = decode_registration_request(reg_msg)
        seen_registrations.append(reg_req.subdomain)

        assigned = reg_req.subdomain or "lucky-otter-42"
        await ws.send_str(
            encode_registration_response(
                RegistrationResponse(
                    ok=True,
                    url=f"https://{assigned}.devdoor.dev",
                    subdomain=assigned,
                )
            )
        )

        if current == 1:
            # Verify heartbeat exchange then drop abruptly to trigger reconnect
            hb = await ws.receive_bytes()
            hb_frame = decode_frame(hb)
            assert hb_frame.frame_type == FrameType.HEARTBEAT
            await ws.send_bytes(encode_frame(encode_heartbeat(12345, ack=True)))
            heartbeat_acked.set()
            await ws.close(code=1011, message=b"transient drop")
            return ws

        # On second connection, drive an HTTP request through the tunnel
        await ws.send_bytes(
            encode_frame(
                encode_stream_open_request(
                    1,
                    StreamOpenRequest(
                        kind="http",
                        method="GET",
                        raw_path="/ping",
                        headers=(("Host", f"{assigned}.devdoor.dev"),),
                    ),
                )
            )
        )
        await ws.send_bytes(encode_frame(BinaryFrame(stream_id=1, frame_type=FrameType.END)))

        while True:
            msg = await ws.receive()
            if msg.type != aiohttp.WSMsgType.BINARY:
                break
            frame = decode_frame(msg.data)
            if frame.frame_type == FrameType.STREAM_OPEN:
                open_resp = decode_stream_open(frame)
                assert isinstance(open_resp, StreamOpenResponse)
                seen_responses.append(open_resp.status)
            elif frame.frame_type == FrameType.END:
                second_done.set()
                break
        await ws.close()
        return ws

    relay_app = web.Application()
    relay_app.router.add_get("/ws/tunnel", mock_relay_ws)

    async with _run_app(upstream_app) as upstream_port, _run_app(relay_app) as relay_port:
        router = Router.from_project(
            ProjectConfig(services=[ServiceConfig(domain="local.test", port=upstream_port)])
        )
        bus = TrafficEventBus()
        forwarder = Forwarder(bus)
        client = TunnelClient(
            config=TunnelConfig(
                relay_url=f"http://127.0.0.1:{relay_port}",
                token="dd_tok",
                heartbeat_interval=0.05,
                watchdog_timeout=5.0,
                backoff_base=0.02,
                backoff_max=0.05,
            ),
            router=router,
            forwarder=forwarder,
            event_bus=bus,
        )

        runner_task = asyncio.create_task(client.run())
        try:
            await asyncio.wait_for(heartbeat_acked.wait(), timeout=3.0)
            await asyncio.wait_for(second_done.wait(), timeout=3.0)
        finally:
            client.request_stop()
            await asyncio.wait_for(runner_task, timeout=3.0)
            await forwarder.close()

    # Initial registration sent ""; reconnect remembered relay-assigned random subdomain!
    assert seen_registrations[0] == ""
    assert seen_registrations[1] == "lucky-otter-42"
    assert seen_responses == [200]


@pytest.mark.parametrize(
    "close_code",
    [
        CLOSE_TTL_EXPIRED,
        CLOSE_TUNNEL_DROPPED,
        CLOSE_AUTH_REVOKED,
        CLOSE_PROTOCOL_ERROR,
    ],
)
async def test_tunnel_client_exits_without_retry_on_terminal_close_codes(close_code: int) -> None:
    attempts = 0

    async def relay_ws(request: web.Request) -> web.WebSocketResponse:
        nonlocal attempts
        attempts += 1
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.receive_str()
        await ws.send_str(
            encode_registration_response(
                RegistrationResponse(ok=True, url="https://t.devdoor.dev", subdomain="t")
            )
        )
        await ws.close(code=close_code, message=b"terminal")
        return ws

    relay_app = web.Application()
    relay_app.router.add_get("/ws/tunnel", relay_ws)

    async with _run_app(relay_app) as relay_port:
        router = Router.from_project(
            ProjectConfig(services=[ServiceConfig(domain="local.test", port=3000)])
        )
        bus = TrafficEventBus()
        forwarder = Forwarder(bus)
        client = TunnelClient(
            config=TunnelConfig(
                relay_url=f"http://127.0.0.1:{relay_port}",
                token="dd_tok",
                backoff_base=0.01,
            ),
            router=router,
            forwarder=forwarder,
            event_bus=bus,
        )
        try:
            with pytest.raises(TunnelTerminatedError) as exc_info:
                await asyncio.wait_for(client.run(), timeout=2.0)
            assert exc_info.value.close_code == close_code
            assert attempts == 1
        finally:
            await forwarder.close()


async def test_tunnel_client_exits_without_retry_on_registration_rejection() -> None:
    attempts = 0

    async def relay_ws(request: web.Request) -> web.WebSocketResponse:
        nonlocal attempts
        attempts += 1
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        await ws.receive_str()
        await ws.send_str(
            encode_registration_response(
                RegistrationResponse(ok=False, error="subdomain reserved by another user")
            )
        )
        await ws.close()
        return ws

    relay_app = web.Application()
    relay_app.router.add_get("/ws/tunnel", relay_ws)

    async with _run_app(relay_app) as relay_port:
        router = Router.from_project(
            ProjectConfig(services=[ServiceConfig(domain="local.test", port=3000)])
        )
        bus = TrafficEventBus()
        forwarder = Forwarder(bus)
        client = TunnelClient(
            config=TunnelConfig(
                relay_url=f"http://127.0.0.1:{relay_port}",
                token="dd_tok",
                subdomain="taken-sub",
                backoff_base=0.01,
            ),
            router=router,
            forwarder=forwarder,
            event_bus=bus,
        )
        try:
            with pytest.raises(TunnelRejectionError, match="reserved"):
                await asyncio.wait_for(client.run(), timeout=2.0)
            assert attempts == 1
        finally:
            await forwarder.close()
