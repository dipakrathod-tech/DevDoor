from __future__ import annotations

import asyncio
import gzip
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import unused_port

from devdoor.core.config import ProjectConfig, RouteConfig, ServiceConfig
from devdoor.core.events import (
    MAX_BODY_CAPTURE_BYTES,
    BodyTapBuffer,
    TrafficEventBus,
    format_access_log,
    redact_headers,
)
from devdoor.core.router import Router
from devdoor.proxy.forwarder import Forwarder, wait_for_upstream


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


def test_event_bus_truncation_drop_oldest_redaction_and_log_modes() -> None:
    tap = BodyTapBuffer(max_bytes=MAX_BODY_CAPTURE_BYTES)
    half = b"a" * (MAX_BODY_CAPTURE_BYTES // 2)
    tap.write(half)
    tap.write(half)
    tap.write(b"extra-overflow-bytes")
    preview, truncated = tap.snapshot()
    assert len(preview) == MAX_BODY_CAPTURE_BYTES
    assert truncated is True

    bus = TrafficEventBus()
    slow_q = bus.subscribe(maxsize=2)
    for idx in range(4):
        bus.emit_exchange(
            source="local",
            host="app.test",
            method="POST",
            path=f"/hooks/{idx}",
            target_port=3000,
            status=200,
            duration_ms=1.5,
            req_headers=(("Authorization", "Bearer top-secret"), ("Content-Type", "text/plain")),
            resp_headers=(("Set-Cookie", "sid=secret"), ("X-Req", str(idx))),
            req_body_preview=b"req",
            resp_body_preview=b"resp",
            req_body_truncated=False,
            resp_body_truncated=False,
            log_mode="full",
        )

    assert bus.dropped_count == 2
    assert slow_q.qsize() == 2
    first_kept = slow_q.get_nowait()
    second_kept = slow_q.get_nowait()
    assert first_kept.path == "/hooks/2"
    assert second_kept.path == "/hooks/3"
    assert first_kept.body_truncated is False

    redacted = dict(redact_headers(first_kept.req_headers))
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["Content-Type"] == "text/plain"
    unredacted = dict(redact_headers(first_kept.req_headers, include_secrets=True))
    assert unredacted["Authorization"] == "Bearer top-secret"

    assert "/hooks/2" in (format_access_log(first_kept) or "")
    minimal = first_kept.model_copy(update={"log_mode": "minimal"})
    minimal_line = format_access_log(minimal)
    assert minimal_line is not None
    assert "app.test" in minimal_line
    assert "/hooks/2" not in minimal_line
    assert "POST" not in minimal_line
    off_mode = first_kept.model_copy(update={"log_mode": "off"})
    assert format_access_log(off_mode) is None

    bus.unsubscribe(slow_q)


async def test_forwarder_streams_sse_live_without_buffering() -> None:
    release_second_chunk = asyncio.Event()

    async def sse_handler(request: web.Request) -> web.StreamResponse:
        resp = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-cache",
            },
        )
        await resp.prepare(request)
        await resp.write(b"data: first-event\n\n")
        await release_second_chunk.wait()
        await resp.write(b"data: second-event\n\n")
        await resp.write_eof()
        return resp

    upstream_app = web.Application()
    upstream_app.router.add_get("/stream", sse_handler)

    async with _run_app(upstream_app) as upstream_port:
        router = Router.from_project(
            ProjectConfig(services=[ServiceConfig(domain="sse.test", port=upstream_port)])
        )
        bus = TrafficEventBus()
        forwarder = Forwarder(bus)

        async def proxy_entry(request: web.Request) -> web.StreamResponse:
            match = router.match(request.host, request.raw_path)
            assert match is not None
            return await forwarder.handle_request(request, match)

        proxy_app = web.Application(client_max_size=0)
        proxy_app.router.add_route("*", "/{tail:.*}", proxy_entry)

        try:
            async with (
                _run_app(proxy_app) as proxy_port,
                aiohttp.ClientSession() as client,
                client.get(
                    f"http://127.0.0.1:{proxy_port}/stream",
                    headers={"Host": "sse.test"},
                ) as resp,
            ):
                assert resp.status == 200
                first = await asyncio.wait_for(resp.content.readany(), timeout=2.0)
                assert b"first-event" in first
                release_second_chunk.set()
                rest = await asyncio.wait_for(resp.content.read(), timeout=2.0)
                assert b"second-event" in rest
        finally:
            await forwarder.close()


async def test_forwarder_multimegabyte_streaming_headers_gzip_and_cookie_isolation() -> None:
    seen_requests: list[tuple[str, str, dict[str, str], int]] = []

    async def echo_handler(request: web.Request) -> web.Response:
        body = await request.read()
        seen_requests.append((request.method, request.raw_path, dict(request.headers), len(body)))
        if request.path == "/gzip":
            payload = gzip.compress(b"compressed-payload-ok")
            return web.Response(
                body=payload,
                headers={"Content-Encoding": "gzip", "Content-Type": "text/plain"},
            )
        if request.path == "/big":
            size = 2 * 1024 * 1024
            return web.Response(
                body=b"z" * size,
                headers={"Content-Type": "application/octet-stream"},
            )
        return web.Response(
            text="ok",
            headers={
                "Set-Cookie": "session=secret-123; Path=/",
                "Keep-Alive": "timeout=5",
                "Connection": "X-Upstream-Hop",
                "X-Upstream-Hop": "drop-me",
            },
        )

    upstream_app = web.Application(client_max_size=10 * 1024 * 1024)
    upstream_app.router.add_route("*", "/{tail:.*}", echo_handler)

    async with _run_app(upstream_app) as upstream_port:
        router = Router.from_project(
            ProjectConfig(
                services=[
                    ServiceConfig(
                        domain="app.test",
                        port=upstream_port,
                        routes=[RouteConfig(path="/api", port=upstream_port, strip_prefix=True)],
                    )
                ]
            )
        )
        bus = TrafficEventBus()
        events_q = bus.subscribe()
        forwarder = Forwarder(bus)

        async def proxy_entry(request: web.Request) -> web.StreamResponse:
            match = router.match(request.host, request.raw_path)
            assert match is not None
            return await forwarder.handle_request(request, match)

        proxy_app = web.Application(client_max_size=0)
        proxy_app.router.add_route("*", "/{tail:.*}", proxy_entry)

        try:
            async with _run_app(proxy_app) as proxy_port:
                async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as client:
                    # 1. Host preservation, path strip, hop-by-hop strip, cookie isolation
                    async with client.get(
                        f"http://127.0.0.1:{proxy_port}/api/users?page=3",
                        headers={
                            "Host": "app.test",
                            "Proxy-Authorization": "secret",
                            "Connection": "X-Client-Hop",
                            "X-Client-Hop": "drop-client",
                        },
                    ) as r1:
                        assert r1.status == 200
                        assert "Keep-Alive" not in r1.headers
                        assert "X-Upstream-Hop" not in r1.headers

                    async with client.get(
                        f"http://127.0.0.1:{proxy_port}/check-cookie",
                        headers={"Host": "app.test"},
                    ) as r2:
                        assert r2.status == 200

                    # 2. Compressed response stays intact (auto_decompress=False in Forwarder)
                    async with (
                        aiohttp.ClientSession(auto_decompress=False) as raw_client,
                        raw_client.get(
                            f"http://127.0.0.1:{proxy_port}/gzip",
                            headers={"Host": "app.test", "Accept-Encoding": "gzip"},
                        ) as r3,
                    ):
                        raw_gz = await r3.read()
                        assert r3.headers.get("Content-Encoding") == "gzip"
                        assert gzip.decompress(raw_gz) == b"compressed-payload-ok"

                    # 3. 2 MiB streaming payload capped cleanly at 1 MiB in TrafficEventBus
                    big_req = b"q" * (2 * 1024 * 1024)
                    async with client.post(
                        f"http://127.0.0.1:{proxy_port}/big",
                        headers={"Host": "app.test"},
                        data=big_req,
                    ) as r4:
                        big_resp = await r4.read()
                        assert len(big_resp) == 2 * 1024 * 1024

                # Inspect captured upstream headers & paths
                assert seen_requests[0][1] == "/users?page=3"
                req0_headers = {k.lower(): v for k, v in seen_requests[0][2].items()}
                assert req0_headers["host"] == "app.test"
                assert "proxy-authorization" not in req0_headers
                assert "x-client-hop" not in req0_headers
                assert req0_headers["x-forwarded-host"] == "app.test"
                assert "x-forwarded-for" in req0_headers

                req1_headers = {k.lower(): v for k, v in seen_requests[1][2].items()}
                assert "cookie" not in req1_headers

                captured = [events_q.get_nowait() for _ in range(4)]
                big_event = captured[3]
                assert big_event.req_body_truncated is True
                assert big_event.resp_body_truncated is True
                assert big_event.body_truncated is True
                assert len(big_event.req_body_preview) == MAX_BODY_CAPTURE_BYTES
                assert len(big_event.resp_body_preview) == MAX_BODY_CAPTURE_BYTES
        finally:
            await forwarder.close()


async def test_forwarder_cors_override_upstream_502_and_wait_for_upstream() -> None:
    upstream_hits = 0

    async def api_handler(request: web.Request) -> web.Response:
        nonlocal upstream_hits
        upstream_hits += 1
        return web.Response(
            text="ok",
            headers={"Access-Control-Allow-Origin": "https://wrong.example"},
        )

    upstream_app = web.Application()
    upstream_app.router.add_route("*", "/{tail:.*}", api_handler)
    closed_port = unused_port()

    async with _run_app(upstream_app) as live_port:
        router = Router.from_project(
            ProjectConfig(
                cors=True,
                services=[
                    ServiceConfig(domain="cors.test", port=live_port),
                    ServiceConfig(domain="down.test", port=closed_port),
                ],
            )
        )
        bus = TrafficEventBus()
        q = bus.subscribe()
        forwarder = Forwarder(bus)

        async def proxy_entry(request: web.Request) -> web.StreamResponse:
            match = router.match(request.host, request.raw_path)
            assert match is not None
            return await forwarder.handle_request(request, match)

        proxy_app = web.Application(client_max_size=0)
        proxy_app.router.add_route("*", "/{tail:.*}", proxy_entry)

        try:
            async with _run_app(proxy_app) as proxy_port:
                async with aiohttp.ClientSession() as client:
                    # Preflight OPTIONS handled directly without reaching upstream
                    async with client.options(
                        f"http://127.0.0.1:{proxy_port}/v1/data",
                        headers={
                            "Host": "cors.test",
                            "Origin": "http://localhost:5173",
                            "Access-Control-Request-Method": "POST",
                        },
                    ) as pre:
                        assert pre.status == 204
                        assert pre.headers["Access-Control-Allow-Origin"] == "http://localhost:5173"
                        assert pre.headers["Access-Control-Allow-Headers"] != "*"
                        assert "Authorization" in pre.headers["Access-Control-Allow-Headers"]
                        assert pre.headers["Access-Control-Max-Age"] == "86400"
                        assert upstream_hits == 0

                    # Explicit Access-Control-Request-Headers is reflected back verbatim
                    async with client.options(
                        f"http://127.0.0.1:{proxy_port}/v1/data",
                        headers={
                            "Host": "cors.test",
                            "Origin": "http://localhost:5173",
                            "Access-Control-Request-Method": "POST",
                            "Access-Control-Request-Headers": "X-Custom-Token",
                        },
                    ) as pre_custom:
                        assert pre_custom.status == 204
                        assert (
                            pre_custom.headers["Access-Control-Allow-Headers"] == "X-Custom-Token"
                        )

                    # Normal CORS response replaces upstream Access-Control-* headers
                    async with client.get(
                        f"http://127.0.0.1:{proxy_port}/v1/data",
                        headers={"Host": "cors.test", "Origin": "http://localhost:5173"},
                    ) as resp:
                        assert resp.status == 200
                        assert (
                            resp.headers["Access-Control-Allow-Origin"] == "http://localhost:5173"
                        )
                        assert resp.headers["Access-Control-Allow-Credentials"] == "true"
                        assert upstream_hits == 1

                    # Closed upstream port -> 502 Bad Gateway with X-DevDoor-Error header
                    async with client.get(
                        f"http://127.0.0.1:{proxy_port}/health",
                        headers={"Host": "down.test"},
                    ) as down_resp:
                        assert down_resp.status == 502
                        assert down_resp.headers["X-DevDoor-Error"] == "upstream-down"

                events = [q.get_nowait() for _ in range(4)]
                assert events[3].status == 502
        finally:
            await forwarder.close()

    # wait_for_upstream succeeds when port opens shortly and raises TimeoutError when closed
    with pytest.raises(TimeoutError):
        await wait_for_upstream(unused_port(), timeout=0.15, poll_interval=0.03)

    delayed_app = web.Application()
    delayed_runner = web.AppRunner(delayed_app)
    await delayed_runner.setup()
    target_port = unused_port()

    async def _start_delayed() -> None:
        await asyncio.sleep(0.08)
        site = web.TCPSite(delayed_runner, "127.0.0.1", target_port)
        await site.start()

    starter = asyncio.create_task(_start_delayed())
    try:
        await wait_for_upstream(target_port, timeout=2.0, poll_interval=0.02)
        await starter
    finally:
        await delayed_runner.cleanup()


async def test_forwarder_bridges_bidirectional_websocket() -> None:
    async def ws_echo(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:
            if msg.type == aiohttp.WSMsgType.TEXT:
                await ws.send_str(f"echo:{msg.data}")
            elif msg.type == aiohttp.WSMsgType.BINARY:
                await ws.send_bytes(b"bin:" + msg.data)
        return ws

    upstream_app = web.Application()
    upstream_app.router.add_get("/ws", ws_echo)

    async with _run_app(upstream_app) as upstream_port:
        router = Router.from_project(
            ProjectConfig(services=[ServiceConfig(domain="ws.test", port=upstream_port)])
        )
        bus = TrafficEventBus()
        q = bus.subscribe()
        forwarder = Forwarder(bus)

        async def proxy_entry(request: web.Request) -> web.StreamResponse:
            match = router.match(request.host, request.raw_path)
            assert match is not None
            return await forwarder.handle_request(request, match)

        proxy_app = web.Application(client_max_size=0)
        proxy_app.router.add_route("*", "/{tail:.*}", proxy_entry)

        try:
            async with (
                _run_app(proxy_app) as proxy_port,
                aiohttp.ClientSession() as client,
                client.ws_connect(
                    f"http://127.0.0.1:{proxy_port}/ws",
                    headers={"Host": "ws.test"},
                ) as ws,
            ):
                await ws.send_str("hello")
                assert await ws.receive_str() == "echo:hello"
                await ws.send_bytes(b"\x01\x02")
                assert await ws.receive_bytes() == b"bin:\x01\x02"
                await ws.close()

            ev = await asyncio.wait_for(q.get(), timeout=2.0)
            assert ev.status == 101
            assert ev.path == "/ws"
        finally:
            await forwarder.close()
