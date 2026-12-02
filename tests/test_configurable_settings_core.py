# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web
from pydantic import ValidationError

from devdoor.core.config import (
    DevDoorPaths,
    GlobalConfig,
    ProjectConfig,
    RegisteredService,
    RouteConfig,
    ServiceConfig,
    format_host_port,
    resolve_paths,
    save_global_config,
)
from devdoor.core.engine import DevDoorEngine, control_events_ws_url
from devdoor.core.events import TrafficEventBus
from devdoor.core.protocol import (
    BinaryFrame,
    FrameType,
    RegistrationResponse,
    StreamOpenRequest,
    StreamOpenResponse,
    decode_frame,
    decode_rst,
    decode_stream_open,
    encode_registration_response,
    encode_stream_open_request,
)
from devdoor.core.router import Router
from devdoor.inspector.replay import ReplayService
from devdoor.inspector.store import InspectorStore
from devdoor.proxy.forwarder import Forwarder
from devdoor.tunnel.client import TunnelClient, TunnelConfig
from devdoor.tunnel.mux import StreamMux


@asynccontextmanager
async def _run_http_server(
    app: web.Application,
    *,
    host: str = "127.0.0.1",
) -> AsyncGenerator[int]:
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, host, 0)
    await site.start()
    assert runner.addresses
    port = int(runner.addresses[0][1])
    try:
        yield port
    finally:
        await runner.cleanup()


def test_global_config_new_fields_normalization_and_collisions() -> None:
    cfg = GlobalConfig(
        default_tld="dev",
        cors_allowed_origins=["HTTPS://Web.Example.COM/"],
        control_port=19500,
        upstream_host="[::1]",
        connect_timeout_seconds=2.5,
        inspector_max_exchanges=250,
        domains={
            "api.dev": RegisteredService(
                domain="api.dev",
                port=8000,
                routes=[RouteConfig(path="/v2", port=8001, host="127.0.0.1")],
            )
        },
    )
    assert cfg.default_tld == ".dev"
    assert cfg.cors_allowed_origins == ["https://web.example.com"]
    assert cfg.control_port == 19500
    assert cfg.upstream_host == "::1"
    assert cfg.connect_timeout_seconds == pytest.approx(2.5)
    assert cfg.inspector_max_exchanges == 250

    with pytest.raises(ValidationError):
        GlobalConfig(http_port=10443, https_port=10443)
    with pytest.raises(ValidationError):
        GlobalConfig(http_port=10080, control_port=10080)
    with pytest.raises(ValidationError):
        GlobalConfig(https_port=10443, control_port=10443)
    with pytest.raises(ValidationError):
        GlobalConfig(control_port=True)
    with pytest.raises(ValidationError):
        GlobalConfig(default_tld="bad..tld")
    with pytest.raises(ValidationError):
        GlobalConfig(upstream_host="example.com/path")


def test_router_upstream_host_precedence_and_ipv6_formatting() -> None:
    assert format_host_port("::1", 8080) == "[::1]:8080"
    assert format_host_port("[::1]", 8080) == "[::1]:8080"
    assert format_host_port("127.0.0.1", 8080) == "127.0.0.1:8080"

    global_cfg = GlobalConfig(
        upstream_host="::1",
        domains={
            "app.test": RegisteredService(
                domain="app.test",
                port=3000,
                host="127.0.0.1",
                routes=[RouteConfig(path="/ws", port=4000, host="localhost")],
            ),
            "fallback.test": RegisteredService(domain="fallback.test", port=5000),
        },
    )
    router = Router.from_global(global_cfg)
    root_match = router.match("app.test", "/home")
    route_match = router.match("app.test", "/ws/stream")
    fallback_match = router.match("fallback.test", "/")
    assert root_match is not None and root_match.upstream_host == "127.0.0.1"
    assert route_match is not None and route_match.upstream_host == "localhost"
    assert fallback_match is not None and fallback_match.upstream_host == "::1"

    proj_router = Router.from_project(
        ProjectConfig(services=[ServiceConfig(domain="svc.test", port=7000)]),
        default_host="::1",
    )
    proj_match = proj_router.match("svc.test", "/")
    assert proj_match is not None and proj_match.upstream_host == "::1"


async def test_forwarder_cors_extra_local_tld_disallowed_preflight_and_reload() -> None:
    seen_preflights: list[str] = []

    async def upstream_handler(request: web.Request) -> web.Response:
        if request.method == "OPTIONS":
            seen_preflights.append(request.headers.get("Origin", ""))
        return web.Response(status=200, text=f"{request.method}:{request.path}")

    upstream_app = web.Application()
    upstream_app.router.add_route("*", "/{tail:.*}", upstream_handler)

    async with _run_http_server(upstream_app, host="127.0.0.1") as upstream_port:
        router = Router.from_project(
            ProjectConfig(
                services=[ServiceConfig(domain="api.dev", port=upstream_port, cors=True)],
                cors=True,
            ),
            default_host="localhost",
        )
        bus = TrafficEventBus()
        forwarder = Forwarder(bus, extra_local_tlds=(".dev",))

        async def proxy_entry(request: web.Request) -> web.StreamResponse:
            match = router.match(request.host, request.raw_path)
            assert match is not None
            return await forwarder.handle_request(request, match, source="local")

        proxy_app = web.Application()
        proxy_app.router.add_route("*", "/{tail:.*}", proxy_entry)

        try:
            async with (
                _run_http_server(proxy_app) as proxy_port,
                aiohttp.ClientSession() as client,
            ):
                base_url = f"http://127.0.0.1:{proxy_port}"

                # 1. With no explicit allowlist, custom local TLD (.dev) gets credentialed CORS
                async with client.options(
                    f"{base_url}/items",
                    headers={"Host": "api.dev", "Origin": "https://ui.dev:5173"},
                ) as resp:
                    assert resp.status == 204
                    assert resp.headers.get("Access-Control-Allow-Origin") == "https://ui.dev:5173"
                    assert resp.headers.get("Access-Control-Allow-Credentials") == "true"

                # 2. Setting explicit allowlist intercepts allowed origins and forwards disallowed
                forwarder.set_cors_allowed_origins(["https://app.example.com"])
                async with client.options(
                    f"{base_url}/items",
                    headers={"Host": "api.dev", "Origin": "https://app.example.com"},
                ) as resp:
                    assert resp.status == 204
                    assert (
                        resp.headers.get("Access-Control-Allow-Origin") == "https://app.example.com"
                    )

                async with client.options(
                    f"{base_url}/items",
                    headers={"Host": "api.dev", "Origin": "https://evil.example"},
                ) as resp:
                    assert resp.status == 200
                    assert await resp.text() == "OPTIONS:/items"
                assert seen_preflights == ["https://evil.example"]

                # 3. Dynamic reload replaces the allowlist cleanly
                forwarder.set_cors_allowed_origins(["https://portal.example.com"])
                async with client.options(
                    f"{base_url}/items",
                    headers={"Host": "api.dev", "Origin": "https://portal.example.com"},
                ) as resp:
                    assert resp.status == 204
                    assert (
                        resp.headers.get("Access-Control-Allow-Origin")
                        == "https://portal.example.com"
                    )
                async with client.options(
                    f"{base_url}/items",
                    headers={"Host": "api.dev", "Origin": "https://app.example.com"},
                ) as resp:
                    assert resp.status == 200
        finally:
            await forwarder.close()


async def test_stream_mux_http_proto_disallowed_preflight_and_midstream_rst() -> None:
    seen_protos: list[str | None] = []
    seen_preflight_origins: list[str] = []

    async def upstream_handler(request: web.Request) -> web.StreamResponse:
        seen_protos.append(request.headers.get("X-Forwarded-Proto"))
        if request.method == "OPTIONS":
            seen_preflight_origins.append(request.headers.get("Origin", ""))
            return web.Response(status=202, text="upstream-options")
        if request.path == "/drop":
            resp = web.StreamResponse(status=200, headers={"Content-Type": "text/plain"})
            await resp.prepare(request)
            await resp.write(b"part1")
            transport = request.transport
            assert transport is not None
            transport.close()
            return resp
        return web.Response(status=200, text="ok")

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", upstream_handler)

    async with _run_http_server(app) as upstream_port:
        router = Router.from_project(
            ProjectConfig(
                services=[ServiceConfig(domain="demo.devdoor.dev", port=upstream_port, cors=True)],
                cors=True,
            )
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
            public_domain="demo.devdoor.dev",
            upstream_proto="http",
            cors_allowed_origins=("https://allowed.example.com",),
        )

        async def _collect_stream(stream_id: int) -> list[BinaryFrame]:
            collected: list[BinaryFrame] = []
            while True:
                fr = await asyncio.wait_for(out_frames.get(), timeout=2.0)
                if fr.stream_id == stream_id:
                    collected.append(fr)
                    if fr.frame_type in {FrameType.END, FrameType.RST}:
                        return collected

        try:
            # 1. http relay scheme sets X-Forwarded-Proto: http
            await mux.handle_frame(
                encode_stream_open_request(
                    1,
                    StreamOpenRequest(
                        kind="http",
                        method="GET",
                        raw_path="/proto",
                        headers=(("Host", "demo.devdoor.dev"),),
                    ),
                )
            )
            await mux.handle_frame(BinaryFrame(stream_id=1, frame_type=FrameType.END))
            frames_1 = await _collect_stream(1)
            open_1 = decode_stream_open(frames_1[0])
            assert isinstance(open_1, StreamOpenResponse) and open_1.status == 200
            assert seen_protos[0] == "http"

            # 2. Disallowed origin OPTIONS passes through to upstream
            await mux.handle_frame(
                encode_stream_open_request(
                    3,
                    StreamOpenRequest(
                        kind="http",
                        method="OPTIONS",
                        raw_path="/check",
                        headers=(
                            ("Host", "demo.devdoor.dev"),
                            ("Origin", "https://evil.example"),
                        ),
                    ),
                )
            )
            await mux.handle_frame(BinaryFrame(stream_id=3, frame_type=FrameType.END))
            frames_3 = await _collect_stream(3)
            open_3 = decode_stream_open(frames_3[0])
            assert isinstance(open_3, StreamOpenResponse) and open_3.status == 202
            assert seen_preflight_origins == ["https://evil.example"]

            # 3. Mid-stream upstream abort emits RST without duplicate STREAM_OPEN
            await mux.handle_frame(
                encode_stream_open_request(
                    5,
                    StreamOpenRequest(
                        kind="http",
                        method="GET",
                        raw_path="/drop",
                        headers=(("Host", "demo.devdoor.dev"),),
                    ),
                )
            )
            await mux.handle_frame(BinaryFrame(stream_id=5, frame_type=FrameType.END))
            frames_5 = await _collect_stream(5)
            open_count = sum(1 for f in frames_5 if f.frame_type == FrameType.STREAM_OPEN)
            assert open_count == 1
            assert frames_5[-1].frame_type == FrameType.RST
            assert decode_rst(frames_5[-1])[0] == "upstream_error"
        finally:
            await mux.close_all()
            await forwarder.close()


async def test_tunnel_client_heartbeat_watchdog_expires_promptly_without_ack() -> None:
    async def silent_relay_ws(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        _ = await ws.receive()
        await ws.send_str(
            encode_registration_response(
                RegistrationResponse(
                    ok=True,
                    url="http://silent.127.0.0.1",
                    subdomain="silent",
                )
            )
        )
        # Never reply HEARTBEAT_ACK so watchdog fires within watchdog_timeout
        async for _msg in ws:
            pass
        return ws

    relay_app = web.Application()
    relay_app.router.add_get("/ws/tunnel", silent_relay_ws)

    reconnect_reasons: list[str] = []
    client_holder: list[TunnelClient] = []

    def _on_reconnecting(_attempt: int, _delay: float, reason: str) -> None:
        reconnect_reasons.append(reason)
        if client_holder:
            client_holder[0].request_stop()

    async with _run_http_server(relay_app) as relay_port:
        router = Router.from_project(
            ProjectConfig(services=[ServiceConfig(domain="local.test", port=65530)])
        )
        bus = TrafficEventBus()
        forwarder = Forwarder(bus)
        client = TunnelClient(
            config=TunnelConfig(
                relay_url=f"http://127.0.0.1:{relay_port}",
                token="dd_tok",
                subdomain="silent",
                target_domain="local.test",
                heartbeat_interval=0.04,
                watchdog_timeout=0.16,
                backoff_base=0.02,
                backoff_max=0.05,
                backoff_jitter=0.0,
            ),
            router=router,
            forwarder=forwarder,
            event_bus=bus,
            on_reconnecting=_on_reconnecting,
        )
        client_holder.append(client)
        try:
            await asyncio.wait_for(client.run(), timeout=3.0)
        finally:
            await forwarder.close()

    assert any("heartbeat" in reason.lower() for reason in reconnect_reasons)


async def test_engine_control_port_reload_cors_and_replay_follows_record_secrets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "engine-home"))
    paths: DevDoorPaths = resolve_paths()

    assert control_events_ws_url("http://127.0.0.1:9999/") == "ws://127.0.0.1:9999/_control/events"
    assert (
        control_events_ws_url("https://localhost:9443/ctrl/")
        == "wss://localhost:9443/ctrl/_control/events"
    )

    seen_auth_headers: list[str] = []

    async def api_handler(request: web.Request) -> web.Response:
        seen_auth_headers.append(request.headers.get("Authorization", ""))
        if request.method == "OPTIONS":
            return web.Response(status=200, text="upstream-options")
        return web.json_response({"ok": True})

    upstream_app = web.Application()
    upstream_app.router.add_route("*", "/{tail:.*}", api_handler)

    async with _run_http_server(upstream_app) as upstream_port:
        save_global_config(
            GlobalConfig(
                record_secrets=False,
                cors_allowed_origins=["https://old.example.com"],
                domains={
                    "app.test": RegisteredService(
                        domain="app.test",
                        port=upstream_port,
                        host="localhost",
                        cors=True,
                    )
                },
            ),
            paths=paths,
        )
        bus = TrafficEventBus()
        forwarder = Forwarder(bus, record_secrets=False)
        router = Router.from_global(GlobalConfig())
        engine = DevDoorEngine(
            paths=paths,
            router=router,
            event_bus=bus,
            forwarder=forwarder,
            control_port=0,
        )
        state = await engine.start()
        async with InspectorStore(paths=paths) as store:
            replay = ReplayService(
                store=store,
                forwarder=forwarder,
                event_bus=bus,
                router=router,
            )
            seed = bus.emit_exchange(
                source="local",
                host="app.test",
                method="GET",
                path="/secret",
                target_port=upstream_port,
                status=200,
                duration_ms=1.0,
                req_headers=(("Authorization", "Bearer top-secret-token"),),
            )
            await store.save_exchange(seed)

            replayed_masked = await replay.replay(
                seed.id,
                headers_override=(("Authorization", "Bearer top-secret-token"),),
            )
            assert dict(replayed_masked.req_headers)["Authorization"] == "[REDACTED]"

            # Update config and reload over control endpoint
            save_global_config(
                GlobalConfig(
                    record_secrets=True,
                    cors_allowed_origins=["https://new.example.com"],
                    domains={
                        "app.test": RegisteredService(
                            domain="app.test",
                            port=upstream_port,
                            host="localhost",
                            cors=True,
                        )
                    },
                ),
                paths=paths,
            )
            async with (
                aiohttp.ClientSession() as client,
                client.post(
                    f"{state.control_url}/_control/reload",
                    headers={"Authorization": f"Bearer {state.token}"},
                ) as resp,
            ):
                assert resp.status == 200
                payload = json.loads(await resp.text())
                assert payload["domains"] == ["app.test"]

            # Verify updated CORS origins behaviorally via forwarder + proxy endpoint
            async def proxy_entry(request: web.Request) -> web.StreamResponse:
                matched = router.match(request.host, request.raw_path)
                assert matched is not None
                return await forwarder.handle_request(request, matched, source="local")

            proxy_app = web.Application()
            proxy_app.router.add_route("*", "/{tail:.*}", proxy_entry)
            async with (
                _run_http_server(proxy_app) as proxy_port,
                aiohttp.ClientSession() as client,
                client.options(
                    f"http://127.0.0.1:{proxy_port}/secret",
                    headers={"Host": "app.test", "Origin": "https://new.example.com"},
                ) as opt_resp,
            ):
                assert opt_resp.status == 204
                assert (
                    opt_resp.headers.get("Access-Control-Allow-Origin") == "https://new.example.com"
                )

            replayed_revealed = await replay.replay(
                seed.id,
                headers_override=(("Authorization", "Bearer top-secret-token"),),
            )
            assert dict(replayed_revealed.req_headers)["Authorization"] == "Bearer top-secret-token"
        await engine.stop()
