# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web
from typer.testing import CliRunner

from devdoor.cli.app import app
from devdoor.cli.inspector import follow_logs
from devdoor.core.config import ProjectConfig, ServiceConfig, resolve_paths
from devdoor.core.engine import DevDoorEngine
from devdoor.core.events import CapturedExchange, TrafficEventBus
from devdoor.core.router import Router
from devdoor.inspector.curl import build_curl_command
from devdoor.inspector.daemon_hook import create_inspector_control_extender
from devdoor.inspector.replay import ReplayService
from devdoor.inspector.store import InspectorStore
from devdoor.proxy.forwarder import Forwarder


@asynccontextmanager
async def _run_upstream(web_app: web.Application) -> AsyncGenerator[int]:
    runner = web.AppRunner(web_app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    assert runner.addresses
    port = int(runner.addresses[0][1])
    try:
        yield port
    finally:
        await runner.cleanup()


def test_build_curl_command_escaping_and_secret_redaction() -> None:
    ex = CapturedExchange(
        id="0001",
        created_at_ms=1700000000000,
        source="tunnel",
        host="hooks.devdoor.dev",
        method="POST",
        path="/pay?a=1&b=it's",
        target_port=8080,
        status=200,
        duration_ms=4.5,
        req_headers=(
            ("Authorization", "Bearer super-secret"),
            ("Cookie", "sid=xyz"),
            ("X-Api-Key", "key-999"),
            ("Content-Type", "application/json"),
        ),
        req_body_preview=b'{"note":"it\'s $(safe)"}',
    )

    posix_redacted = build_curl_command(ex, reveal_secrets=False, shell="posix")
    assert "super-secret" not in posix_redacted
    assert "sid=xyz" not in posix_redacted
    assert "key-999" not in posix_redacted
    assert "[REDACTED]" in posix_redacted
    assert "https://hooks.devdoor.dev/pay?a=1&b=it" in posix_redacted
    assert "application/json" in posix_redacted

    posix_revealed = build_curl_command(ex, reveal_secrets=True, shell="posix")
    assert "Bearer super-secret" in posix_revealed

    ps_cmd = build_curl_command(ex, reveal_secrets=False, shell="powershell")
    assert "curl.exe" in ps_cmd
    assert "super-secret" not in ps_cmd
    assert "it''s" in ps_cmd


async def test_inspector_control_endpoints_replay_and_logs_ws(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "insp-ctl-home"))
    paths = resolve_paths()

    upstream_hits: list[bytes] = []

    async def webhook(request: web.Request) -> web.Response:
        upstream_hits.append(await request.read())
        return web.json_response({"ok": True}, status=201)

    upstream = web.Application()
    upstream.router.add_route("*", "/{tail:.*}", webhook)

    bus = TrafficEventBus()
    forwarder = Forwarder(bus)

    async with _run_upstream(upstream) as port, InspectorStore(paths=paths) as store:
        stop_writer = store.start_bus_writer(bus)
        replay = ReplayService(store=store, forwarder=forwarder, event_bus=bus)
        extender = create_inspector_control_extender(store, replay)
        engine = DevDoorEngine(
            paths=paths,
            event_bus=bus,
            forwarder=forwarder,
            control_app_extender=extender,
        )
        state = await engine.start()
        headers = {"Authorization": f"Bearer {state.token}"}

        try:
            ex = bus.emit_exchange(
                source="local",
                host="app.test",
                method="POST",
                path="/items",
                target_port=port,
                status=200,
                duration_ms=2.0,
                req_headers=(("Content-Type", "application/json"),),
                req_body_preview=b'{"item":1}',
                log_mode="full",
            )
            trunc = bus.emit_exchange(
                source="local",
                host="other.test",
                method="POST",
                path="/huge",
                target_port=port,
                status=200,
                duration_ms=3.0,
                req_body_preview=b"half",
                req_body_truncated=True,
                log_mode="minimal",
            )

            # Wait briefly for bus writer to commit both rows
            for _ in range(30):
                if len(await store.list_exchanges()) >= 2:
                    break
                await asyncio.sleep(0.02)

            async with aiohttp.ClientSession() as client:
                # Unauthorized rejected cleanly
                async with client.get(f"{state.control_url}/_control/exchanges") as unauth:
                    assert unauth.status == 401

                # Filtered list & single get
                async with client.get(
                    f"{state.control_url}/_control/exchanges",
                    params={"host": "app.test"},
                    headers=headers,
                ) as listed:
                    assert listed.status == 200
                    items = (await listed.json())["exchanges"]
                    assert len(items) == 1
                    assert items[0]["id"] == ex.id

                async with client.get(
                    f"{state.control_url}/_control/exchanges/{ex.id}",
                    headers=headers,
                ) as detail:
                    assert detail.status == 200
                    assert (await detail.json())["path"] == "/items"

                # Truncated exchange replay -> 409 Conflict
                async with client.post(
                    f"{state.control_url}/_control/replay/{trunc.id}",
                    headers=headers,
                ) as conflict:
                    assert conflict.status == 409

                # Normal replay hits live upstream server & records child
                async with client.post(
                    f"{state.control_url}/_control/replay/{ex.id}",
                    json={"body": '{"item":99}'},
                    headers=headers,
                ) as rep:
                    assert rep.status == 200
                    rep_json = await rep.json()
                    assert rep_json["replayed_from_id"] == ex.id
                    assert rep_json["status"] == 201
                assert upstream_hits == [b'{"item":99}']

                # Follow live WS logs helper filters optional domain and stops cleanly
                stop_follow = asyncio.Event()
                follow_lines: list[str] = []
                follow_task = asyncio.create_task(
                    follow_logs(
                        domain="app.test",
                        paths=paths,
                        stop_event=stop_follow,
                        output_fn=follow_lines.append,
                    )
                )
                await asyncio.sleep(0.1)
                bus.emit_exchange(
                    source="local",
                    host="other.test",
                    method="GET",
                    path="/ignored",
                    target_port=port,
                    status=200,
                    duration_ms=1.0,
                    log_mode="full",
                )
                bus.emit_exchange(
                    source="local",
                    host="app.test",
                    method="GET",
                    path="/followed",
                    target_port=port,
                    status=204,
                    duration_ms=1.0,
                    log_mode="full",
                )
                for _ in range(30):
                    if any("/followed" in line for line in follow_lines):
                        break
                    await asyncio.sleep(0.02)
                stop_follow.set()
                await asyncio.wait_for(follow_task, timeout=2.0)
                assert any("/followed" in line for line in follow_lines)
                assert not any("/ignored" in line for line in follow_lines)

                # Clear exchanges endpoint
                async with client.delete(
                    f"{state.control_url}/_control/exchanges",
                    headers=headers,
                ) as cleared:
                    assert cleared.status == 200
                    assert (await cleared.json())["deleted"] >= 2
        finally:
            await stop_writer()
            await engine.stop()


def test_cli_logs_validation_filtering_and_flush(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "logs-cli-home"))
    paths = resolve_paths()

    bus = TrafficEventBus()

    async def _seed() -> None:
        async with InspectorStore(paths=paths) as store:
            await store.save_exchange(
                bus.emit_exchange(
                    source="local",
                    host="app.test",
                    method="GET",
                    path="/visible",
                    target_port=3000,
                    status=200,
                    duration_ms=2.0,
                    log_mode="full",
                )
            )
            await store.save_exchange(
                bus.emit_exchange(
                    source="local",
                    host="quiet.test",
                    method="GET",
                    path="/hidden-by-off",
                    target_port=3000,
                    status=200,
                    duration_ms=2.0,
                    log_mode="off",
                )
            )

    asyncio.run(_seed())
    runner = CliRunner()

    # Invalid flag combinations
    assert runner.invoke(app, ["logs", "--flush", "--follow"]).exit_code != 0
    assert runner.invoke(app, ["logs", "app.test", "--flush"]).exit_code != 0

    out_all = runner.invoke(app, ["logs"])
    assert out_all.exit_code == 0, out_all.output
    assert "/visible" in out_all.output
    assert "/hidden-by-off" not in out_all.output

    out_flush = runner.invoke(app, ["logs", "--flush", "--yes"])
    assert out_flush.exit_code == 0
    assert "No logs" in runner.invoke(app, ["logs"]).output


async def test_replay_control_validates_inputs_ports_and_store_batch_prunes(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "sec-ctrl-home"))
    paths = resolve_paths()
    bus = TrafficEventBus()
    router = Router.from_project(
        ProjectConfig(services=[ServiceConfig(domain="ctrl.test", port=3000)])
    )
    forwarder = Forwarder(bus)
    async with InspectorStore(paths=paths) as store:
        stop_writer = store.start_bus_writer(bus)
        replay = ReplayService(store=store, forwarder=forwarder, event_bus=bus)
        extender = create_inspector_control_extender(store, replay)
        engine = DevDoorEngine(
            paths=paths,
            router=router,
            event_bus=bus,
            forwarder=forwarder,
            control_app_extender=extender,
        )
        state = await engine.start()
        try:
            ex = bus.emit_exchange(
                source="local",
                host="ctrl.test",
                method="POST",
                path="/hook",
                target_port=3000,
                status=200,
                duration_ms=1.0,
                req_body_preview=b"ok",
            )
            await asyncio.sleep(0.08)
            ctrl_port = int(state.control_url.rsplit(":", 1)[1])
            headers = {"Authorization": f"Bearer {state.token}"}

            async with aiohttp.ClientSession() as client:
                # 1. Legitimate Vite virtual path /@vite/client must be allowed
                async def _vite_ok(_r: web.Request) -> web.Response:
                    return web.Response(text="export const hmr = true;")

                vite_up_app = web.Application()
                vite_up_app.router.add_route("*", "/@vite/client", _vite_ok)
                async with (
                    _run_upstream(vite_up_app) as vite_port,
                    client.post(
                        f"{state.control_url}/_control/replay/{ex.id}",
                        headers=headers,
                        json={"target_port": vite_port, "path": "/@vite/client"},
                    ) as vite_resp,
                ):
                    assert vite_resp.status == 200
                    vite_json = await vite_resp.json()
                    assert vite_json["status"] == 200

                # 2. Malformed, conflicting, non-UTF-8, and SSRF paths return 400
                for payload in (
                    {"body_b64": "not-valid-base64!@#"},
                    {"body": "hi", "body_b64": "aGk="},
                    {"headers": [["Valid", "ok"], "not-a-pair"]},
                    {"headers": [["Bad Header", "val"]]},
                    {"target_port": 70000},
                    {"target_port": 0},
                    {"target_port": ctrl_port},
                    {"path": "@evil.example/steal"},
                    {"path": "//evil.example/steal"},
                    {"path": "/bad#frag"},
                    {"path": "/bad\tpath"},
                    {"path": "/bad\r\nInjected: 1"},
                ):
                    async with client.post(
                        f"{state.control_url}/_control/replay/{ex.id}",
                        headers=headers,
                        json=payload,
                    ) as bad_resp:
                        assert bad_resp.status == 400, (
                            f"Expected 400 for {payload}, got {bad_resp.status}"
                        )

                async with client.post(
                    f"{state.control_url}/_control/replay/{ex.id}",
                    headers=headers,
                    data=b"\xff\xfe\xfd",
                ) as bad_utf8:
                    assert bad_utf8.status == 400
                    assert (await bad_utf8.json())["error"] == "invalid_encoding"
        finally:
            await stop_writer()
            await engine.stop()
            await forwarder.close()

    # Batch pruning cuts write amplification (>=100 max_exchanges) and prunes cleanly on close
    batch_paths = resolve_paths(tmp_path / "batch-home")
    async with InspectorStore(paths=batch_paths, max_exchanges=100) as store:
        for i in range(110):
            await store.save_exchange(
                bus.emit_exchange(
                    source="local",
                    host="b.test",
                    method="GET",
                    path=f"/p/{i}",
                    target_port=3000,
                    status=200,
                    duration_ms=1.0,
                )
            )
    async with InspectorStore(paths=batch_paths, max_exchanges=100) as verify_store:
        assert len(await verify_store.list_exchanges(limit=500)) == 100


async def test_replay_service_log_modes_redaction_and_store_writer_resilience(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from devdoor.inspector.replay import ReplayValidationError

    async def up_handler(request: web.Request) -> web.Response:
        return web.Response(
            text="secret-payload",
            headers={"Set-Cookie": "sid=top-secret"},
        )

    up_app = web.Application()
    up_app.router.add_route("*", "/{tail:.*}", up_handler)

    paths = resolve_paths(tmp_path / "replay-modes-home")
    bus = TrafficEventBus()
    forwarder = Forwarder(bus)
    async with _run_upstream(up_app) as up_port, InspectorStore(paths=paths) as store:
        seed = bus.emit_exchange(
            source="local",
            host="app.test",
            method="POST",
            path="/hook",
            target_port=up_port,
            status=200,
            duration_ms=1.0,
            req_headers=(("Authorization", "Bearer seeded-secret"), ("Content-Type", "text/plain")),
            req_body_preview=b"hello",
        )
        await store.save_exchange(seed)

        # off route does not emit or store replay
        off_router = Router.from_project(
            ProjectConfig(services=[ServiceConfig(domain="app.test", port=up_port, log_mode="off")])
        )
        off_svc = ReplayService(store=store, forwarder=forwarder, event_bus=bus, router=off_router)
        off_child = await off_svc.replay(seed.id)
        assert off_child.log_mode == "off"
        assert await store.get_exchange(off_child.id) is None

        # minimal route strips headers & bodies on replay
        min_router = Router.from_project(
            ProjectConfig(
                services=[ServiceConfig(domain="app.test", port=up_port, log_mode="minimal")]
            )
        )
        min_svc = ReplayService(store=store, forwarder=forwarder, event_bus=bus, router=min_router)
        min_child = await min_svc.replay(seed.id)
        assert min_child.log_mode == "minimal"
        assert min_child.req_headers == ()
        assert min_child.resp_headers == ()
        assert min_child.req_body_preview == b""

        # full route redacts secret headers by default and rejects internal ports
        full_router = Router.from_project(
            ProjectConfig(
                services=[ServiceConfig(domain="app.test", port=up_port, log_mode="full")]
            )
        )
        full_svc = ReplayService(
            store=store,
            forwarder=forwarder,
            event_bus=bus,
            router=full_router,
            blocked_ports=(up_port,),
        )
        with pytest.raises(ReplayValidationError):
            await full_svc.replay(seed.id)

        unblocked_svc = ReplayService(
            store=store,
            forwarder=forwarder,
            event_bus=bus,
            router=full_router,
        )
        full_child = await unblocked_svc.replay(seed.id)
        assert dict(full_child.req_headers).get("Authorization") == "[REDACTED]"
        assert dict(full_child.resp_headers).get("Set-Cookie") == "[REDACTED]"

        # start_bus_writer survives one simulated write failure without stopping
        orig_save = store.save_exchange
        failed_once = False

        async def flaky_save(exchange: CapturedExchange) -> None:
            nonlocal failed_once
            if not failed_once:
                failed_once = True
                raise OSError("disk hiccup")
            await orig_save(exchange)

        monkeypatch.setattr(store, "save_exchange", flaky_save)
        stop_writer = store.start_bus_writer(bus)
        try:
            bus.emit_exchange(
                source="local",
                host="app.test",
                method="GET",
                path="/drop-once",
                target_port=up_port,
                status=200,
                duration_ms=1.0,
            )
            surviving = bus.emit_exchange(
                source="local",
                host="app.test",
                method="GET",
                path="/survived",
                target_port=up_port,
                status=200,
                duration_ms=1.0,
            )
            await asyncio.sleep(0.08)
            assert await store.get_exchange(surviving.id) is not None
        finally:
            await stop_writer()
            await forwarder.close()
