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
from devdoor.core.config import resolve_paths
from devdoor.core.engine import DevDoorEngine
from devdoor.core.events import CapturedExchange, TrafficEventBus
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
