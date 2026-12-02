# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import cast

import aiohttp
import pytest
from aiohttp import web
from textual.widgets import DataTable, Input, Static, TextArea
from typer.testing import CliRunner

from devdoor.cli.app import app as cli_app
from devdoor.core.config import ProjectConfig, ServiceConfig, resolve_paths
from devdoor.core.engine import DevDoorEngine
from devdoor.core.events import TrafficEventBus
from devdoor.core.router import Router
from devdoor.inspector.daemon_hook import attach_inspector_to_engine
from devdoor.inspector.replay import ReplayService
from devdoor.inspector.store import InspectorStore
from devdoor.proxy.forwarder import Forwarder
from devdoor.tui.inspector_app import InspectorApp, ShareTunnelStatus, run_share_tui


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


async def test_inspector_tui_pilot_live_events_filter_secrets_tabs_and_replay(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "tui-home"))
    paths = resolve_paths()

    replay_hits: list[bytes] = []

    async def target_handler(request: web.Request) -> web.Response:
        body = await request.read()
        replay_hits.append(body)
        return web.json_response({"replayed": True}, status=201)

    upstream = web.Application()
    upstream.router.add_route("*", "/{tail:.*}", target_handler)

    bus = TrafficEventBus()
    forwarder = Forwarder(bus)
    banner_state = ShareTunnelStatus(
        url="https://demo.devdoor.dev",
        target="127.0.0.1:0",
        status="connected",
    )

    async with _run_upstream(upstream) as port, InspectorStore(paths=paths) as store:
        banner_state.target = f"127.0.0.1:{port}"
        ex1 = bus.emit_exchange(
            source="tunnel",
            host="demo.devdoor.dev",
            method="POST",
            path="/webhooks/pay",
            target_port=port,
            status=200,
            duration_ms=4.2,
            req_headers=(
                ("Authorization", "Bearer top-secret-token"),
                ("Content-Type", "application/json"),
            ),
            resp_headers=(("Set-Cookie", "sid=secret-cookie"),),
            req_body_preview=b'{"amount":500}',
            resp_body_preview=b'{"ok":true}',
        )
        ex2 = bus.emit_exchange(
            source="local",
            host="app.test",
            method="GET",
            path="/health",
            target_port=port,
            status=200,
            duration_ms=1.1,
        )
        await store.save_exchange(ex1)
        await store.save_exchange(ex2)

        replay = ReplayService(store=store, forwarder=forwarder, event_bus=bus)
        tui = InspectorApp(
            store=store,
            event_bus=bus,
            replay_service=replay,
            paths=paths,
            tunnel_status=banner_state,
        )

        try:
            async with tui.run_test(size=(120, 36)) as pilot:
                await pilot.pause(0.1)

                banner_text = str(tui.query_one("#tunnel-banner").render())
                assert "https://demo.devdoor.dev" in banner_text
                assert "connected" in banner_text

                table = cast(DataTable[str], tui.query_one("#exchange-table", DataTable))
                assert table.row_count == 2

                # Select ex1 (second row in newest-first order) and verify redaction on Request/cURL
                await pilot.press("down")
                await pilot.pause(0.05)
                req_text = str(tui.query_one("#req-view", Static).render())
                curl_text = str(tui.query_one("#curl-view", Static).render())
                assert "/webhooks/pay" in req_text
                assert "top-secret-token" not in req_text
                assert "[REDACTED]" in req_text
                assert "top-secret-token" not in curl_text

                # Toggle secrets (`s`) -> reveals raw Authorization header cleanly
                await pilot.press("s")
                await pilot.pause(0.05)
                req_revealed = str(tui.query_one("#req-view", Static).render())
                curl_revealed = str(tui.query_one("#curl-view", Static).render())
                assert "Bearer top-secret-token" in req_revealed
                assert "Bearer top-secret-token" in curl_revealed

                # Toggle back (`s`) and filter using `/`
                await pilot.press("s")
                await pilot.press("/")
                for ch in "pay":
                    await pilot.press(ch)
                await pilot.pause(0.05)
                assert len(tui.visible_exchanges) == 1
                assert tui.visible_exchanges[0].id == ex1.id

                # Replay (`r`) selected filtered item -> creates child exchange with status 201
                await pilot.press("escape")
                await pilot.press("r")
                for _ in range(30):
                    if replay_hits:
                        break
                    await asyncio.sleep(0.02)
                    await pilot.pause(0.02)
                assert replay_hits == [b'{"amount":500}']

                # Clear filter to view live updates + new incoming event
                filter_input = tui.query_one("#filter-input", Input)
                filter_input.value = ""
                await pilot.pause(0.05)

                bus.emit_exchange(
                    source="tunnel",
                    host="demo.devdoor.dev",
                    method="DELETE",
                    path="/orders/42",
                    target_port=port,
                    status=204,
                    duration_ms=2.0,
                )
                await pilot.pause(0.1)
                assert any(item.path == "/orders/42" for item in tui.all_exchanges)
                assert any(item.replayed_from_id == ex1.id for item in tui.all_exchanges)

                # Copy cURL (`c`) shortcut runs without error
                await pilot.press("c")
                await pilot.pause(0.05)

                # Edit & Replay (`e`) modal updates body and dispatches
                await pilot.press("e")
                await pilot.pause(0.05)
                body_area = tui.screen.query_one("#edit-body", TextArea)
                body_area.text = '{"edited":true}'
                await pilot.click("#btn-send")
                for _ in range(30):
                    if b'{"edited":true}' in replay_hits:
                        break
                    await asyncio.sleep(0.02)
                    await pilot.pause(0.02)
                assert b'{"edited":true}' in replay_hits

                # Clear history (`x`) confirmation modal removes all rows
                await pilot.press("x")
                await pilot.pause(0.05)
                await pilot.click("#btn-confirm-clear")
                await pilot.pause(0.1)
                assert tui.all_exchanges == ()
        finally:
            await forwarder.close()


async def test_attach_inspector_hook_and_share_tui_runner(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "hook-home"))
    paths = resolve_paths()

    bus = TrafficEventBus()
    router = Router.from_project(
        ProjectConfig(services=[ServiceConfig(domain="h.test", port=3000)])
    )
    forwarder = Forwarder(bus)
    extender, cleanup = attach_inspector_to_engine(paths, bus, router, forwarder)
    engine = DevDoorEngine(
        paths=paths,
        router=router,
        event_bus=bus,
        forwarder=forwarder,
        control_app_extender=extender,
        shutdown_callback=cleanup,
    )
    state = await engine.start()
    try:
        bus.emit_exchange(
            source="local",
            host="h.test",
            method="GET",
            path="/hook",
            target_port=3000,
            status=200,
            duration_ms=1.0,
        )
        await asyncio.sleep(0.08)
        async with (
            aiohttp.ClientSession() as client,
            client.get(
                f"{state.control_url}/_control/exchanges",
                headers={"Authorization": f"Bearer {state.token}"},
            ) as resp,
        ):
            assert resp.status == 200
            data = await resp.json()
            assert data["exchanges"][0]["path"] == "/hook"
    finally:
        await engine.stop()

    # Verify run_share_tui calls stop_callback when its InspectorApp exits
    stopped = False

    def _stop() -> None:
        nonlocal stopped
        stopped = True

    def _exit_immediately(app_inst: InspectorApp) -> None:
        app_inst.call_later(app_inst.exit)

    await run_share_tui(
        bus,
        _stop,
        router=router,
        paths=paths,
        tunnel_status=ShareTunnelStatus(
            url="https://s.devdoor.dev", target="127.0.0.1:3000", status="connected"
        ),
        on_app_ready=_exit_immediately,
    )
    assert stopped is True


def test_cli_inspect_command_registered(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "insp-cli"))
    captured: list[str] = []

    def fake_launch_inspect(*, domain: str | None = None, limit: int = 100) -> None:
        captured.append(f"{domain}:{limit}")

    monkeypatch.setattr("devdoor.cli.inspector.launch_inspect_tui", fake_launch_inspect)
    runner = CliRunner()
    res = runner.invoke(cli_app, ["inspect", "--domain", "app.test", "--limit", "25"])
    assert res.exit_code == 0, res.output
    assert captured == ["app.test:25"]
