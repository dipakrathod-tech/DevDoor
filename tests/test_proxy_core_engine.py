# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import ast
import asyncio
import json
import os
import stat
import sys
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import unused_port

from devdoor.core.config import (
    GlobalConfig,
    RegisteredService,
    RouteConfig,
    resolve_paths,
    save_global_config,
)
from devdoor.core.engine import (
    DaemonState,
    DevDoorEngine,
    build_detached_popen_kwargs,
    is_process_alive,
    is_spawned_process,
    launch_detached_process,
    load_daemon_state,
)
from devdoor.core.router import Router


async def test_engine_requires_bearer_auth_and_manages_daemon_state(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "home"))
    paths = resolve_paths()

    live_app = web.Application()
    live_runner = web.AppRunner(live_app)
    await live_runner.setup()
    live_site = web.TCPSite(live_runner, "127.0.0.1", 0)
    await live_site.start()
    assert live_runner.addresses
    live_port = int(live_runner.addresses[0][1])
    closed_port = unused_port()

    save_global_config(
        GlobalConfig(
            domains={
                "app.test": RegisteredService(
                    domain="app.test",
                    port=live_port,
                    routes=[RouteConfig(path="/api", port=closed_port)],
                )
            }
        ),
        paths=paths,
    )

    engine = DevDoorEngine(paths=paths)
    try:
        state = await engine.start()
        assert state.pid == os.getpid()
        assert state.control_url.startswith("http://127.0.0.1:")
        assert paths.daemon_file.exists()

        if os.name == "posix":
            assert stat.S_IMODE(paths.daemon_file.stat().st_mode) == 0o600

        loaded = load_daemon_state(paths)
        assert loaded == state

        auth_headers = {"Authorization": f"Bearer {state.token}"}
        async with aiohttp.ClientSession() as client:
            # Missing / invalid bearer token must be rejected
            for method, path in (
                ("GET", "/_control/status"),
                ("POST", "/_control/reload"),
                ("POST", "/_control/shutdown"),
                ("GET", "/_control/events"),
            ):
                async with client.request(method, f"{state.control_url}{path}") as unauth:
                    assert unauth.status == 401
                async with client.request(
                    method,
                    f"{state.control_url}{path}",
                    headers={"Authorization": "Bearer wrong-token"},
                ) as wrong:
                    assert wrong.status == 401

            # Authorized /_control/status reflects live vs closed upstream TCP health
            async with client.get(
                f"{state.control_url}/_control/status",
                headers=auth_headers,
            ) as status_resp:
                assert status_resp.status == 200
                payload = await status_resp.json()
                assert payload["pid"] == os.getpid()
                assert len(payload["domains"]) == 1
                domain_info = payload["domains"][0]
                assert domain_info["domain"] == "app.test"
                assert domain_info["healthy"] is True
                assert domain_info["routes"][0]["path"] == "/api"
                assert domain_info["routes"][0]["healthy"] is False

            # Authorized /_control/events streams published TrafficEventBus snapshots
            ws_url = state.control_url.replace("http://", "ws://") + "/_control/events"
            async with client.ws_connect(ws_url, headers=auth_headers) as ws:
                engine.event_bus.emit_exchange(
                    source="local",
                    host="app.test",
                    method="GET",
                    path="/hello",
                    target_port=live_port,
                    status=200,
                    duration_ms=4.2,
                    log_mode="full",
                )
                raw_msg = await asyncio.wait_for(ws.receive_str(), timeout=2.0)
                event_data = json.loads(raw_msg)
                assert event_data["host"] == "app.test"
                assert event_data["path"] == "/hello"
                assert event_data["status"] == 200
                await ws.close()
    finally:
        await engine.stop()
        await live_runner.cleanup()

    assert not paths.daemon_file.exists()


async def test_engine_reload_and_shutdown_endpoint(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "home"))
    paths = resolve_paths()

    save_global_config(
        GlobalConfig(domains={"one.test": RegisteredService(domain="one.test", port=3001)}),
        paths=paths,
    )

    reloaded_domains: list[tuple[str, ...]] = []
    shutdown_called = False

    async def on_reload(cfg: GlobalConfig) -> None:
        reloaded_domains.append(tuple(sorted(cfg.domains.keys())))

    async def on_shutdown() -> None:
        nonlocal shutdown_called
        shutdown_called = True

    engine = DevDoorEngine(
        paths=paths,
        router=Router.from_global(GlobalConfig()),
        reload_callback=on_reload,
        shutdown_callback=on_shutdown,
    )
    state = await engine.start()
    try:
        headers = {"Authorization": f"Bearer {state.token}"}
        save_global_config(
            GlobalConfig(domains={"two.test": RegisteredService(domain="two.test", port=3002)}),
            paths=paths,
        )

        async with aiohttp.ClientSession() as client:
            async with client.post(
                f"{state.control_url}/_control/reload",
                headers=headers,
            ) as reload_resp:
                assert reload_resp.status == 200
                body = await reload_resp.json()
                assert body["domains"] == ["two.test"]
                assert engine.router.has_domain("two.test")
                assert not engine.router.has_domain("one.test")
                assert reloaded_domains == [("two.test",)]

            async with client.post(
                f"{state.control_url}/_control/shutdown",
                headers=headers,
            ) as shut_resp:
                assert shut_resp.status == 200
                assert not paths.daemon_file.exists()

            async with client.get(
                f"{state.control_url}/_control/status",
                headers=headers,
            ) as status_after:
                assert status_after.status == 503

            async with client.post(
                f"{state.control_url}/_control/reload",
                headers=headers,
            ) as reload_after:
                assert reload_after.status == 503

        await asyncio.wait_for(engine.wait_closed(), timeout=3.0)
        assert shutdown_called is True
        assert not paths.daemon_file.exists()
    finally:
        await engine.stop()


def test_engine_uses_no_os_fork_and_builds_detached_kwargs() -> None:
    engine_path = Path(__file__).resolve().parents[1] / "src" / "devdoor" / "core" / "engine.py"
    tree = ast.parse(engine_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "fork":
            pytest.fail("engine.py must never reference os.fork")

    kwargs = build_detached_popen_kwargs()
    assert kwargs.get("close_fds") is True
    if sys.platform == "win32":
        assert "creationflags" in kwargs
    else:
        assert kwargs.get("start_new_session") is True

    assert is_process_alive(os.getpid()) is True
    assert is_process_alive(999_999_999) is False
    assert is_spawned_process(os.getpid(), os.getpid()) is True
    assert is_spawned_process(0, os.getpid()) is False
    assert is_spawned_process(999_999_999, 999_999_998) is False
    if os.getppid() > 0:
        assert is_spawned_process(os.getppid(), os.getpid()) is True


async def test_launch_detached_process_starts_real_engine_child(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "detached-home"))
    paths = resolve_paths()

    script = (
        "import asyncio\n"
        "from devdoor.core.engine import DevDoorEngine\n"
        "async def run():\n"
        "    eng = DevDoorEngine()\n"
        "    await eng.start()\n"
        "    await eng.wait_closed()\n"
        "asyncio.run(run())\n"
    )
    state = await launch_detached_process(
        [sys.executable, "-c", script],
        paths=paths,
        ready_timeout=10.0,
    )
    assert isinstance(state, DaemonState)
    assert is_process_alive(state.pid) is True
    assert paths.logs_dir.joinpath("daemon.log").exists()

    headers = {"Authorization": f"Bearer {state.token}"}
    async with (
        aiohttp.ClientSession() as client,
        client.post(
            f"{state.control_url}/_control/shutdown",
            headers=headers,
        ) as resp,
    ):
        assert resp.status == 200

    for _ in range(40):
        if not is_process_alive(state.pid):
            break
        await asyncio.sleep(0.05)
    assert is_process_alive(state.pid) is False

    bad_home = tmp_path / "failing-home"
    monkeypatch.setenv("DEVDOOR_HOME", str(bad_home))
    with pytest.raises(RuntimeError, match="exited early") as exc_info:
        await launch_detached_process(
            [sys.executable, "-c", "import sys; print('boom', file=sys.stderr); sys.exit(3)"],
            paths=resolve_paths(),
            ready_timeout=5.0,
        )
    assert "boom" in str(exc_info.value)

    timeout_home = tmp_path / "timeout-home"
    monkeypatch.setenv("DEVDOOR_HOME", str(timeout_home))
    with pytest.raises(TimeoutError, match="did not become ready"):
        await launch_detached_process(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            paths=resolve_paths(),
            ready_timeout=0.2,
        )


async def test_engine_reload_updates_forwarder_record_secrets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from devdoor.core.events import TrafficEventBus
    from devdoor.proxy.forwarder import Forwarder

    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "reload-secrets-home"))
    paths = resolve_paths()
    save_global_config(GlobalConfig(record_secrets=False), paths=paths)

    bus = TrafficEventBus()
    forwarder = Forwarder(bus, record_secrets=False)
    engine = DevDoorEngine(
        paths=paths,
        event_bus=bus,
        forwarder=forwarder,
    )
    state = await engine.start()
    try:
        assert forwarder.record_secrets is False
        save_global_config(GlobalConfig(record_secrets=True), paths=paths)
        async with (
            aiohttp.ClientSession() as client,
            client.post(
                f"{state.control_url}/_control/reload",
                headers={"Authorization": f"Bearer {state.token}"},
            ) as resp,
        ):
            assert resp.status == 200
        assert forwarder.record_secrets is True
    finally:
        await engine.stop()
        await forwarder.close()
