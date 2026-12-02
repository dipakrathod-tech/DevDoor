# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import subprocess
import sys
from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from aiohttp import web
from textual.worker import Worker
from typer.testing import CliRunner

from devdoor.cli.app import app
from devdoor.cli.local import LocalRuntime
from devdoor.cli.share import ShareTarget, resolve_share_target, run_share
from devdoor.core.config import (
    DevDoorPaths,
    GlobalConfig,
    ProjectConfig,
    ServiceConfig,
    load_global_config,
    resolve_paths,
    save_global_config,
)
from devdoor.core.engine import DaemonState, DevDoorEngine, is_process_alive
from devdoor.core.events import CapturedExchange, TrafficEventBus
from devdoor.core.protocol import RegistrationResponse
from devdoor.core.router import Router
from devdoor.inspector.curl import build_curl_command
from devdoor.inspector.daemon_hook import attach_inspector_to_engine
from devdoor.inspector.store import InspectorStore
from devdoor.platform import get_platform_adapter
from devdoor.platform.windows import WindowsAdapter
from devdoor.proxy.forwarder import Forwarder
from devdoor.tui.inspector_app import InspectorApp, format_exchange_detail
from devdoor.tunnel.auth_client import (
    AuthCredentials,
    describe_missing_auth,
    normalize_relay_url,
    resolve_auth_token,
    resolve_relay_with_source,
    save_credentials,
)
from devdoor.tunnel.relay_api import ActiveTunnelRecord


@asynccontextmanager
async def _run_app(web_app: web.Application) -> AsyncGenerator[int]:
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


def test_auth_client_default_port_strip_and_cross_relay_isolation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "auth-home"))
    monkeypatch.delenv("DEVDOOR_RELAY_URL", raising=False)
    monkeypatch.delenv("DEVDOOR_TOKEN", raising=False)
    paths = resolve_paths()

    assert normalize_relay_url("https://relay.devdoor.dev:443/") == "https://relay.devdoor.dev"
    assert (
        normalize_relay_url("https://relay.dipakrathod.me:443/") == "https://relay.dipakrathod.me"
    )
    assert normalize_relay_url("http://127.0.0.1:80/api/") == "http://127.0.0.1/api"

    save_credentials(
        AuthCredentials(
            token="dd_alpha",
            email="dev@example.com",
            relay_url="https://relay-a.example.com:443",
        ),
        paths=paths,
    )

    relay, source = resolve_relay_with_source(paths=paths)
    assert relay == "https://relay-a.example.com"
    assert source == "auth"
    assert resolve_auth_token(paths=paths, relay_url="https://relay-a.example.com") == "dd_alpha"
    assert resolve_auth_token(paths=paths, relay_url="https://relay-b.example.com") is None
    msg = describe_missing_auth(paths=paths, relay_url="https://relay-b.example.com")
    assert "relay-a.example.com" in msg and "relay-b.example.com" in msg


def test_config_cli_set_unset_show_and_validation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "cfg-home"))
    runner = CliRunner()

    assert runner.invoke(app, ["config", "set", "control-port", "19505"]).exit_code == 0
    assert runner.invoke(app, ["config", "set", "upstream-host", "::1"]).exit_code == 0
    assert runner.invoke(app, ["config", "set", "connect-timeout", "3.5"]).exit_code == 0
    assert runner.invoke(app, ["config", "set", "max-exchanges", "500"]).exit_code == 0
    assert (
        runner.invoke(
            app,
            ["config", "set", "cors-origins", "https://one.example,https://two.example/"],
        ).exit_code
        == 0
    )
    assert runner.invoke(app, ["config", "set", "default-tld", "dev"]).exit_code == 0

    cfg = load_global_config(resolve_paths())
    assert cfg.control_port == 19505
    assert cfg.upstream_host == "::1"
    assert cfg.connect_timeout_seconds == pytest.approx(3.5)
    assert cfg.inspector_max_exchanges == 500
    assert cfg.cors_allowed_origins == ["https://one.example", "https://two.example"]
    assert cfg.default_tld == ".dev"

    show_res = runner.invoke(app, ["config", "show"])
    assert show_res.exit_code == 0, show_res.output
    assert "19505" in show_res.output
    assert "::1" in show_res.output
    assert "500" in show_res.output

    # Reject invalid TLD and port collisions cleanly
    bad_tld = runner.invoke(app, ["config", "set", "default-tld", "bad..tld"])
    assert bad_tld.exit_code != 0
    bad_port = runner.invoke(app, ["config", "set", "http-port", str(cfg.https_port)])
    assert bad_port.exit_code != 0

    # Reset optional settings back to defaults
    assert runner.invoke(app, ["config", "unset", "cors-origins"]).exit_code == 0
    assert runner.invoke(app, ["config", "set", "default-tld", "none"]).exit_code == 0
    reset_cfg = load_global_config(resolve_paths())
    assert reset_cfg.cors_allowed_origins == []
    assert reset_cfg.default_tld is None


def test_share_target_inheritance_cli_flags_and_http_custom_domain_url(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "share-home"))
    monkeypatch.delenv("DEVDOOR_SHARE_PASSWORD", raising=False)
    paths = resolve_paths()

    # 1. resolve_share_target honors default_tld and global settings
    port_target = resolve_share_target(
        port=3000,
        default_tld=".localhost",
        global_log_mode="minimal",
        global_cors=True,
        global_upstream_host="::1",
    )
    assert port_target.service.domain == "local.localhost"
    assert port_target.log_mode == "minimal"
    match = port_target.router.match("local.localhost", "/")
    assert match is not None and match.cors is True and match.upstream_host == "::1"

    # 2. devdoor.yaml omits log_mode/cors -> inherits globals; explicit off/false overrides
    proj_inherit = tmp_path / "inherit.yaml"
    proj_inherit.write_text(
        "services:\n  - name: web\n    domain: web\n    port: 3001\n",
        encoding="utf-8",
    )
    inherited = resolve_share_target(
        config_path=proj_inherit,
        default_tld=".localhost",
        global_log_mode="minimal",
        global_cors=True,
    )
    assert inherited.log_mode == "minimal"
    assert inherited.service.domain == "web.localhost"
    in_match = inherited.router.match("web.localhost", "/")
    assert in_match is not None and in_match.cors is True

    proj_override = tmp_path / "override.yaml"
    proj_override.write_text(
        'log_mode: "off"\ncors: false\nservices:\n'
        "  - name: web\n    domain: web.test\n    port: 3002\n",
        encoding="utf-8",
    )
    overridden = resolve_share_target(
        config_path=proj_override,
        global_log_mode="full",
        global_cors=True,
    )
    assert overridden.log_mode == "off"
    ov_match = overridden.router.match("web.test", "/")
    assert ov_match is not None and ov_match.cors is False

    # 3. share CLI honors --host and --no-cors over global cors + cors_allowed_origins
    save_global_config(
        GlobalConfig(cors=True, cors_allowed_origins=["https://web.example.com"]),
        paths=paths,
    )
    save_credentials(
        AuthCredentials(token="dd_share_tok", relay_url="https://relay.devdoor.dev"),
        paths=paths,
    )
    captured: list[tuple[ShareTarget, tuple[str, ...]]] = []

    async def fake_run_share(
        *,
        target: ShareTarget,
        relay_url: str,
        token: str,
        subdomain: str | None = None,
        domain: str | None = None,
        password: str | None = None,
        ttl_seconds: int | None = None,
        preserve_host: bool = False,
        allow_insecure: bool = False,
        record_secrets: bool = False,
        cors_allowed_origins: tuple[str, ...] = (),
        use_tui: bool = False,
    ) -> None:
        del relay_url, token, subdomain, domain, password, ttl_seconds
        del preserve_host, allow_insecure, record_secrets, use_tui
        captured.append((target, cors_allowed_origins))

    monkeypatch.setattr("devdoor.cli.share.run_share", fake_run_share)
    res = CliRunner().invoke(app, ["share", "--port", "4100", "--host", "::1", "--no-cors"])
    assert res.exit_code == 0, res.output
    assert len(captured) == 1
    chosen_target, passed_origins = captured[0]
    assert passed_origins == ()
    assert chosen_target.service.host == "::1"
    ch_match = chosen_target.router.match(chosen_target.service.domain, "/")
    assert ch_match is not None and ch_match.cors is False


async def test_run_share_custom_domain_preserves_http_relay_scheme_and_port(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "share-http-home"))
    outputs: list[str] = []
    stop_event = asyncio.Event()

    class _FakeTunnelClient:
        def __init__(
            self,
            *,
            on_connected: Callable[[RegistrationResponse], None] | None = None,
            **_kwargs: object,
        ) -> None:
            self._on_connected = on_connected

        def request_stop(self) -> None:
            stop_event.set()

        async def run(self) -> None:
            if self._on_connected is not None:
                self._on_connected(
                    RegistrationResponse(
                        ok=True,
                        url="http://demo.127.0.0.1:8787",
                        subdomain="demo",
                        domain="api.example.com",
                    )
                )
            stop_event.set()

    monkeypatch.setattr("devdoor.cli.share.TunnelClient", _FakeTunnelClient)
    target = ShareTarget(
        service=ServiceConfig(domain="app.localhost", port=3000, host="::1"),
        router=Router.from_project(
            ProjectConfig(services=[ServiceConfig(domain="app.localhost", port=3000, host="::1")])
        ),
        log_mode="full",
    )
    await run_share(
        target=target,
        relay_url="http://127.0.0.1:8787",
        token="dd_tok",
        output_fn=outputs.append,
        stop_event=stop_event,
        paths=resolve_paths(),
    )
    assert any("[::1]:3000" in line for line in outputs)
    assert any("http://api.example.com:8787" in line for line in outputs)


def test_curl_and_detail_format_preserve_localhost_port_and_upstream_host() -> None:
    ex_local = CapturedExchange(
        id="0001",
        created_at_ms=1_700_000_000_000,
        source="local",
        host="app.localhost",
        method="GET",
        path="/v1/items",
        target_port=8080,
        status=200,
        duration_ms=2.0,
    )
    assert "https://app.localhost:10443/v1/items" in build_curl_command(ex_local, https_port=10443)
    assert "https://app.localhost/v1/items" in build_curl_command(ex_local, https_port=443)
    detail = format_exchange_detail(
        ex_local,
        side="request",
        reveal_secrets=False,
        https_port=10443,
        upstream_host="::1",
    )
    assert "GET https://app.localhost:10443/v1/items" in detail
    assert "Target: [::1]:8080" in detail


async def test_inspector_tui_dispatch_replay_sends_body_b64_for_binary_payload(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "tui-binary-home"))
    paths = resolve_paths()
    raw_binary = b"\xff\xfe\x00\x01binary"
    seen_bodies: list[bytes] = []

    async def upstream_handler(request: web.Request) -> web.Response:
        seen_bodies.append(await request.read())
        return web.Response(status=200, text="binary-ok")

    upstream_app = web.Application()
    upstream_app.router.add_post("/upload", upstream_handler)

    class _ReplayHelperApp(InspectorApp):
        def trigger_binary_replay(
            self,
            exchange_id: str,
            headers: tuple[tuple[str, str], ...],
            body: bytes,
        ) -> Worker[None]:
            return self._dispatch_replay(
                exchange_id,
                headers_override=headers,
                body_override=body,
            )

    async with _run_app(upstream_app) as upstream_port:
        save_global_config(GlobalConfig(http_port=18080, https_port=18443), paths=paths)
        router = Router.from_project(
            ProjectConfig(services=[ServiceConfig(domain="app.test", port=upstream_port)])
        )
        bus = TrafficEventBus()
        forwarder = Forwarder(bus)
        extender, cleanup = attach_inspector_to_engine(
            paths,
            bus,
            router,
            forwarder,
            blocked_ports=(18080, 18443),
        )
        engine = DevDoorEngine(
            paths=paths,
            router=router,
            event_bus=bus,
            forwarder=forwarder,
            blocked_ports=(18080, 18443),
            control_app_extender=extender,
        )
        state = await engine.start()
        assert is_process_alive(state.pid)

        async with InspectorStore(paths=paths) as store:
            seed = bus.emit_exchange(
                source="local",
                host="app.test",
                method="POST",
                path="/upload",
                target_port=upstream_port,
                status=200,
                duration_ms=1.0,
                req_body_preview=raw_binary,
            )
            await store.save_exchange(seed)
            await asyncio.sleep(0.05)

            tui = _ReplayHelperApp(store=store, replay_service=None, paths=paths)
            async with tui.run_test() as _pilot:
                worker = tui.trigger_binary_replay(
                    seed.id,
                    (("Content-Type", "application/octet-stream"),),
                    raw_binary,
                )
                await worker.wait()
        await cleanup()
        await engine.stop()
        await forwarder.close()

    assert seen_bodies == [raw_binary]


def test_local_cli_start_up_list_relay_symlink_home_and_windows_ports(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "local-home"))
    paths = resolve_paths()

    class _FakeAdapter:
        default_tld = ".test"

        def is_ca_trusted(self, cert_path: str | None = None) -> bool:
            del cert_path
            return True

        def trust_ca(self, cert_path: str) -> None:
            del cert_path

        def untrust_ca(self, cert_path: str) -> None:
            del cert_path

        def add_host(self, hostname: str) -> None:
            del hostname

        def remove_host(self, hostname: str) -> None:
            del hostname

        def remove_all_hosts(self) -> None:
            return None

        def list_hosts(self) -> tuple[str, ...]:
            return ()

        def enable_port_forwarding(self, http_port: int, https_port: int) -> None:
            del http_port, https_port

        def disable_port_forwarding(self) -> None:
            return None

        def is_port_forwarding_active(self) -> bool:
            return True

    fake_daemon = DaemonState(pid=999999, control_url="http://127.0.0.1:19999", token="t")

    async def _fake_launch(_runtime: LocalRuntime) -> DaemonState:
        return fake_daemon

    async def _fake_probe(_http_port: int, _https_port: int) -> bool:
        return True

    async def _fake_avail(_http_port: int, _https_port: int) -> None:
        return None

    async def _fake_probe_daemon(
        _paths: DevDoorPaths,
    ) -> tuple[DaemonState | None, dict[str, object] | None]:
        return fake_daemon, {}

    async def _fake_ctrl_req(
        _state: DaemonState,
        _method: str,
        _path: str,
    ) -> tuple[int, dict[str, object]]:
        return 200, {"ok": True}

    runtime = LocalRuntime(
        paths=paths,
        adapter=_FakeAdapter(),
        daemon_launcher=_fake_launch,
        ingress_probe=_fake_probe,
        port_availability_probe=_fake_avail,
    )
    monkeypatch.setattr("devdoor.cli.local.build_local_runtime", lambda: runtime)
    monkeypatch.setattr("devdoor.cli.local._probe_live_daemon", _fake_probe_daemon)
    monkeypatch.setattr("devdoor.cli.local._control_request", _fake_ctrl_req)

    save_global_config(
        GlobalConfig(cors=True, log_mode="minimal", https_port=443, upstream_host="::1"),
        paths=paths,
    )
    runner = CliRunner()

    # 1. start --no-cors --host localhost overrides global cors and omits :443 on URL
    res_start = runner.invoke(
        app,
        ["start", "myapp", "--port", "3000", "--host", "localhost", "--no-cors"],
    )
    assert res_start.exit_code == 0, res_start.output
    assert "https://myapp.test -> localhost:3000" in res_start.output
    saved_cfg = load_global_config(paths)
    assert saved_cfg.domains["myapp.test"].cors is False
    assert saved_cfg.domains["myapp.test"].host == "localhost"

    # 2. up inherits global cors=True & log_mode="minimal" when devdoor.yaml omits them
    proj_file = tmp_path / "devdoor.yaml"
    proj_file.write_text(
        "services:\n  - name: web\n    domain: web.test\n    port: 4000\n",
        encoding="utf-8",
    )
    res_up = runner.invoke(app, ["up", "--config", str(proj_file)])
    assert res_up.exit_code == 0, res_up.output
    assert "-> [::1]:4000" in res_up.output
    up_cfg = load_global_config(paths)
    assert up_cfg.domains["web.test"].cors is True
    assert up_cfg.domains["web.test"].log_mode == "minimal"

    # 3. list --relay queries explicit relay URL and renders custom domain field
    class _FakeRelayApi:
        def __init__(self, *, relay_url: str, token: str, **_kwargs: object) -> None:
            self.relay_url = relay_url
            self.token = token

        async def __aenter__(self) -> _FakeRelayApi:
            return self

        async def __aexit__(self, *_exc: object) -> None:
            return None

        async def list_active_tunnels(self) -> list[ActiveTunnelRecord]:
            return [
                ActiveTunnelRecord(
                    subdomain="abc",
                    url=f"{self.relay_url}/t",
                    domain="custom.example.com",
                )
            ]

    save_credentials(
        AuthCredentials(token="dd_r1", relay_url="http://127.0.0.1:8787"),
        paths=paths,
    )
    monkeypatch.setattr("devdoor.cli.local.RelayApiClient", _FakeRelayApi)
    res_list = runner.invoke(app, ["list", "--relay", "http://127.0.0.1:8787"])
    assert res_list.exit_code == 0, res_list.output
    assert "custom.example.com" in res_list.output

    # 4. uninstall refuses symlinked default ~/.devdoor even when DEVDOOR_HOME is unset
    fake_user_home = tmp_path / "fake-home"
    fake_user_home.mkdir()
    real_target = tmp_path / "real-target"
    real_target.mkdir()
    (fake_user_home / ".devdoor").symlink_to(real_target)
    monkeypatch.delenv("DEVDOOR_HOME", raising=False)
    monkeypatch.setattr(Path, "home", lambda: fake_user_home)
    monkeypatch.setattr(
        "devdoor.cli.local.build_local_runtime",
        lambda: LocalRuntime(paths=resolve_paths(), adapter=_FakeAdapter()),
    )
    sym_res = runner.invoke(app, ["uninstall", "--yes"])
    assert sym_res.exit_code != 0
    assert "symlink" in sym_res.output.lower()

    # 5. Windows adapter receives configured http_port/https_port via get_platform_adapter
    monkeypatch.setattr(sys, "platform", "win32")
    win_adapter = get_platform_adapter(
        elevated_windows=True,
        http_port=18080,
        https_port=18443,
    )
    assert isinstance(win_adapter, WindowsAdapter)
    assert win_adapter.default_tld == ".test"

    def _fake_subprocess_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=("netsh",),
            returncode=0,
            stdout=(
                "127.0.0.1       80          127.0.0.1       18080\n"
                "127.0.0.1       443         127.0.0.1       18443\n"
            ),
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", _fake_subprocess_run)
    assert win_adapter.is_port_forwarding_active() is True
