# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import datetime
import json
import socket
import threading
from pathlib import Path

import pytest
from aiohttp.test_utils import unused_port
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

from devdoor.cli.app import app
from devdoor.cli.local import LocalRuntime
from devdoor.core.config import GlobalConfig, load_global_config, resolve_paths, save_global_config
from devdoor.core.engine import DaemonState, DevDoorEngine
from devdoor.core.router import Router
from devdoor.proxy.certs import CertManager
from devdoor.tunnel.auth_client import AuthCredentials, save_credentials
from devdoor.tunnel.relay_api import ActiveTunnelRecord, RelayApiClient


class _FakePlatformAdapter:
    def __init__(self, *, default_tld: str = ".test") -> None:
        self.default_tld = default_tld
        self.trusted = False
        self.port_fwd_active = False
        self.enable_port_fwd_fail = False
        self.hosts: list[str] = []
        self.events: list[str] = []

    def is_ca_trusted(self, cert_path: str | None = None) -> bool:
        del cert_path
        return self.trusted

    def trust_ca(self, cert_path: str) -> None:
        self.trusted = True
        self.events.append(f"trust:{Path(cert_path).name}")

    def untrust_ca(self, cert_path: str) -> None:
        self.trusted = False
        self.events.append(f"untrust:{Path(cert_path).name}")

    def add_host(self, hostname: str) -> None:
        if hostname not in self.hosts:
            self.hosts.append(hostname)
        self.events.append(f"add_host:{hostname}")

    def remove_host(self, hostname: str) -> None:
        self.hosts = [h for h in self.hosts if h != hostname]
        self.events.append(f"remove_host:{hostname}")

    def remove_all_hosts(self) -> None:
        self.hosts.clear()
        self.events.append("remove_all_hosts")

    def list_hosts(self) -> tuple[str, ...]:
        return tuple(self.hosts)

    def enable_port_forwarding(self, http_port: int, https_port: int) -> None:
        self.events.append(f"enable_portfwd:{http_port},{https_port}")
        if self.enable_port_fwd_fail:
            return
        self.port_fwd_active = True

    def disable_port_forwarding(self) -> None:
        self.port_fwd_active = False
        self.events.append("disable_portfwd")

    def is_port_forwarding_active(self) -> bool:
        return self.port_fwd_active


def test_local_cli_start_stop_up_down_list_doctor_uninstall(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "home"))
    paths = resolve_paths()

    fake_adapter = _FakePlatformAdapter()
    active_engines: list[tuple[DevDoorEngine, asyncio.AbstractEventLoop, threading.Thread]] = []
    ingress_ok = True

    async def fake_start_daemon(runtime: LocalRuntime) -> DaemonState:
        started_future: asyncio.Future[DaemonState] = asyncio.Future()
        caller_loop = asyncio.get_running_loop()

        def _thread_main() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            engine = DevDoorEngine(paths=runtime.paths)

            async def _boot() -> None:
                state = await engine.start()
                active_engines.append((engine, loop, thread))
                caller_loop.call_soon_threadsafe(started_future.set_result, state)
                await engine.wait_closed()
                loop.stop()

            _boot_task = loop.create_task(_boot())
            try:
                loop.run_forever()
            finally:
                if not _boot_task.done():
                    _boot_task.cancel()
                loop.close()

        thread = threading.Thread(target=_thread_main, daemon=True)
        thread.start()
        return await asyncio.wait_for(started_future, timeout=5.0)

    async def fake_ingress_check(_http_port: int, _https_port: int) -> bool:
        return ingress_ok

    async def noop_port_probe(_http_port: int, _https_port: int) -> None:
        return None

    runtime = LocalRuntime(
        paths=paths,
        adapter=fake_adapter,
        daemon_launcher=fake_start_daemon,
        ingress_probe=fake_ingress_check,
        port_availability_probe=noop_port_probe,
    )
    monkeypatch.setattr("devdoor.cli.local.build_local_runtime", lambda: runtime)

    runner = CliRunner()

    # --timeout without --wait must fail cleanly
    bad_timeout = runner.invoke(app, ["start", "myapp", "--port", "3000", "--timeout", "5s"])
    assert bad_timeout.exit_code != 0

    # Start real upstream listeners on ephemeral ports so --wait passes on all routes
    upstream_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    upstream_sock.bind(("127.0.0.1", 0))
    upstream_sock.listen(1)
    live_port = upstream_sock.getsockname()[1]

    api_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    api_sock.bind(("127.0.0.1", 0))
    api_sock.listen(1)
    api_port = api_sock.getsockname()[1]

    try:
        start_res = runner.invoke(
            app,
            [
                "start",
                "myapp",
                "--port",
                str(live_port),
                "--route",
                f"/api={api_port}",
                "--cors",
                "--log-mode",
                "minimal",
                "--wait",
                "--timeout",
                "2s",
            ],
        )
        assert start_res.exit_code == 0, start_res.output
        assert fake_adapter.trusted is True
        assert fake_adapter.port_fwd_active is True
        assert "myapp.test" in fake_adapter.hosts
        assert CertManager(paths=paths).leaf_cert_path("myapp.test").is_file()

        cfg = load_global_config(paths)
        assert "myapp.test" in cfg.domains
        assert cfg.domains["myapp.test"].port == live_port
        assert len(cfg.domains["myapp.test"].routes) == 1

        # Second start reloads existing daemon instead of spawning duplicate
        second = runner.invoke(app, ["start", "extra", "--port", "4400"])
        assert second.exit_code == 0, second.output
        assert len(active_engines) == 1
        assert "extra.test" in load_global_config(paths).domains

        # Project `up` / `down` scoped cleanly without removing manual domains
        proj_dir = tmp_path / "proj"
        proj_dir.mkdir()
        (proj_dir / "devdoor.yaml").write_text(
            "services:\n  - domain: web\n    port: 5173\n",
            encoding="utf-8",
        )
        monkeypatch.chdir(proj_dir)
        up_res = runner.invoke(app, ["up"])
        assert up_res.exit_code == 0, up_res.output
        assert "web.test" in load_global_config(paths).domains

        # List & alias `ls`: simulate logged-in public tunnel + ingress down fallback
        save_credentials(
            AuthCredentials(
                token="dd_list_tok",
                name="User",
                email="u@example.com",
                relay_url="https://relay.devdoor.dev",
            ),
            paths=paths,
        )

        async def fake_tunnels(self: RelayApiClient) -> list[ActiveTunnelRecord]:
            return [
                ActiveTunnelRecord(
                    subdomain="demo",
                    url="https://demo.devdoor.dev",
                    ttl_seconds=1800,
                )
            ]

        monkeypatch.setattr(RelayApiClient, "list_active_tunnels", fake_tunnels)

        # Case 1: healthy ingress + active public tunnel shown together in JSON & ls table
        list_json = runner.invoke(app, ["list", "--json"])
        assert list_json.exit_code == 0, list_json.output
        data = json.loads(list_json.output)
        assert data["ingress_healthy"] is True
        assert {d["domain"] for d in data["local"]} == {"extra.test", "myapp.test", "web.test"}
        assert data["tunnels"][0]["subdomain"] == "demo"

        # Case 2: ingress down & enable_port_forwarding cannot restore -> marks `● ingress down`
        fake_adapter.port_fwd_active = False
        fake_adapter.enable_port_fwd_fail = True
        ingress_ok = False
        ls_down = runner.invoke(app, ["ls"])
        assert ls_down.exit_code == 0, ls_down.output
        assert "ingress down" in ls_down.output.lower()
        assert "https://demo.devdoor.dev" in ls_down.output

        # Restore healthy ingress for doctor check + inject a <30d expiring leaf cert
        fake_adapter.enable_port_fwd_fail = False
        fake_adapter.port_fwd_active = True
        ingress_ok = True

        cm = CertManager(paths=paths)
        ca_cert_p, ca_key_p = cm.ensure_root_ca()
        ca_cert = x509.load_pem_x509_certificate(ca_cert_p.read_bytes())
        ca_key = serialization.load_pem_private_key(ca_key_p.read_bytes(), password=None)
        assert isinstance(ca_key, ec.EllipticCurvePrivateKey)
        exp_key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.datetime.now(datetime.UTC)
        near_exp = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "extra.test")]))
            .issuer_name(ca_cert.subject)
            .public_key(exp_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=350))
            .not_valid_after(now + datetime.timedelta(days=12))
            .sign(ca_key, hashes.SHA256())
        )
        cm.leaf_cert_path("extra.test").write_bytes(
            near_exp.public_bytes(serialization.Encoding.PEM)
        )

        doc_res = runner.invoke(app, ["doctor", "--json"])
        assert doc_res.exit_code == 0, doc_res.output
        doc_json = json.loads(doc_res.output)
        assert any(c["status"] == "warn" and "extra.test" in c["name"] for c in doc_json["checks"])

        # `down` stops ONLY web.test cleanly; myapp.test stays active
        down_res = runner.invoke(app, ["down"])
        assert down_res.exit_code == 0, down_res.output
        assert "web.test" not in load_global_config(paths).domains
        assert "myapp.test" in load_global_config(paths).domains

        # `stop myapp` removes myapp.test only; `stop` removes remaining & shuts down daemon
        stop_one = runner.invoke(app, ["stop", "myapp"])
        assert stop_one.exit_code == 0
        assert "myapp.test" not in load_global_config(paths).domains
        assert "extra.test" in load_global_config(paths).domains

        # Uninstall cleans everything (daemon, portfwd, hosts, CA trust, ~/.devdoor)
        un_res = runner.invoke(app, ["uninstall", "--yes"])
        assert un_res.exit_code == 0, un_res.output
        assert fake_adapter.trusted is False
        assert fake_adapter.port_fwd_active is False
        assert fake_adapter.hosts == []
        assert not paths.home.exists()
    finally:
        upstream_sock.close()
        api_sock.close()
        for eng, loop, thread in active_engines:
            if loop.is_running():
                fut = asyncio.run_coroutine_threadsafe(eng.stop(), loop)
                fut.result(timeout=2.0)
            thread.join(timeout=2.0)


def test_local_cli_cors_opt_out_port_conflict_ingress_repair_and_wait_rollback(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "edge-home"))
    paths = resolve_paths()

    # Bind an ephemeral port to trigger a real proxy port conflict before daemon launch
    busy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    busy_sock.bind(("127.0.0.1", 0))
    busy_sock.listen(1)
    busy_port = busy_sock.getsockname()[1]

    fake_adapter = _FakePlatformAdapter()
    launch_calls = 0
    ingress_probes = 0
    ingress_ok = True
    engines: list[tuple[DevDoorEngine, asyncio.AbstractEventLoop, threading.Thread]] = []

    async def fake_start_daemon(runtime: LocalRuntime) -> DaemonState:
        nonlocal launch_calls
        launch_calls += 1
        started_future: asyncio.Future[DaemonState] = asyncio.Future()
        caller_loop = asyncio.get_running_loop()

        def _thread_main() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            engine = DevDoorEngine(paths=runtime.paths)

            async def _boot() -> None:
                state = await engine.start()
                engines.append((engine, loop, thread))
                caller_loop.call_soon_threadsafe(started_future.set_result, state)
                await engine.wait_closed()
                loop.stop()

            _task = loop.create_task(_boot())
            try:
                loop.run_forever()
            finally:
                if not _task.done():
                    _task.cancel()
                loop.close()

        thread = threading.Thread(target=_thread_main, daemon=True)
        thread.start()
        return await asyncio.wait_for(started_future, timeout=5.0)

    async def fake_ingress_check(_http_port: int, _https_port: int) -> bool:
        nonlocal ingress_probes
        ingress_probes += 1
        return ingress_ok

    runtime = LocalRuntime(
        paths=paths,
        adapter=fake_adapter,
        daemon_launcher=fake_start_daemon,
        ingress_probe=fake_ingress_check,
    )
    monkeypatch.setattr("devdoor.cli.local.build_local_runtime", lambda: runtime)
    runner = CliRunner()

    try:
        # 1. Proxy port conflict fails before launching daemon or mutating hosts
        save_global_config(
            GlobalConfig(cors=True, http_port=busy_port, https_port=unused_port()),
            paths=paths,
        )
        conflict_res = runner.invoke(app, ["start", "conflict", "--port", "3000"])
        assert conflict_res.exit_code != 0
        assert str(busy_port) in conflict_res.output
        assert launch_calls == 0
        assert fake_adapter.hosts == []
        assert "conflict.test" not in load_global_config(paths).domains

        # 2. Switch to free ephemeral proxy ports; --wait timeout rolls back domain & host entry
        save_global_config(
            GlobalConfig(cors=True, http_port=unused_port(), https_port=unused_port()),
            paths=paths,
        )
        dead_upstream = unused_port()
        wait_fail = runner.invoke(
            app,
            ["start", "timeoutapp", "--port", str(dead_upstream), "--wait", "--timeout", "1s"],
        )
        assert wait_fail.exit_code != 0
        assert "timeoutapp.test" not in load_global_config(paths).domains
        assert "timeoutapp.test" not in fake_adapter.hosts

        # 3. `up` with explicit cors: false overrides global cors: true, and broken ingress heals
        proj_dir = tmp_path / "optout-proj"
        proj_dir.mkdir()
        (proj_dir / "devdoor.yaml").write_text(
            "cors: false\nservices:\n  - domain: nocors\n    port: 5173\n",
            encoding="utf-8",
        )
        monkeypatch.chdir(proj_dir)
        ingress_ok = False
        up_res = runner.invoke(app, ["up"])
        assert up_res.exit_code == 0, up_res.output
        saved = load_global_config(paths)
        assert saved.domains["nocors.test"].cors is False
        router = Router.from_global(saved)
        hit = router.match("nocors.test", "/")
        assert hit is not None
        assert hit.cors is False
        assert ingress_probes >= 1
        assert (
            fake_adapter.events.count(f"enable_portfwd:{saved.http_port},{saved.https_port}") >= 2
        )
    finally:
        busy_sock.close()
        for eng, loop, thread in engines:
            if loop.is_running():
                fut = asyncio.run_coroutine_threadsafe(eng.stop(), loop)
                fut.result(timeout=2.0)
            thread.join(timeout=2.0)


def test_uninstall_path_containment_and_platform_port_bounds(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import os
    import stat
    import subprocess
    from collections.abc import Sequence
    from typing import NoReturn, cast

    from devdoor.platform.base import CommandRunner, PlatformAdapterError
    from devdoor.platform.darwin import DarwinAdapter
    from devdoor.platform.linux import LinuxAdapter

    def _forbid_shell(*_args: object, **_kwargs: object) -> NoReturn:
        raise AssertionError("must not shell out")

    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "plat"))
    # Platform adapters reject out-of-range ports before shelling out
    monkeypatch.setattr("devdoor.platform.base.subprocess.run", _forbid_shell)
    for adapter_cls in (DarwinAdapter, LinuxAdapter):
        adapter = adapter_cls()
        with pytest.raises(PlatformAdapterError):
            adapter.enable_port_forwarding(0, 8443)
        with pytest.raises(PlatformAdapterError):
            adapter.enable_port_forwarding(8080, 70000)

    # Darwin pf-token is created atomically with strict 0o600 permissions
    token_calls: list[list[str]] = []

    def _fake_pf_runner(
        cmd: Sequence[str], _stdin: bytes | None
    ) -> subprocess.CompletedProcess[str]:
        args = list(cmd)
        token_calls.append(args)
        if "-E" in args:
            return subprocess.CompletedProcess(
                args, 0, stdout="Token : devdoor-tok-99\n", stderr=""
            )
        return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

    darwin_paths = resolve_paths()
    darwin = DarwinAdapter(
        paths=darwin_paths,
        runner=cast(CommandRunner, _fake_pf_runner),
        pf_conf_path=tmp_path / "pf.conf",
        pf_anchor_path=tmp_path / "pf.anchor",
    )
    darwin.enable_port_forwarding(8080, 8443)
    token_file = darwin_paths.home / "pf-token"
    assert token_file.read_text(encoding="utf-8") == "devdoor-tok-99"
    if os.name == "posix":
        assert stat.S_IMODE(token_file.stat().st_mode) == 0o600

    # Uninstall refuses DEVDOOR_HOME == Path.home() and preserves unrelated files inside it
    fake_home = tmp_path / "user-home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setenv("DEVDOOR_HOME", str(fake_home))
    runner = CliRunner()
    refused = runner.invoke(app, ["uninstall", "--yes"])
    assert refused.exit_code != 0

    custom_dir = tmp_path / "custom-dir"
    custom_dir.mkdir()
    unrelated = custom_dir / "keep-me.txt"
    unrelated.write_text("important-data", encoding="utf-8")
    (custom_dir / "config.yaml").write_text("log_mode: full\n", encoding="utf-8")
    monkeypatch.setenv("DEVDOOR_HOME", str(custom_dir))
    fake_adapter = _FakePlatformAdapter()
    monkeypatch.setattr(
        "devdoor.cli.local.build_local_runtime",
        lambda: LocalRuntime(paths=resolve_paths(), adapter=fake_adapter),
    )
    safe_un = runner.invoke(app, ["uninstall", "--yes"])
    assert safe_un.exit_code == 0, safe_un.output
    assert unrelated.exists() and unrelated.read_text(encoding="utf-8") == "important-data"
    assert not (custom_dir / "config.yaml").exists()

    # Uninstall validates safety BEFORE touching platform hosts/CA and rejects symlinks
    target_real = tmp_path / "real-target"
    target_real.mkdir()
    sym_home = tmp_path / "sym-home"
    sym_home.symlink_to(target_real)
    guard_adapter = _FakePlatformAdapter()
    guard_adapter.hosts.append("should-remain.test")
    monkeypatch.setenv("DEVDOOR_HOME", str(sym_home))
    monkeypatch.setattr(
        "devdoor.cli.local.build_local_runtime",
        lambda: LocalRuntime(paths=resolve_paths(), adapter=guard_adapter),
    )
    sym_un = runner.invoke(app, ["uninstall", "--yes"])
    assert sym_un.exit_code != 0
    assert guard_adapter.hosts == ["should-remain.test"]

    # Refuses parent directory of user HOME
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setenv("DEVDOOR_HOME", str(fake_home.parent))
    parent_un = runner.invoke(app, ["uninstall", "--yes"])
    assert parent_un.exit_code != 0
    assert guard_adapter.hosts == ["should-remain.test"]


def test_reset_command_dry_run_safe_preserve_all_and_failure_preservation(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from devdoor.core.config import RegisteredService
    from devdoor.platform.base import PlatformAdapterError

    home_dir = tmp_path / "reset-home"
    monkeypatch.setenv("DEVDOOR_HOME", str(home_dir))
    paths = resolve_paths()

    save_global_config(
        GlobalConfig(
            relay_url="https://custom.relay.dev",
            record_secrets=True,
            domains={"app.test": RegisteredService(domain="app.test", port=3000)},
        ),
        paths=paths,
    )
    save_credentials(
        AuthCredentials(
            token="dd_keep_tok",
            name="Keep User",
            email="keep@example.com",
            relay_url="https://custom.relay.dev",
        ),
        paths=paths,
    )
    cm = CertManager(paths=paths)
    cm.ensure_root_ca()
    cm.ensure_leaf_cert("app.test")
    paths.inspector_db.write_bytes(b"SQLite format 3\x00marker")
    (paths.home / "pf-token").write_text("999", encoding="utf-8")
    unrelated = paths.home / "keep-note.txt"
    unrelated.write_text("do-not-delete", encoding="utf-8")

    fake_adapter = _FakePlatformAdapter()
    fake_adapter.trusted = True
    fake_adapter.port_fwd_active = True
    fake_adapter.hosts.append("app.test")

    fail_ca = False

    def _maybe_fail_untrust(cert_path: str) -> None:
        if fail_ca:
            raise PlatformAdapterError("sudo auth cancelled")
        fake_adapter.trusted = False
        fake_adapter.events.append(f"untrust:{Path(cert_path).name}")

    monkeypatch.setattr(fake_adapter, "untrust_ca", _maybe_fail_untrust)
    monkeypatch.setattr(
        "devdoor.cli.local.build_local_runtime",
        lambda: LocalRuntime(paths=resolve_paths(), adapter=fake_adapter),
    )

    runner = CliRunner()

    # 1. --dry-run inspects everything and mutates nothing
    dry = runner.invoke(app, ["reset", "--dry-run"])
    assert dry.exit_code == 0, dry.output
    assert "Dry run:" in dry.output
    assert "app.test" in dry.output
    assert fake_adapter.events == []
    assert cm.root_ca_cert_path.exists()
    assert load_global_config(paths).domains

    # 2. Failed OS cleanup keeps rootCA.pem & config.yaml so user can retry safely
    fail_ca = True
    failed = runner.invoke(app, ["reset", "--yes"])
    assert failed.exit_code != 0
    assert cm.root_ca_cert_path.exists()
    assert paths.config_file.exists()

    # 3. Successful safe reset removes OS changes + CA/certs + domains while keeping auth/db/prefs
    fail_ca = False
    ok_reset = runner.invoke(app, ["reset", "--yes"])
    assert ok_reset.exit_code == 0, ok_reset.output
    assert fake_adapter.trusted is False
    assert fake_adapter.port_fwd_active is False
    assert fake_adapter.hosts == []
    assert not paths.ca_dir.exists()
    assert not paths.certs_dir.exists()
    assert not (paths.home / "pf-token").exists()
    assert paths.auth_file.exists()
    assert paths.inspector_db.read_bytes() == b"SQLite format 3\x00marker"
    assert unrelated.read_text(encoding="utf-8") == "do-not-delete"
    after_cfg = load_global_config(paths)
    assert after_cfg.domains == {}
    assert after_cfg.relay_url == "https://custom.relay.dev"
    assert after_cfg.record_secrets is True

    # 4. Second dry-run on clean state reports skips cleanly (zero OS mutations)
    clean_dry = runner.invoke(app, ["reset", "--dry-run"])
    assert clean_dry.exit_code == 0, clean_dry.output
    assert "not trusted (skip)" in clean_dry.output

    # 5. Corrupted config.yaml still recovers cleanly on reset
    paths.config_file.write_text(":::invalid_yaml:::[", encoding="utf-8")
    corrupt_reset = runner.invoke(app, ["reset", "--yes"])
    assert corrupt_reset.exit_code == 0, corrupt_reset.output
    assert load_global_config(paths).domains == {}

    # 6. `devdoor reset --all --yes` removes DevDoor runtime files too, sparing unrelated files
    all_reset = runner.invoke(app, ["reset", "--all", "--yes"])
    assert all_reset.exit_code == 0, all_reset.output
    assert not paths.auth_file.exists()
    assert not paths.config_file.exists()
    assert not paths.inspector_db.exists()
    assert unrelated.read_text(encoding="utf-8") == "do-not-delete"
