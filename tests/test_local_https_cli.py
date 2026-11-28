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
