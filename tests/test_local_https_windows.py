# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

from devdoor.platform import get_platform_adapter
from devdoor.platform.windows import WindowsAdapter


class _WinRecordingRunner:
    def __init__(self, *, ca_present: bool = True, netsh_active: bool = True) -> None:
        self.calls: list[tuple[tuple[str, ...], str | None]] = []
        self.ca_present = ca_present
        self.netsh_active = netsh_active

    def __call__(
        self,
        cmd: Sequence[str],
        stdin_bytes: bytes | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd_tuple = tuple(str(x) for x in cmd)
        self.calls.append((cmd_tuple, stdin_bytes.decode("utf-8") if stdin_bytes else None))

        if len(cmd_tuple) >= 3 and cmd_tuple[0] == "certutil" and "-verifystore" in cmd_tuple:
            return subprocess.CompletedProcess(
                cmd_tuple,
                0 if self.ca_present else 1,
                "DevDoor Root CA\n" if self.ca_present else "",
                "",
            )
        if cmd_tuple[:4] == ("netsh", "interface", "portproxy", "show"):
            out = (
                "Listen on ipv4:             Connect to ipv4:\n"
                "127.0.0.1       80          127.0.0.1       10080\n"
                "127.0.0.1       443         127.0.0.1       10443\n"
            )
            return subprocess.CompletedProcess(
                cmd_tuple,
                0 if self.netsh_active else 1,
                out if self.netsh_active else "",
                "",
            )
        return subprocess.CompletedProcess(cmd_tuple, 0, "", "")


def test_windows_adapter_default_zero_admin_localhost_mode(tmp_path: Path) -> None:
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    cert_path = tmp_path / "rootCA.pem"
    cert_path.write_text("FAKE-CA", encoding="utf-8")

    runner = _WinRecordingRunner(ca_present=True, netsh_active=False)
    adapter = WindowsAdapter(runner=runner, hosts_path=hosts_file, elevated=False)

    assert adapter.default_tld == ".localhost"
    adapter.trust_ca(str(cert_path))
    assert any(
        call[0] == ("certutil", "-user", "-addstore", "Root", str(cert_path))
        for call in runner.calls
    )
    assert adapter.is_ca_trusted() is True

    # Hosts & portproxy must NEVER be touched in default zero-admin mode
    before_calls = len(runner.calls)
    adapter.add_host("myapp.localhost")
    adapter.enable_port_forwarding(10080, 10443)
    adapter.remove_host("myapp.localhost")
    adapter.remove_all_hosts()
    adapter.disable_port_forwarding()
    assert len(runner.calls) == before_calls
    assert hosts_file.read_text(encoding="utf-8") == "127.0.0.1 localhost\n"
    assert adapter.is_port_forwarding_active() is False

    adapter.untrust_ca(str(cert_path))
    assert any(
        call[0] == ("certutil", "-user", "-delstore", "Root", "DevDoor Root CA")
        for call in runner.calls
    )


def test_windows_adapter_elevated_dot_test_mode_and_factory(tmp_path: Path) -> None:
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    cert_path = tmp_path / "rootCA.pem"
    cert_path.write_text("FAKE-CA", encoding="utf-8")

    runner = _WinRecordingRunner(ca_present=True, netsh_active=True)
    adapter = WindowsAdapter(runner=runner, hosts_path=hosts_file, elevated=True)
    assert adapter.default_tld == ".test"

    adapter.trust_ca(str(cert_path))
    assert any(
        call[0] == ("certutil", "-addstore", "Root", str(cert_path)) for call in runner.calls
    )

    adapter.add_host("myapp.test")
    assert "127.0.0.1 myapp.test # devdoor" in hosts_file.read_text(encoding="utf-8")
    assert adapter.list_hosts() == ("myapp.test",)

    adapter.enable_port_forwarding(10080, 10443)
    assert any(
        "portproxy" in call[0] and "listenport=443" in call[0] and "connectport=10443" in call[0]
        for call in runner.calls
    )
    assert adapter.is_port_forwarding_active() is True

    adapter.disable_port_forwarding()
    assert any("delete" in call[0] and "listenport=80" in call[0] for call in runner.calls)
    assert any("delete" in call[0] and "listenport=443" in call[0] for call in runner.calls)
    adapter.remove_all_hosts()
    assert adapter.list_hosts() == ()

    # Factory selects matching adapters cleanly
    assert get_platform_adapter(platform_name="darwin").default_tld == ".test"
    assert get_platform_adapter(platform_name="linux").default_tld == ".test"
    assert (
        get_platform_adapter(platform_name="win32", elevated_windows=False).default_tld
        == ".localhost"
    )
    assert get_platform_adapter(platform_name="win32", elevated_windows=True).default_tld == ".test"

    from devdoor.platform.base import PlatformAdapterError

    with pytest.raises(PlatformAdapterError):
        adapter.enable_port_forwarding(True, 10443)
    with pytest.raises(PlatformAdapterError):
        adapter.enable_port_forwarding(10080, 10080)


def test_windows_adapter_spares_unrelated_portproxy_and_skips_absent_ca() -> None:
    calls: list[tuple[str, ...]] = []

    def _foreign_portproxy_runner(
        cmd: Sequence[str], _stdin: bytes | None = None
    ) -> subprocess.CompletedProcess[str]:
        args = tuple(cmd)
        calls.append(args)
        if args[:3] == ("certutil", "-verifystore", "Root"):
            return subprocess.CompletedProcess(args, 1, "", "")
        if args[:4] == ("netsh", "interface", "portproxy", "show"):
            # Port 80 belongs to another tool (9000); only 443 points to DevDoor (10443)
            out = (
                "Listen on ipv4:             Connect to ipv4:\n"
                "127.0.0.1       80          127.0.0.1       9000\n"
                "127.0.0.1       443         127.0.0.1       10443\n"
            )
            return subprocess.CompletedProcess(args, 0, out, "")
        return subprocess.CompletedProcess(args, 0, "", "")

    adapter = WindowsAdapter(runner=_foreign_portproxy_runner, elevated=True)
    assert adapter.has_port_forwarding_config() is True
    assert adapter.is_port_forwarding_active() is False
    adapter.disable_port_forwarding()
    assert not any("listenport=80" in c for c in calls if "delete" in c)
    assert any("listenport=443" in c for c in calls if "delete" in c)

    calls.clear()
    adapter.untrust_ca("C:\\missing\\rootCA.pem")
    assert not any("-delstore" in c for c in calls)
