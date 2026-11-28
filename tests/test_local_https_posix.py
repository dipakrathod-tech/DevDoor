from __future__ import annotations

import subprocess
from collections.abc import Sequence
from pathlib import Path

from devdoor.platform.base import (
    list_managed_hosts,
    render_hosts_with_added,
    render_hosts_without_all_devdoor,
    render_hosts_without_host,
)
from devdoor.platform.darwin import DarwinAdapter
from devdoor.platform.linux import LinuxAdapter


class _RecordingRunner:
    def __init__(
        self,
        *,
        active_nat: bool = True,
        pf_enabled: bool = True,
        iptables_check_missing: bool = True,
        iptables_delete_remaining: int = 1,
    ) -> None:
        self.calls: list[tuple[tuple[str, ...], str | None]] = []
        self.active_nat = active_nat
        self.pf_enabled = pf_enabled
        self.iptables_check_missing = iptables_check_missing
        self.iptables_delete_remaining = iptables_delete_remaining
        self.active_pf_tokens: set[str] = set()
        self.pf_enable_count = 0

    def __call__(
        self,
        cmd: Sequence[str],
        stdin_bytes: bytes | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd_tuple = tuple(str(x) for x in cmd)
        self.calls.append((cmd_tuple, stdin_bytes.decode("utf-8") if stdin_bytes else None))

        if "-C" in cmd_tuple and "iptables" in cmd_tuple:
            if "-D" not in cmd_tuple and self.iptables_check_missing:
                return subprocess.CompletedProcess(cmd_tuple, 1, "", "No chain/target/match")
            if self.iptables_delete_remaining > 0:
                return subprocess.CompletedProcess(cmd_tuple, 0, "", "")
            return subprocess.CompletedProcess(cmd_tuple, 1, "", "No chain/target/match")

        if "-D" in cmd_tuple and "iptables" in cmd_tuple:
            if self.iptables_delete_remaining > 0:
                self.iptables_delete_remaining -= 1
                self.iptables_check_missing = self.iptables_delete_remaining == 0
                return subprocess.CompletedProcess(cmd_tuple, 0, "", "")
            return subprocess.CompletedProcess(cmd_tuple, 1, "", "No chain/target/match")

        if "pfctl" in cmd_tuple and "-s" in cmd_tuple and "info" in cmd_tuple:
            out = "Status: Enabled for 0 days\n" if self.pf_enabled else "Status: Disabled\n"
            return subprocess.CompletedProcess(cmd_tuple, 0, out, "")

        if "pfctl" in cmd_tuple and "-s" in cmd_tuple and "References" in cmd_tuple:
            lines = [f"Token : {tok}" for tok in sorted(self.active_pf_tokens)]
            return subprocess.CompletedProcess(cmd_tuple, 0, "\n".join(lines), "")

        if "pfctl" in cmd_tuple and "-a" in cmd_tuple and "-s" in cmd_tuple:
            stdout = (
                "rdr pass on lo0 inet proto tcp from any to 127.0.0.1 "
                "port = 443 -> 127.0.0.1 port 10443\n"
            )
            return subprocess.CompletedProcess(
                cmd_tuple, 0 if self.active_nat else 1, stdout if self.active_nat else "", ""
            )

        if "pfctl" in cmd_tuple and "-E" in cmd_tuple:
            self.pf_enable_count += 1
            self.active_pf_tokens.add("9876543210")
            return subprocess.CompletedProcess(cmd_tuple, 0, "", "pf enabled\nToken : 9876543210\n")

        if "pfctl" in cmd_tuple and "-e" in cmd_tuple:
            return subprocess.CompletedProcess(cmd_tuple, 1, "", "pfctl: pf already enabled\n")

        if cmd_tuple[:3] == ("iptables", "-t", "nat") and "-S" in cmd_tuple:
            stdout = "-A DEVDOOR -p tcp --dport 443 -j REDIRECT --to-ports 10443\n"
            return subprocess.CompletedProcess(
                cmd_tuple, 0 if self.active_nat else 1, stdout if self.active_nat else "", ""
            )

        if cmd_tuple[:2] == ("nft", "list"):
            stdout = "table ip devdoor { chain output { tcp dport 443 redirect to :10443 } }\n"
            return subprocess.CompletedProcess(
                cmd_tuple, 0 if self.active_nat else 1, stdout if self.active_nat else "", ""
            )

        return subprocess.CompletedProcess(cmd_tuple, 0, "", "")


def test_hosts_helpers_idempotent_and_preserve_unrelated_entries() -> None:
    original = "127.0.0.1 localhost\n10.0.0.5 internal.corp\n"
    added_one = render_hosts_with_added(original, "myapp.test")
    assert "127.0.0.1 localhost" in added_one
    assert "10.0.0.5 internal.corp" in added_one
    assert "127.0.0.1 myapp.test # devdoor" in added_one

    # Adding same domain twice is idempotent
    assert render_hosts_with_added(added_one, "MyApp.TEST.") == added_one

    added_two = render_hosts_with_added(added_one, "api.test")
    assert list_managed_hosts(added_two) == ("myapp.test", "api.test")

    removed_one = render_hosts_without_host(added_two, "myapp.test")
    assert list_managed_hosts(removed_one) == ("api.test",)
    assert "10.0.0.5 internal.corp" in removed_one

    removed_all = render_hosts_without_all_devdoor(added_two)
    assert removed_all.strip() == original.strip()
    assert list_managed_hosts(removed_all) == ()


def test_darwin_adapter_ca_hosts_and_pfctl_idempotency(tmp_path: Path) -> None:
    runner = _RecordingRunner(active_nat=True)
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    pf_conf = tmp_path / "pf.conf"
    pf_conf.write_text('scrub-anchor "com.apple/*"\nanchor "com.apple/*"\n', encoding="utf-8")
    pf_anchor = tmp_path / "com.devdoor"
    pf_token = tmp_path / "pf-token"
    cert_path = tmp_path / "rootCA.pem"
    cert_path.write_text(
        "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", encoding="utf-8"
    )

    adapter = DarwinAdapter(
        runner=runner,
        hosts_path=hosts_file,
        pf_conf_path=pf_conf,
        pf_anchor_path=pf_anchor,
        pf_token_path=pf_token,
    )
    assert adapter.default_tld == ".test"

    adapter.trust_ca(str(cert_path))
    assert adapter.is_ca_trusted() is True
    assert any(
        call[0][:4] == ("sudo", "security", "add-trusted-cert", "-d") for call in runner.calls
    )

    adapter.add_host("app.test")
    assert "127.0.0.1 app.test # devdoor" in hosts_file.read_text(encoding="utf-8")

    adapter.enable_port_forwarding(10080, 10443)
    anchor_text = pf_anchor.read_text(encoding="utf-8")
    assert "rdr pass on lo0 inet proto tcp" in anchor_text
    assert "port 80 -> 127.0.0.1 port 10080" in anchor_text
    assert "port 443 -> 127.0.0.1 port 10443" in anchor_text
    conf_text = pf_conf.read_text(encoding="utf-8")
    assert 'rdr-anchor "com.devdoor"' in conf_text
    assert f'load anchor "com.devdoor" from "{pf_anchor}"' in conf_text
    assert 'scrub-anchor "com.apple/*"' in conf_text
    assert pf_token.read_text(encoding="utf-8").strip() == "9876543210"
    assert adapter.is_port_forwarding_active() is True
    runner.pf_enabled = False
    assert adapter.is_port_forwarding_active() is False
    runner.pf_enabled = True

    # Re-enabling keeps anchor count idempotent and reuses active pfctl reference token
    adapter.enable_port_forwarding(10080, 10443)
    assert pf_conf.read_text(encoding="utf-8").count('rdr-anchor "com.devdoor"') == 1
    assert runner.pf_enable_count == 1
    assert any(call[0][-2:] == ("pfctl", "-e") for call in runner.calls)

    adapter.disable_port_forwarding()
    assert not pf_anchor.exists()
    assert "com.devdoor" not in pf_conf.read_text(encoding="utf-8")
    assert 'scrub-anchor "com.apple/*"' in pf_conf.read_text(encoding="utf-8")
    assert any("9876543210" in call[0] for call in runner.calls)

    adapter.untrust_ca(str(cert_path))
    assert any(call[0][:3] == ("sudo", "security", "remove-trusted-cert") for call in runner.calls)


def test_linux_adapter_distros_iptables_and_nft_fallback(tmp_path: Path) -> None:
    debian_dir = tmp_path / "debian"
    debian_dir.mkdir()
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    cert_path = tmp_path / "rootCA.pem"
    cert_path.write_text("FAKE-CA", encoding="utf-8")

    ipt_runner = _RecordingRunner(active_nat=True, iptables_check_missing=True)
    linux_ipt = LinuxAdapter(
        runner=ipt_runner,
        hosts_path=hosts_file,
        ca_anchor_dirs=(
            (debian_dir, ("update-ca-certificates",), ("update-ca-certificates", "--fresh")),
        ),
        which_fn=lambda tool: "/usr/sbin/iptables" if tool == "iptables" else None,
    )
    assert linux_ipt.default_tld == ".test"
    linux_ipt.trust_ca(str(cert_path))
    assert (debian_dir / "devdoor.crt").exists()
    assert linux_ipt.is_ca_trusted() is True
    assert any(call[0] == ("sudo", "update-ca-certificates") for call in ipt_runner.calls)

    linux_ipt.enable_port_forwarding(10080, 10443)
    assert any(
        call[0][:6] == ("sudo", "iptables", "-t", "nat", "-I", "OUTPUT")
        for call in ipt_runner.calls
    )
    ipt_runner.iptables_check_missing = False
    ipt_runner.iptables_delete_remaining = 2
    assert linux_ipt.is_port_forwarding_active() is True
    ipt_runner.iptables_check_missing = True
    assert linux_ipt.is_port_forwarding_active() is False
    ipt_runner.iptables_check_missing = False
    assert any("--to-ports" in call[0] and "10443" in call[0] for call in ipt_runner.calls)

    linux_ipt.disable_port_forwarding()
    delete_calls = [call for call in ipt_runner.calls if "-D" in call[0] and "OUTPUT" in call[0]]
    assert len(delete_calls) == 2
    assert any(call[0][-2:] == ("-X", "DEVDOOR") for call in ipt_runner.calls)

    linux_ipt.untrust_ca(str(cert_path))
    assert not (debian_dir / "devdoor.crt").exists()
    assert any(
        call[0] == ("sudo", "update-ca-certificates", "--fresh") for call in ipt_runner.calls
    )

    # RHEL + nftables fallback when iptables binary is unavailable
    rhel_dir = tmp_path / "rhel"
    rhel_dir.mkdir()
    nft_runner = _RecordingRunner(active_nat=True)
    linux_nft = LinuxAdapter(
        runner=nft_runner,
        hosts_path=hosts_file,
        ca_anchor_dirs=(
            (rhel_dir, ("update-ca-trust", "extract"), ("update-ca-trust", "extract")),
        ),
        which_fn=lambda tool: "/usr/sbin/nft" if tool == "nft" else None,
    )
    linux_nft.trust_ca(str(cert_path))
    assert (rhel_dir / "devdoor.crt").exists()
    assert any(call[0] == ("sudo", "update-ca-trust", "extract") for call in nft_runner.calls)

    linux_nft.enable_port_forwarding(10080, 10443)
    nft_stdin = [
        stdin for cmd, stdin in nft_runner.calls if cmd == ("sudo", "nft", "-f", "-") and stdin
    ]
    assert len(nft_stdin) == 1
    assert "redirect to :10080" in nft_stdin[0]
    assert "redirect to :10443" in nft_stdin[0]
    assert linux_nft.is_port_forwarding_active() is True

    linux_nft.disable_port_forwarding()
    assert any(
        call[0] == ("sudo", "nft", "delete", "table", "ip", "devdoor") for call in nft_runner.calls
    )
