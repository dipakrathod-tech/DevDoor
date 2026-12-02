"""Linux platform adapter (CA trust stores, ``/etc/hosts``, ``iptables``/``nft``)."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import shutil
from collections.abc import Callable, Sequence
from pathlib import Path

from devdoor.platform.base import (
    CommandRunner,
    PlatformAdapterError,
    PosixHostsMixin,
    default_command_runner,
    remove_system_file,
    run_checked,
    validate_port_pair,
    write_system_text,
)

DEFAULT_CA_ANCHOR_DIRS: tuple[tuple[Path, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        Path("/usr/local/share/ca-certificates"),
        ("update-ca-certificates",),
        ("update-ca-certificates", "--fresh"),
    ),
    (
        Path("/etc/pki/ca-trust/source/anchors"),
        ("update-ca-trust", "extract"),
        ("update-ca-trust", "extract"),
    ),
    (
        Path("/etc/ca-certificates/trust-source/anchors"),
        ("trust", "extract-compat"),
        ("trust", "extract-compat"),
    ),
)

IPTABLES_CHAIN = "DEVDOOR"
_OUTPUT_JUMP_SPEC = ("-o", "lo", "-d", "127.0.0.1/32", "-j", IPTABLES_CHAIN)
_MAX_JUMP_CLEANUP = 32


class LinuxAdapter(PosixHostsMixin):
    """Linux privilege adapter handling distro CA stores, hosts, and NAT port redirection."""

    default_tld = ".test"

    def __init__(
        self,
        *,
        runner: CommandRunner = default_command_runner,
        hosts_path: Path = Path("/etc/hosts"),
        ca_anchor_dirs: Sequence[
            tuple[Path, tuple[str, ...], tuple[str, ...]]
        ] = DEFAULT_CA_ANCHOR_DIRS,
        which_fn: Callable[[str], str | None] = shutil.which,
    ) -> None:
        self._runner = runner
        self._hosts_path = hosts_path
        self._ca_anchor_dirs = tuple(ca_anchor_dirs)
        self._which = which_fn

    def _detect_ca_store(self) -> tuple[Path, tuple[str, ...], tuple[str, ...]]:
        for anchor_dir, install_cmd, refresh_cmd in self._ca_anchor_dirs:
            if anchor_dir.is_dir():
                return anchor_dir, install_cmd, refresh_cmd
        raise PlatformAdapterError("No supported Linux CA trust anchor directory found.")

    def is_ca_trusted(self, cert_path: str | None = None) -> bool:
        try:
            anchor_dir, _, _ = self._detect_ca_store()
        except PlatformAdapterError:
            return False
        target = anchor_dir / "devdoor.crt"
        if not target.is_file():
            return False
        if cert_path is not None and Path(cert_path).is_file():
            return target.read_text(encoding="utf-8") == Path(cert_path).read_text(encoding="utf-8")
        return True

    def trust_ca(self, cert_path: str) -> None:
        anchor_dir, install_cmd, _ = self._detect_ca_store()
        pem = Path(cert_path).read_text(encoding="utf-8")
        write_system_text(anchor_dir / "devdoor.crt", pem, runner=self._runner)
        run_checked(
            self._runner,
            ("sudo", *install_cmd),
            error_prefix="Failed to update Linux CA trust store",
        )

    def untrust_ca(self, cert_path: str) -> None:
        del cert_path
        anchor_dir, _, refresh_cmd = self._detect_ca_store()
        cert_file = anchor_dir / "devdoor.crt"
        if not cert_file.exists():
            return
        remove_system_file(cert_file, runner=self._runner)
        run_checked(
            self._runner,
            ("sudo", *refresh_cmd),
            error_prefix="Failed to refresh Linux CA trust store",
        )

    def enable_port_forwarding(self, http_port: int, https_port: int) -> None:
        validate_port_pair(http_port, https_port)
        if self._which("iptables") is not None:
            self._runner(("sudo", "iptables", "-t", "nat", "-N", IPTABLES_CHAIN), None)
            run_checked(self._runner, ("sudo", "iptables", "-t", "nat", "-F", IPTABLES_CHAIN))
            for src_port, dst_port in ((80, http_port), (443, https_port)):
                run_checked(
                    self._runner,
                    (
                        "sudo",
                        "iptables",
                        "-t",
                        "nat",
                        "-A",
                        IPTABLES_CHAIN,
                        "-p",
                        "tcp",
                        "--dport",
                        str(src_port),
                        "-j",
                        "REDIRECT",
                        "--to-ports",
                        str(dst_port),
                    ),
                )
            check = self._runner(
                ("sudo", "iptables", "-t", "nat", "-C", "OUTPUT", *_OUTPUT_JUMP_SPEC),
                None,
            )
            if check.returncode != 0:
                run_checked(
                    self._runner,
                    ("sudo", "iptables", "-t", "nat", "-I", "OUTPUT", "1", *_OUTPUT_JUMP_SPEC),
                )
            return

        if self._which("nft") is not None:
            rules = (
                "table ip devdoor {\n"
                "  chain output {\n"
                "    type nat hook output priority -100; policy accept;\n"
                f'    oifname "lo" ip daddr 127.0.0.1 tcp dport 80 redirect to :{http_port}\n'
                f'    oifname "lo" ip daddr 127.0.0.1 tcp dport 443 redirect to :{https_port}\n'
                "  }\n"
                "}\n"
            )
            run_checked(
                self._runner,
                ("sudo", "nft", "-f", "-"),
                stdin_bytes=rules.encode("utf-8"),
                error_prefix="Failed to apply nftables rules",
            )
            return

        raise PlatformAdapterError("Neither iptables nor nft binary found on PATH.")

    def disable_port_forwarding(self) -> None:
        if self._which("iptables") is not None:
            for _ in range(_MAX_JUMP_CLEANUP):
                exists = self._runner(
                    ("sudo", "iptables", "-t", "nat", "-C", "OUTPUT", *_OUTPUT_JUMP_SPEC),
                    None,
                )
                if exists.returncode != 0:
                    break
                run_checked(
                    self._runner,
                    ("sudo", "iptables", "-t", "nat", "-D", "OUTPUT", *_OUTPUT_JUMP_SPEC),
                    error_prefix="Failed to remove DevDoor iptables jump rule",
                )
            self._runner(("sudo", "iptables", "-t", "nat", "-F", IPTABLES_CHAIN), None)
            self._runner(("sudo", "iptables", "-t", "nat", "-X", IPTABLES_CHAIN), None)
        if self._which("nft") is not None:
            has_table = self._runner(("sudo", "nft", "list", "table", "ip", "devdoor"), None)
            if has_table.returncode == 0:
                run_checked(
                    self._runner,
                    ("sudo", "nft", "delete", "table", "ip", "devdoor"),
                    error_prefix="Failed to remove DevDoor nftables table",
                )

    def is_port_forwarding_active(self) -> bool:
        if self._which("iptables") is not None:
            chain_res = self._runner(("iptables", "-t", "nat", "-S", IPTABLES_CHAIN), None)
            if chain_res.returncode != 0 or "REDIRECT" not in (chain_res.stdout or ""):
                return False
            jump_res = self._runner(
                ("iptables", "-t", "nat", "-C", "OUTPUT", *_OUTPUT_JUMP_SPEC),
                None,
            )
            return jump_res.returncode == 0
        if self._which("nft") is not None:
            res = self._runner(("nft", "list", "table", "ip", "devdoor"), None)
            return res.returncode == 0 and "redirect" in (res.stdout or "")
        return False
