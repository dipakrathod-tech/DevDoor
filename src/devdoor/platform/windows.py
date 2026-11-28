"""Windows platform adapter (zero-admin ``.localhost`` default + elevated ``.test``)."""

from __future__ import annotations

import os
from pathlib import Path

from devdoor.platform.base import (
    CommandRunner,
    default_command_runner,
    list_managed_hosts,
    mutate_hosts_file,
    render_hosts_with_added,
    render_hosts_without_all_devdoor,
    render_hosts_without_host,
    run_checked,
)
from devdoor.proxy.certs import ROOT_CA_CN


def _default_windows_hosts_path() -> Path:
    system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    return Path(system_root) / "System32" / "drivers" / "etc" / "hosts"


class WindowsAdapter:
    """Windows trust, hosts, and ``netsh`` portproxy adapter."""

    def __init__(
        self,
        *,
        runner: CommandRunner = default_command_runner,
        hosts_path: Path | None = None,
        elevated: bool = False,
    ) -> None:
        self._runner = runner
        self._hosts_path = hosts_path or _default_windows_hosts_path()
        self._elevated = elevated
        self.default_tld = ".test" if elevated else ".localhost"

    def _certutil_scope(self) -> tuple[str, ...]:
        return () if self._elevated else ("-user",)

    def is_ca_trusted(self, cert_path: str | None = None) -> bool:
        del cert_path
        res = self._runner(
            ("certutil", *self._certutil_scope(), "-verifystore", "Root", ROOT_CA_CN),
            None,
        )
        return res.returncode == 0 and ROOT_CA_CN in (res.stdout or "")

    def trust_ca(self, cert_path: str) -> None:
        run_checked(
            self._runner,
            ("certutil", *self._certutil_scope(), "-addstore", "Root", cert_path),
            error_prefix="Failed to trust DevDoor Root CA via certutil",
        )

    def untrust_ca(self, cert_path: str) -> None:
        del cert_path
        self._runner(
            ("certutil", *self._certutil_scope(), "-delstore", "Root", ROOT_CA_CN),
            None,
        )

    def add_host(self, hostname: str) -> None:
        if not self._elevated:
            return
        mutate_hosts_file(
            self._hosts_path,
            lambda text: render_hosts_with_added(text, hostname),
            runner=self._runner,
            use_sudo=False,
        )

    def remove_host(self, hostname: str) -> None:
        if not self._elevated:
            return
        mutate_hosts_file(
            self._hosts_path,
            lambda text: render_hosts_without_host(text, hostname),
            runner=self._runner,
            use_sudo=False,
        )

    def remove_all_hosts(self) -> None:
        if not self._elevated:
            return
        mutate_hosts_file(
            self._hosts_path,
            render_hosts_without_all_devdoor,
            runner=self._runner,
            use_sudo=False,
        )

    def list_hosts(self) -> tuple[str, ...]:
        if not self._elevated or not self._hosts_path.is_file():
            return ()
        return list_managed_hosts(self._hosts_path.read_text(encoding="utf-8"))

    def enable_port_forwarding(self, http_port: int, https_port: int) -> None:
        if not self._elevated:
            return
        for src_port, dst_port in ((80, http_port), (443, https_port)):
            run_checked(
                self._runner,
                (
                    "netsh",
                    "interface",
                    "portproxy",
                    "add",
                    "v4tov4",
                    "listenaddress=127.0.0.1",
                    f"listenport={src_port}",
                    "connectaddress=127.0.0.1",
                    f"connectport={dst_port}",
                ),
                error_prefix="Failed to add netsh portproxy rule",
            )

    def disable_port_forwarding(self) -> None:
        if not self._elevated:
            return
        for src_port in (80, 443):
            self._runner(
                (
                    "netsh",
                    "interface",
                    "portproxy",
                    "delete",
                    "v4tov4",
                    "listenaddress=127.0.0.1",
                    f"listenport={src_port}",
                ),
                None,
            )

    def is_port_forwarding_active(self) -> bool:
        if not self._elevated:
            return False
        res = self._runner(("netsh", "interface", "portproxy", "show", "v4tov4"), None)
        out = res.stdout or ""
        return res.returncode == 0 and "127.0.0.1" in out and "443" in out
