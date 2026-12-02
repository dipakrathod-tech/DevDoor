"""Windows platform adapter (zero-admin ``.localhost`` default + elevated ``.test``)."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import os
from pathlib import Path

from devdoor.core.config import DEFAULT_HTTP_PORT, DEFAULT_HTTPS_PORT
from devdoor.platform.base import (
    CommandRunner,
    default_command_runner,
    list_managed_hosts,
    mutate_hosts_file,
    render_hosts_with_added,
    render_hosts_without_all_devdoor,
    render_hosts_without_host,
    run_checked,
    validate_port_pair,
)
from devdoor.proxy.certs import ROOT_CA_CN


def _default_windows_hosts_path() -> Path:
    system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    return Path(system_root) / "System32" / "drivers" / "etc" / "hosts"


def _parse_netsh_portproxy(output: str) -> dict[tuple[str, int], tuple[str, int]]:
    """Parse ``netsh interface portproxy show v4tov4`` listen->connect endpoints."""
    mappings: dict[tuple[str, int], tuple[str, int]] = {}
    for raw_line in output.splitlines():
        parts = raw_line.split()
        if len(parts) != 4:
            continue
        listen_addr, raw_listen_port, connect_addr, raw_connect_port = parts
        if not (raw_listen_port.isdigit() and raw_connect_port.isdigit()):
            continue
        mappings[(listen_addr.strip().lower(), int(raw_listen_port))] = (
            connect_addr.strip().lower(),
            int(raw_connect_port),
        )
    return mappings


class WindowsAdapter:
    """Windows trust, hosts, and ``netsh`` portproxy adapter."""

    def __init__(
        self,
        *,
        runner: CommandRunner = default_command_runner,
        hosts_path: Path | None = None,
        elevated: bool = False,
        http_port: int = DEFAULT_HTTP_PORT,
        https_port: int = DEFAULT_HTTPS_PORT,
    ) -> None:
        self._runner = runner
        self._hosts_path = hosts_path or _default_windows_hosts_path()
        self._elevated = elevated
        self._http_port = http_port
        self._https_port = https_port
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
        if not self.is_ca_trusted():
            return
        run_checked(
            self._runner,
            ("certutil", *self._certutil_scope(), "-delstore", "Root", ROOT_CA_CN),
            error_prefix="Failed to untrust DevDoor Root CA via certutil",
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
        validate_port_pair(http_port, https_port)
        self._http_port = http_port
        self._https_port = https_port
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
        show_res = self._runner(("netsh", "interface", "portproxy", "show", "v4tov4"), None)
        if show_res.returncode != 0:
            return
        mappings = _parse_netsh_portproxy(show_res.stdout or "")
        for src_port, expected_dst in ((80, self._http_port), (443, self._https_port)):
            if mappings.get(("127.0.0.1", src_port)) != ("127.0.0.1", expected_dst):
                continue
            run_checked(
                self._runner,
                (
                    "netsh",
                    "interface",
                    "portproxy",
                    "delete",
                    "v4tov4",
                    "listenaddress=127.0.0.1",
                    f"listenport={src_port}",
                ),
                error_prefix=f"Failed to remove netsh portproxy rule for port {src_port}",
            )

    def has_port_forwarding_config(self) -> bool:
        """Return whether any Windows netsh portproxy rule points to DevDoor's proxy ports."""
        if not self._elevated:
            return False
        res = self._runner(("netsh", "interface", "portproxy", "show", "v4tov4"), None)
        if res.returncode != 0:
            return False
        mappings = _parse_netsh_portproxy(res.stdout or "")
        return mappings.get(("127.0.0.1", 80)) == ("127.0.0.1", self._http_port) or mappings.get(
            ("127.0.0.1", 443)
        ) == ("127.0.0.1", self._https_port)

    def is_port_forwarding_active(self) -> bool:
        if not self._elevated:
            return False
        res = self._runner(("netsh", "interface", "portproxy", "show", "v4tov4"), None)
        if res.returncode != 0:
            return False
        mappings = _parse_netsh_portproxy(res.stdout or "")
        return mappings.get(("127.0.0.1", 80)) == ("127.0.0.1", self._http_port) and mappings.get(
            ("127.0.0.1", 443)
        ) == ("127.0.0.1", self._https_port)
