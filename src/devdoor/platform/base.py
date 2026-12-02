"""Shared OS platform adapter protocol, hosts-file helpers, and runner utilities."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Protocol

from devdoor.core.router import normalize_host

HOST_TAG = "# devdoor"

CommandRunner = Callable[[Sequence[str], bytes | None], subprocess.CompletedProcess[str]]


class PlatformAdapterError(RuntimeError):
    """Raised when an OS trust, hosts, or port-forwarding operation fails."""


def validate_port_pair(http_port: object, https_port: object) -> None:
    """Validate that HTTP and HTTPS ports are distinct integers inside ``1..65535``."""
    ports: list[int] = []
    for label, port in (("http_port", http_port), ("https_port", https_port)):
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise PlatformAdapterError(f"Invalid {label}: {port!r} (expected integer 1..65535).")
        ports.append(port)
    if ports[0] == ports[1]:
        raise PlatformAdapterError(
            f"http_port and https_port must be distinct ports (both set to {ports[0]})."
        )


def default_command_runner(
    cmd: Sequence[str],
    stdin_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[str]:
    """Execute ``cmd`` cleanly without invoking a shell."""
    stdin_text = stdin_bytes.decode("utf-8") if stdin_bytes is not None else None
    return subprocess.run(
        list(cmd),
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )


def run_checked(
    runner: CommandRunner,
    cmd: Sequence[str],
    *,
    stdin_bytes: bytes | None = None,
    error_prefix: str = "Command failed",
) -> subprocess.CompletedProcess[str]:
    """Run ``cmd`` via ``runner`` and raise ``PlatformAdapterError`` on non-zero exit."""
    result = runner(cmd, stdin_bytes)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise PlatformAdapterError(f"{error_prefix} ({' '.join(cmd)}): {detail}")
    return result


class OSPlatformAdapter(Protocol):
    """Cross-platform interface implemented by Darwin, Linux, and Windows adapters."""

    default_tld: str

    def is_ca_trusted(self, cert_path: str | None = None) -> bool: ...

    def trust_ca(self, cert_path: str) -> None: ...

    def untrust_ca(self, cert_path: str) -> None: ...

    def add_host(self, hostname: str) -> None: ...

    def remove_host(self, hostname: str) -> None: ...

    def remove_all_hosts(self) -> None: ...

    def list_hosts(self) -> tuple[str, ...]: ...

    def enable_port_forwarding(self, http_port: int, https_port: int) -> None: ...

    def disable_port_forwarding(self) -> None: ...

    def is_port_forwarding_active(self) -> bool: ...


def _parse_devdoor_host_line(line: str) -> str | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    before_comment, sep, comment = stripped.partition("#")
    if not sep or comment.strip().lower() != "devdoor":
        return None
    parts = before_comment.split()
    if len(parts) != 2 or parts[0] not in {"127.0.0.1", "::1"}:
        return None
    return normalize_host(parts[1])


def list_managed_hosts(hosts_text: str) -> tuple[str, ...]:
    """Extract all ``# devdoor`` hostnames currently declared in a hosts file."""
    found: list[str] = []
    for line in hosts_text.splitlines():
        host = _parse_devdoor_host_line(line)
        if host and host not in found:
            found.append(host)
    return tuple(found)


def render_hosts_with_added(hosts_text: str, hostname: str) -> str:
    """Return hosts-file contents with ``127.0.0.1 <hostname> # devdoor`` idempotently added."""
    host = normalize_host(hostname)
    if not host:
        raise ValueError(f"Invalid hostname: {hostname!r}")
    if host in list_managed_hosts(hosts_text):
        return hosts_text

    entry = f"127.0.0.1 {host} {HOST_TAG}"
    if not hosts_text:
        return f"{entry}\n"
    separator = "" if hosts_text.endswith("\n") else "\n"
    return f"{hosts_text}{separator}{entry}\n"


def render_hosts_without_host(hosts_text: str, hostname: str) -> str:
    """Remove ``# devdoor`` lines matching ``hostname``, preserving all unrelated lines."""
    target = normalize_host(hostname)
    newline = "\r\n" if "\r\n" in hosts_text else "\n"
    kept = [line for line in hosts_text.splitlines() if _parse_devdoor_host_line(line) != target]
    return newline.join(kept) + (newline if kept else "")


def render_hosts_without_all_devdoor(hosts_text: str) -> str:
    """Remove all ``# devdoor``-managed entries while keeping unrelated lines untouched."""
    newline = "\r\n" if "\r\n" in hosts_text else "\n"
    kept = [line for line in hosts_text.splitlines() if _parse_devdoor_host_line(line) is None]
    return newline.join(kept) + (newline if kept else "")


def _can_write_path_directly(path: Path) -> bool:
    if path.exists():
        return os.access(path, os.W_OK)
    return path.parent.exists() and os.access(path.parent, os.W_OK)


def write_system_text(
    path: Path,
    content: str,
    *,
    runner: CommandRunner,
    use_sudo: bool = True,
) -> None:
    """Write text directly if permitted, else pipe via ``sudo tee``."""
    if _can_write_path_directly(path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return
    cmd = ["sudo", "tee", str(path)] if use_sudo else ["tee", str(path)]
    run_checked(runner, cmd, stdin_bytes=content.encode("utf-8"), error_prefix="Write failed")


def remove_system_file(
    path: Path,
    *,
    runner: CommandRunner,
    use_sudo: bool = True,
) -> None:
    """Remove a system-managed file directly or via ``sudo rm -f``."""
    if not path.exists():
        return
    if _can_write_path_directly(path):
        path.unlink(missing_ok=True)
        return
    cmd = ["sudo", "rm", "-f", str(path)] if use_sudo else ["rm", "-f", str(path)]
    run_checked(runner, cmd, error_prefix="Remove failed")


def mutate_hosts_file(
    hosts_path: Path,
    transform: Callable[[str], str],
    *,
    runner: CommandRunner,
    use_sudo: bool = True,
) -> None:
    """Apply ``transform`` to ``hosts_path`` only rewriting when text actually changes."""
    existing = hosts_path.read_text(encoding="utf-8") if hosts_path.is_file() else ""
    updated = transform(existing)
    if updated == existing:
        return
    write_system_text(hosts_path, updated, runner=runner, use_sudo=use_sudo)


class PosixHostsMixin:
    """Shared POSIX ``/etc/hosts`` adapter methods backed by ``_runner`` and ``_hosts_path``."""

    _runner: CommandRunner
    _hosts_path: Path

    def add_host(self, hostname: str) -> None:
        mutate_hosts_file(
            self._hosts_path,
            lambda text: render_hosts_with_added(text, hostname),
            runner=self._runner,
        )

    def remove_host(self, hostname: str) -> None:
        mutate_hosts_file(
            self._hosts_path,
            lambda text: render_hosts_without_host(text, hostname),
            runner=self._runner,
        )

    def remove_all_hosts(self) -> None:
        mutate_hosts_file(
            self._hosts_path,
            render_hosts_without_all_devdoor,
            runner=self._runner,
        )

    def list_hosts(self) -> tuple[str, ...]:
        if not self._hosts_path.is_file():
            return ()
        return list_managed_hosts(self._hosts_path.read_text(encoding="utf-8"))
