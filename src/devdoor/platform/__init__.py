"""Cross-platform OS trust, hosts, and port-forwarding adapters."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import sys

from devdoor.core.config import DEFAULT_HTTP_PORT, DEFAULT_HTTPS_PORT
from devdoor.platform.base import OSPlatformAdapter, PlatformAdapterError
from devdoor.platform.darwin import DarwinAdapter
from devdoor.platform.linux import LinuxAdapter
from devdoor.platform.windows import WindowsAdapter


def get_platform_adapter(
    *,
    platform_name: str | None = None,
    elevated_windows: bool = False,
    http_port: int = DEFAULT_HTTP_PORT,
    https_port: int = DEFAULT_HTTPS_PORT,
) -> OSPlatformAdapter:
    """Return the active OS platform adapter."""
    target = (platform_name or sys.platform).lower()
    if target == "darwin":
        return DarwinAdapter()
    if target.startswith("linux"):
        return LinuxAdapter()
    if target.startswith("win"):
        return WindowsAdapter(
            elevated=elevated_windows,
            http_port=http_port,
            https_port=https_port,
        )
    raise PlatformAdapterError(f"Unsupported operating system platform: {target!r}")


__all__ = [
    "DarwinAdapter",
    "LinuxAdapter",
    "OSPlatformAdapter",
    "PlatformAdapterError",
    "WindowsAdapter",
    "get_platform_adapter",
]
