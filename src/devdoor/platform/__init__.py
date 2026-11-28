"""Cross-platform OS trust, hosts, and port-forwarding adapters."""

from __future__ import annotations

import sys

from devdoor.platform.base import OSPlatformAdapter, PlatformAdapterError
from devdoor.platform.darwin import DarwinAdapter
from devdoor.platform.linux import LinuxAdapter
from devdoor.platform.windows import WindowsAdapter


def get_platform_adapter(
    *,
    platform_name: str | None = None,
    elevated_windows: bool = False,
) -> OSPlatformAdapter:
    """Return the active OS platform adapter."""
    target = (platform_name or sys.platform).lower()
    if target == "darwin":
        return DarwinAdapter()
    if target.startswith("linux"):
        return LinuxAdapter()
    if target.startswith("win"):
        return WindowsAdapter(elevated=elevated_windows)
    raise PlatformAdapterError(f"Unsupported operating system platform: {target!r}")


__all__ = [
    "DarwinAdapter",
    "LinuxAdapter",
    "OSPlatformAdapter",
    "PlatformAdapterError",
    "WindowsAdapter",
    "get_platform_adapter",
]
