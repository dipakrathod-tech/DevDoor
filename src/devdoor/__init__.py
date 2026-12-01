"""DevDoor open-source local HTTPS proxy, streaming tunnel, and TUI inspector."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version


def _resolve_version() -> str:
    try:
        return version("devdoor")
    except PackageNotFoundError:
        return "0.2.0"


__version__ = _resolve_version()
__all__ = ["__version__"]
