"""DevDoor open-source local HTTPS proxy, streaming tunnel, and TUI inspector."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version


def _resolve_version() -> str:
    try:
        return version("devdoor")
    except PackageNotFoundError:
        return "0.2.1"


__version__ = _resolve_version()
__all__ = ["__version__"]
