from __future__ import annotations

from devdoor import __version__


def test_package_version_defined() -> None:
    assert __version__ == "0.1.0"
