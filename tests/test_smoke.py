# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path

from typer.testing import CliRunner

from devdoor import __version__
from devdoor.cli.app import app


def test_package_version_and_cli_entrypoint() -> None:
    pyproject_ver = tomllib.loads(
        (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    )["project"]["version"]
    assert __version__ == pyproject_ver
    runner = CliRunner()
    help_res = runner.invoke(app, ["--help"])
    assert help_res.exit_code == 0
    assert "DevDoor" in help_res.output

    ver_res = runner.invoke(app, ["version"])
    assert ver_res.exit_code == 0
    assert f"devdoor {__version__}" in ver_res.output

    mod_res = subprocess.run(
        [sys.executable, "-m", "devdoor", "version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert mod_res.returncode == 0
    assert f"devdoor {__version__}" in mod_res.stdout
