from __future__ import annotations

import subprocess
import sys

from typer.testing import CliRunner

from devdoor import __version__
from devdoor.cli.app import app


def test_package_version_and_cli_entrypoint() -> None:
    assert __version__ == "0.1.0"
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
