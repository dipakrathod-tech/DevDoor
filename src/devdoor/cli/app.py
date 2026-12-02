"""Root Typer CLI application for DevDoor."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import platform
import shutil
import subprocess
from collections.abc import Callable
from typing import Annotated

import typer

from devdoor import __version__
from devdoor.cli.auth import config_app, login_command, logout_command
from devdoor.cli.domains import domain_app, subdomain_app
from devdoor.cli.inspector import inspect_command, logs_command
from devdoor.cli.local import (
    daemon_entrypoint,
    doctor_command,
    down_command,
    list_command,
    reset_command,
    start_command,
    stop_command,
    uninstall_command,
    up_command,
)
from devdoor.cli.share import share_command
from devdoor.cli.validators import CLI_CONTEXT_SETTINGS

app = typer.Typer(
    name="devdoor",
    help="Open-source local HTTPS domain proxy, streaming tunnel, and TUI inspector.",
    no_args_is_help=True,
    context_settings=CLI_CONTEXT_SETTINGS,
)


def _format_version() -> str:
    return f"devdoor {__version__} (Python {platform.python_version()})"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(_format_version())
        raise typer.Exit()


@app.callback()
def root_callback(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-v",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Print installed DevDoor version and exit.",
        ),
    ] = False,
) -> None:
    """DevDoor CLI entrypoint."""
    del version


app.command("start")(start_command)
app.command("stop")(stop_command)
app.command("up")(up_command)
app.command("down")(down_command)
app.command("list")(list_command)
app.command("ls")(list_command)
app.command("doctor")(doctor_command)
app.command("reset")(reset_command)
app.command("uninstall")(uninstall_command)
app.command("login")(login_command)
app.command("logout")(logout_command)
app.command("share")(share_command)
app.command("inspect")(inspect_command)
app.command("logs")(logs_command)
app.command("_daemon", hidden=True)(daemon_entrypoint)
app.add_typer(config_app, name="config")
app.add_typer(domain_app, name="domain")
app.add_typer(subdomain_app, name="subdomain")


@app.command("version")
def version_command() -> None:
    """Print installed DevDoor version and Python runtime."""
    typer.echo(_format_version())


def detect_upgrade_command(
    which_fn: Callable[[str], str | None] = shutil.which,
) -> list[str] | None:
    """Select the available user package manager command for upgrading DevDoor."""
    if which_fn("uv") is not None:
        return ["uv", "tool", "upgrade", "devdoor"]
    if which_fn("pipx") is not None:
        return ["pipx", "upgrade", "devdoor"]
    if which_fn("pip") is not None:
        return ["pip", "install", "-U", "devdoor"]
    return None


@app.command("upgrade")
@app.command("update")
def upgrade_command(
    check_only: bool = typer.Option(
        False,
        "--check",
        help="Print upgrade command without executing it.",
    ),
) -> None:
    """Upgrade DevDoor to the latest published release."""
    cmd = detect_upgrade_command()
    if cmd is None:
        typer.secho(
            "No supported package manager found. Upgrade manually with: uv tool upgrade devdoor",
            fg=typer.colors.YELLOW,
        )
        return
    if check_only:
        typer.echo(f"Run: {' '.join(cmd)}")
        return
    result = subprocess.run(cmd, check=False)
    if result.returncode != 0:
        raise typer.Exit(code=result.returncode)


def main() -> None:
    """Console entrypoint for the ``devdoor`` CLI."""
    app()
