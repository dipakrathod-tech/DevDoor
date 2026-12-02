"""Shared Typer parameter parsers for DevDoor CLI modules."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import typer

from devdoor.core.config import LogMode, parse_duration_seconds, parse_log_mode

CLI_CONTEXT_SETTINGS: dict[str, object] = {"help_option_names": ["-h", "--help"]}


def parse_cli_log_mode(raw: str) -> LogMode:
    """Parse ``--log-mode`` or config ``log-mode`` into ``LogMode`` for CLI commands."""
    try:
        return parse_log_mode(raw)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc


def parse_cli_port(raw: str) -> int:
    """Parse a TCP port string (``1..65535``) raising ``typer.BadParameter`` on error."""
    try:
        port = int(raw.strip())
    except ValueError as exc:
        raise typer.BadParameter(f"Expected integer port, got {raw!r}") from exc
    if not (1 <= port <= 65535):
        raise typer.BadParameter(f"Port must be 1..65535, got {port}")
    return port


def resolve_wait_timeout(wait: bool, timeout: str | None) -> float:
    """Validate paired ``--wait`` / ``--timeout`` options and return timeout seconds."""
    if timeout is not None and not wait:
        typer.secho("--timeout requires --wait.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    if timeout is None:
        return 30.0
    try:
        return float(parse_duration_seconds(timeout))
    except ValueError as exc:
        typer.secho(f"Invalid --timeout: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
