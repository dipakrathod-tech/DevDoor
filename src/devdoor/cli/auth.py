"""CLI commands for authentication and global DevDoor configuration."""

from __future__ import annotations

import asyncio
import json

import typer
from rich.console import Console
from rich.table import Table

from devdoor.cli.validators import parse_cli_log_mode, parse_cli_port
from devdoor.core.config import (
    ConfigError,
    GlobalConfig,
    load_global_config,
    mutate_global_config,
    resolve_paths,
)
from devdoor.tunnel.auth_client import (
    AuthClient,
    clear_credentials,
    normalize_relay_url,
    resolve_relay_url,
)
from devdoor.tunnel.httperr import RelayRequestError

config_app = typer.Typer(help="Inspect and update DevDoor configuration.")

_CONFIG_KEY_ALIASES: dict[str, str] = {
    "relay": "relay-url",
    "tld": "default-tld",
}


def _parse_bool(raw: str) -> bool:
    normalized = raw.strip().lower()
    if normalized in {"true", "1", "yes", "on"}:
        return True
    if normalized in {"false", "0", "no", "off"}:
        return False
    raise typer.BadParameter(f"Expected boolean value, got {raw!r}")


def login_command(
    token: str | None = typer.Option(
        None,
        "--token",
        help="Authenticate directly with a static relay API token.",
    ),
    provider: str | None = typer.Option(
        None,
        "--provider",
        help="OAuth provider hint for browser sign-in (e.g., github or oidc).",
    ),
    relay: str | None = typer.Option(
        None,
        "--relay",
        help="Override the DevDoor relay URL for login.",
    ),
) -> None:
    """Authenticate this machine with a DevDoor relay server."""
    paths = resolve_paths()
    try:
        relay_url = resolve_relay_url(cli_relay=relay, paths=paths)
    except (ValueError, ConfigError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    async def _run() -> None:
        async with AuthClient(paths=paths) as client:
            if token is not None:
                creds = await client.login_with_token(token, relay_url=relay_url)
            else:
                creds = await client.login_with_browser(
                    relay_url=relay_url,
                    provider=provider,
                    notify_fn=typer.echo,
                )
            identity = creds.email or creds.name or "authenticated user"
            typer.echo(f"Logged in to {creds.relay_url} as {identity}.")

    try:
        asyncio.run(_run())
    except (RelayRequestError, TimeoutError) as exc:
        typer.secho(f"Login failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc


def logout_command() -> None:
    """Remove locally stored relay authentication credentials."""
    paths = resolve_paths()
    removed = clear_credentials(paths=paths)
    if removed:
        typer.echo("Logged out and removed saved credentials.")
    else:
        typer.echo("Already logged out (no saved credentials found).")


@config_app.command("set")
def config_set_command(
    key: str = typer.Argument(
        ...,
        help=(
            "Setting name (relay / relay-url, default-tld, log-mode, cors, http-port, https-port)."
        ),
    ),
    value: str = typer.Argument(..., help="New value for the setting."),
) -> None:
    """Update a global DevDoor configuration value."""
    normalized_key = key.strip().lower().replace("_", "-")
    normalized_key = _CONFIG_KEY_ALIASES.get(normalized_key, normalized_key)
    paths = resolve_paths()

    def _apply(cfg: GlobalConfig) -> GlobalConfig:
        if normalized_key == "relay-url":
            return cfg.model_copy(update={"relay_url": normalize_relay_url(value)})
        if normalized_key == "default-tld":
            tld = "." + value.strip().lower().lstrip(".")
            if len(tld) < 2:
                raise typer.BadParameter(f"Invalid default TLD: {value!r}")
            return cfg.model_copy(update={"default_tld": tld})
        if normalized_key == "log-mode":
            return cfg.model_copy(update={"log_mode": parse_cli_log_mode(value)})
        if normalized_key == "cors":
            return cfg.model_copy(update={"cors": _parse_bool(value)})
        if normalized_key == "http-port":
            return cfg.model_copy(update={"http_port": parse_cli_port(value)})
        if normalized_key == "https-port":
            return cfg.model_copy(update={"https_port": parse_cli_port(value)})
        raise typer.BadParameter(f"Unknown configuration key: {key!r}")

    try:
        mutate_global_config(_apply, paths=paths)
    except ValueError as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"Updated {normalized_key}.")


@config_app.command("show")
def config_show_command(
    json_output: bool = typer.Option(
        False,
        "--json",
        help="Print configuration as JSON.",
    ),
) -> None:
    """Display the current global DevDoor configuration."""
    paths = resolve_paths()
    cfg = load_global_config(paths)
    if json_output:
        payload = {
            "home": str(paths.home),
            "relay_url": resolve_relay_url(paths=paths),
            "default_tld": cfg.default_tld,
            "log_mode": cfg.log_mode,
            "cors": cfg.cors,
            "http_port": cfg.http_port,
            "https_port": cfg.https_port,
            "domain_count": len(cfg.domains),
        }
        typer.echo(json.dumps(payload, indent=2))
        return

    table = Table(title="DevDoor Configuration")
    table.add_column("Key", style="cyan")
    table.add_column("Value")
    table.add_row("home", str(paths.home))
    table.add_row("relay-url", resolve_relay_url(paths=paths))
    table.add_row("default-tld", cfg.default_tld or "(platform default)")
    table.add_row("log-mode", cfg.log_mode)
    table.add_row("cors", str(cfg.cors).lower())
    table.add_row("http-port", str(cfg.http_port))
    table.add_row("https-port", str(cfg.https_port))
    table.add_row("domains", str(len(cfg.domains)))
    Console().print(table)
