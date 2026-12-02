"""CLI commands for authentication and global DevDoor configuration."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import json
import sys

import typer
from rich.console import Console
from rich.table import Table

from devdoor.cli.validators import CLI_CONTEXT_SETTINGS, parse_cli_log_mode, parse_cli_port
from devdoor.core.config import (
    ConfigError,
    GlobalConfig,
    load_global_config,
    mutate_global_config,
    normalize_upstream_host,
    parse_default_tld,
    resolve_paths,
)
from devdoor.tunnel.auth_client import (
    AuthClient,
    clear_credentials,
    normalize_relay_url,
    resolve_relay_with_source,
)
from devdoor.tunnel.httperr import RelayRequestError

config_app = typer.Typer(
    help="Inspect and update DevDoor configuration.",
    context_settings=CLI_CONTEXT_SETTINGS,
)

_CONFIG_KEY_ALIASES: dict[str, str] = {
    "relay": "relay-url",
    "tld": "default-tld",
    "max-exchanges": "inspector-max-exchanges",
    "timeout": "connect-timeout-seconds",
    "connect-timeout": "connect-timeout-seconds",
}

_CLEAR_TOKENS = frozenset({"", "none", "null", "default"})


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
    token_stdin: bool = typer.Option(
        False,
        "--token-stdin",
        help="Read the static relay API token from standard input.",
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
    allow_insecure_relay: bool = typer.Option(
        False,
        "--allow-insecure-relay",
        help="Allow plaintext http:// relay URLs on non-loopback hosts.",
    ),
) -> None:
    """Authenticate this machine with a DevDoor relay server."""
    if token is not None and token_stdin:
        typer.secho("Cannot combine --token and --token-stdin.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)
    if provider is not None and (token is not None or token_stdin):
        typer.secho(
            "Cannot combine --provider with --token or --token-stdin.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    resolved_token: str | None = None
    if token_stdin:
        resolved_token = sys.stdin.read().strip()
        if not resolved_token:
            typer.secho("No token read from stdin.", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1)
    elif token is not None:
        resolved_token = token.strip()
        if not resolved_token:
            typer.secho("Token must not be empty.", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1)

    paths = resolve_paths()
    try:
        relay_url, _ = resolve_relay_with_source(
            cli_relay=relay,
            paths=paths,
            allow_insecure=allow_insecure_relay,
        )
    except (ValueError, ConfigError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    async def _run() -> None:
        async with AuthClient(paths=paths, allow_insecure=allow_insecure_relay) as client:
            if resolved_token is not None:
                creds = await client.login_with_token(resolved_token, relay_url=relay_url)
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
    except (RelayRequestError, TimeoutError, ValueError) as exc:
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
            "Setting name (relay-url, default-tld, log-mode, cors, cors-origins, "
            "record-secrets, http-port, https-port, control-port, upstream-host, "
            "connect-timeout, inspector-max-exchanges)."
        ),
    ),
    value: str = typer.Argument(..., help="New value for the setting."),
    allow_insecure_relay: bool = typer.Option(
        False,
        "--allow-insecure-relay",
        help="Allow plaintext http:// relay URLs on non-loopback hosts.",
    ),
) -> None:
    """Update a global DevDoor configuration value."""
    normalized_key = key.strip().lower().replace("_", "-")
    normalized_key = _CONFIG_KEY_ALIASES.get(normalized_key, normalized_key)
    paths = resolve_paths()

    def _apply(cfg: GlobalConfig) -> GlobalConfig:
        raw_trimmed = value.strip()
        if normalized_key == "relay-url":
            if raw_trimmed.lower() in _CLEAR_TOKENS:
                return cfg.model_copy(update={"relay_url": None})
            normalized_relay = normalize_relay_url(value, allow_insecure=allow_insecure_relay)
            return cfg.model_copy(update={"relay_url": normalized_relay})
        if normalized_key == "default-tld":
            if raw_trimmed.lower() in _CLEAR_TOKENS:
                return cfg.model_copy(update={"default_tld": None})
            return cfg.model_copy(update={"default_tld": parse_default_tld(value)})
        if normalized_key == "log-mode":
            return cfg.model_copy(update={"log_mode": parse_cli_log_mode(value)})
        if normalized_key == "cors":
            return cfg.model_copy(update={"cors": _parse_bool(value)})
        if normalized_key == "cors-origins":
            if raw_trimmed.lower() in _CLEAR_TOKENS:
                return cfg.model_copy(update={"cors_allowed_origins": []})
            origins = [item.strip() for item in value.split(",") if item.strip()]
            return cfg.model_copy(update={"cors_allowed_origins": origins})
        if normalized_key == "record-secrets":
            return cfg.model_copy(update={"record_secrets": _parse_bool(value)})
        if normalized_key == "http-port":
            return cfg.model_copy(update={"http_port": parse_cli_port(value)})
        if normalized_key == "https-port":
            return cfg.model_copy(update={"https_port": parse_cli_port(value)})
        if normalized_key == "control-port":
            if raw_trimmed.lower() in {"0", "auto", "default"}:
                return cfg.model_copy(update={"control_port": 0})
            return cfg.model_copy(update={"control_port": parse_cli_port(value)})
        if normalized_key == "upstream-host":
            return cfg.model_copy(update={"upstream_host": normalize_upstream_host(value)})
        if normalized_key == "connect-timeout-seconds":
            try:
                seconds = float(raw_trimmed)
            except ValueError as exc:
                raise typer.BadParameter(f"Expected positive float seconds, got {value!r}") from exc
            if not (0.0 < seconds <= 300.0):
                raise typer.BadParameter("connect-timeout must be between 0 and 300 seconds.")
            return cfg.model_copy(update={"connect_timeout_seconds": seconds})
        if normalized_key == "inspector-max-exchanges":
            try:
                count = int(raw_trimmed)
            except ValueError as exc:
                raise typer.BadParameter(f"Expected integer, got {value!r}") from exc
            if not (1 <= count <= 100_000):
                raise typer.BadParameter("inspector-max-exchanges must be between 1 and 100000.")
            return cfg.model_copy(update={"inspector_max_exchanges": count})
        raise typer.BadParameter(f"Unknown configuration key: {key!r}")

    def _validated_apply(cfg: GlobalConfig) -> GlobalConfig:
        updated = _apply(cfg)
        return GlobalConfig.model_validate(updated.model_dump())

    try:
        mutate_global_config(_validated_apply, paths=paths)
    except ValueError as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"Updated {normalized_key}.")


@config_app.command("unset")
def config_unset_command(
    key: str = typer.Argument(
        ...,
        help="Optional setting to reset (relay-url, default-tld, cors-origins).",
    ),
) -> None:
    """Reset an optional configuration key back to its default behavior."""
    normalized_key = key.strip().lower().replace("_", "-")
    normalized_key = _CONFIG_KEY_ALIASES.get(normalized_key, normalized_key)
    paths = resolve_paths()

    def _reset_key(cfg: GlobalConfig) -> GlobalConfig:
        if normalized_key == "relay-url":
            return cfg.model_copy(update={"relay_url": None})
        if normalized_key == "default-tld":
            return cfg.model_copy(update={"default_tld": None})
        if normalized_key == "cors-origins":
            return cfg.model_copy(update={"cors_allowed_origins": []})
        raise typer.BadParameter(
            f"Key {key!r} cannot be unset (supported: relay-url, default-tld, cors-origins)."
        )

    try:
        mutate_global_config(_reset_key, paths=paths)
    except ValueError as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
    typer.echo(f"Reset {normalized_key} to default.")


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
    try:
        cfg = load_global_config(paths)
        resolved_relay, relay_source = resolve_relay_with_source(
            paths=paths,
            allow_insecure=True,
        )
    except (ConfigError, ValueError) as exc:
        typer.secho(f"Configuration error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
    if json_output:
        payload = {
            "home": str(paths.home),
            "relay_url": resolved_relay,
            "relay_source": relay_source,
            "default_tld": cfg.default_tld,
            "log_mode": cfg.log_mode,
            "cors": cfg.cors,
            "cors_allowed_origins": cfg.cors_allowed_origins,
            "record_secrets": cfg.record_secrets,
            "http_port": cfg.http_port,
            "https_port": cfg.https_port,
            "control_port": cfg.control_port,
            "upstream_host": cfg.upstream_host,
            "connect_timeout_seconds": cfg.connect_timeout_seconds,
            "inspector_max_exchanges": cfg.inspector_max_exchanges,
            "domain_count": len(cfg.domains),
        }
        typer.echo(json.dumps(payload, indent=2))
        return

    table = Table(title="DevDoor Configuration")
    table.add_column("Key", style="cyan")
    table.add_column("Value")
    table.add_row("home", str(paths.home))
    table.add_row("relay-url", f"{resolved_relay} ({relay_source})")
    table.add_row("default-tld", cfg.default_tld or "(platform default)")
    table.add_row("log-mode", cfg.log_mode)
    table.add_row("cors", str(cfg.cors).lower())
    table.add_row("cors-origins", ", ".join(cfg.cors_allowed_origins) or "(none)")
    table.add_row("record-secrets", str(cfg.record_secrets).lower())
    table.add_row("http-port", str(cfg.http_port))
    table.add_row("https-port", str(cfg.https_port))
    table.add_row("control-port", str(cfg.control_port or "auto"))
    table.add_row("upstream-host", cfg.upstream_host)
    table.add_row("connect-timeout", f"{cfg.connect_timeout_seconds:g}s")
    table.add_row("inspector-max-exchanges", str(cfg.inspector_max_exchanges))
    table.add_row("domains", str(len(cfg.domains)))
    Console().print(table)
