"""CLI subcommands for custom domains and reserved vanity subdomains."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import json

import typer
from rich.console import Console
from rich.table import Table

from devdoor.cli.validators import CLI_CONTEXT_SETTINGS
from devdoor.core.config import ConfigError, resolve_paths
from devdoor.tunnel.auth_client import (
    describe_missing_auth,
    resolve_auth_token,
    resolve_relay_url,
)
from devdoor.tunnel.httperr import RelayRequestError
from devdoor.tunnel.relay_api import DomainRecord, RelayApiClient

domain_app = typer.Typer(
    help="Manage verified custom domains on the relay.",
    context_settings=CLI_CONTEXT_SETTINGS,
)
subdomain_app = typer.Typer(
    help="Manage reserved vanity subdomains on the relay.",
    context_settings=CLI_CONTEXT_SETTINGS,
)


def _require_client_args(relay: str | None, *, allow_insecure: bool = False) -> tuple[str, str]:
    paths = resolve_paths()
    try:
        relay_url = resolve_relay_url(cli_relay=relay, paths=paths, allow_insecure=allow_insecure)
    except (ConfigError, ValueError) as exc:
        typer.secho(f"Invalid relay URL: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
    token = resolve_auth_token(paths=paths, relay_url=relay_url)
    if not token:
        typer.secho(
            describe_missing_auth(relay_url, paths=paths),
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)
    return relay_url, token


def _print_dns_instructions(record: DomainRecord) -> None:
    typer.echo(f"Domain: {record.domain} (id: {record.id})")
    if record.txt_name and record.txt_value:
        typer.echo(f"  TXT    {record.txt_name}  ->  {record.txt_value}")
    if record.cname_target:
        typer.echo(f"  CNAME  {record.domain}  ->  {record.cname_target}")
    elif record.a_target:
        typer.echo(f"  A      {record.domain}  ->  {record.a_target}")


@domain_app.command("add")
def domain_add_command(
    fqdn: str = typer.Argument(..., help="Custom fully qualified domain name to register."),
    relay: str | None = typer.Option(None, "--relay", help="Override relay URL."),
    allow_insecure_relay: bool = typer.Option(
        False, "--allow-insecure-relay", help="Allow plaintext http:// relay URLs."
    ),
    json_output: bool = typer.Option(False, "--json", help="Print output as JSON."),
) -> None:
    """Register a custom domain and print DNS verification records."""
    relay_url, token = _require_client_args(relay, allow_insecure=allow_insecure_relay)

    async def _run() -> DomainRecord:
        async with RelayApiClient(
            relay_url=relay_url, token=token, allow_insecure=allow_insecure_relay
        ) as client:
            return await client.add_domain(fqdn)

    try:
        record = asyncio.run(_run())
    except (RelayRequestError, ValueError) as exc:
        typer.secho(f"Failed to add domain: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(record.model_dump_json(indent=2))
        return
    _print_dns_instructions(record)


@domain_app.command("list")
def domain_list_command(
    relay: str | None = typer.Option(None, "--relay", help="Override relay URL."),
    allow_insecure_relay: bool = typer.Option(
        False, "--allow-insecure-relay", help="Allow plaintext http:// relay URLs."
    ),
    json_output: bool = typer.Option(False, "--json", help="Print output as JSON."),
) -> None:
    """List custom domains registered to your account."""
    relay_url, token = _require_client_args(relay, allow_insecure=allow_insecure_relay)

    async def _run() -> list[DomainRecord]:
        async with RelayApiClient(
            relay_url=relay_url, token=token, allow_insecure=allow_insecure_relay
        ) as client:
            return await client.list_domains()

    try:
        records = asyncio.run(_run())
    except (RelayRequestError, ValueError) as exc:
        typer.secho(f"Failed to list domains: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps([item.model_dump() for item in records], indent=2))
        return

    table = Table(title="Custom Domains")
    table.add_column("Domain", style="cyan")
    table.add_column("Verified")
    table.add_column("CNAME / Target")
    for item in records:
        status = "yes" if item.verified else "pending"
        target = item.cname_target or item.a_target or "-"
        table.add_row(item.domain, status, target)
    Console().print(table)


@domain_app.command("verify")
def domain_verify_command(
    fqdn: str = typer.Argument(..., help="Custom domain name or ID to verify."),
    relay: str | None = typer.Option(None, "--relay", help="Override relay URL."),
    allow_insecure_relay: bool = typer.Option(
        False, "--allow-insecure-relay", help="Allow plaintext http:// relay URLs."
    ),
    json_output: bool = typer.Option(False, "--json", help="Print output as JSON."),
) -> None:
    """Verify DNS ownership records for a registered custom domain."""
    relay_url, token = _require_client_args(relay, allow_insecure=allow_insecure_relay)

    async def _run() -> DomainRecord:
        async with RelayApiClient(
            relay_url=relay_url, token=token, allow_insecure=allow_insecure_relay
        ) as client:
            return await client.verify_domain(fqdn)

    try:
        record = asyncio.run(_run())
    except (RelayRequestError, ValueError) as exc:
        typer.secho(f"Verification failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(record.model_dump_json(indent=2))
        return
    state = "verified" if record.verified else "pending DNS propagation"
    typer.echo(f"{record.domain}: {state}")


@domain_app.command("remove")
def domain_remove_command(
    fqdn: str = typer.Argument(..., help="Custom domain name or ID to remove."),
    force: bool = typer.Option(False, "--force", "-f", help="Disconnect active tunnels."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt on conflict."),
    relay: str | None = typer.Option(None, "--relay", help="Override relay URL."),
    allow_insecure_relay: bool = typer.Option(
        False, "--allow-insecure-relay", help="Allow plaintext http:// relay URLs."
    ),
) -> None:
    """Remove a registered custom domain from your account."""
    relay_url, token = _require_client_args(relay, allow_insecure=allow_insecure_relay)

    async def _delete(*, use_force: bool) -> None:
        async with RelayApiClient(
            relay_url=relay_url, token=token, allow_insecure=allow_insecure_relay
        ) as client:
            await client.remove_domain(fqdn, force=use_force)

    try:
        asyncio.run(_delete(use_force=force))
    except RelayRequestError as exc:
        if exc.status == 409 and not force:
            confirmed = yes or typer.confirm(
                f"{fqdn} has an active tunnel. Force remove and drop the tunnel?"
            )
            if not confirmed:
                raise typer.Exit(code=1) from exc
            try:
                asyncio.run(_delete(use_force=True))
            except (RelayRequestError, ValueError) as retry_exc:
                typer.secho(f"Remove failed: {retry_exc}", fg=typer.colors.RED, err=True)
                raise typer.Exit(code=1) from retry_exc
        else:
            typer.secho(f"Remove failed: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1) from exc
    except ValueError as exc:
        typer.secho(f"Remove failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"Removed custom domain {fqdn}.")


@subdomain_app.command("list")
def subdomain_list_command(
    relay: str | None = typer.Option(None, "--relay", help="Override relay URL."),
    allow_insecure_relay: bool = typer.Option(
        False, "--allow-insecure-relay", help="Allow plaintext http:// relay URLs."
    ),
    json_output: bool = typer.Option(False, "--json", help="Print output as JSON."),
) -> None:
    """List reserved vanity subdomains on your account."""
    relay_url, token = _require_client_args(relay, allow_insecure=allow_insecure_relay)

    async def _run() -> list[dict[str, object]]:
        async with RelayApiClient(
            relay_url=relay_url, token=token, allow_insecure=allow_insecure_relay
        ) as client:
            records = await client.list_subdomains()
            return [item.model_dump() for item in records]

    try:
        items = asyncio.run(_run())
    except (RelayRequestError, ValueError) as exc:
        typer.secho(f"Failed to list subdomains: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(items, indent=2))
        return

    table = Table(title="Reserved Subdomains")
    table.add_column("Subdomain", style="cyan")
    table.add_column("URL")
    table.add_column("Active")
    for item in items:
        table.add_row(str(item["name"]), str(item["url"]), "yes" if item["active"] else "no")
    Console().print(table)


@subdomain_app.command("release")
def subdomain_release_command(
    name: str = typer.Argument(..., help="Reserved subdomain name to release."),
    relay: str | None = typer.Option(None, "--relay", help="Override relay URL."),
    allow_insecure_relay: bool = typer.Option(
        False, "--allow-insecure-relay", help="Allow plaintext http:// relay URLs."
    ),
) -> None:
    """Release a reserved vanity subdomain back to the shared pool."""
    relay_url, token = _require_client_args(relay, allow_insecure=allow_insecure_relay)

    async def _run() -> None:
        async with RelayApiClient(
            relay_url=relay_url, token=token, allow_insecure=allow_insecure_relay
        ) as client:
            await client.release_subdomain(name)

    try:
        asyncio.run(_run())
    except (RelayRequestError, ValueError) as exc:
        typer.secho(f"Failed to release subdomain: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    typer.echo(f"Released subdomain {name}.")
