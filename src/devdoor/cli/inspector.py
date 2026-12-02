"""CLI commands for inspecting stored traffic logs (``devdoor logs``)."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import Callable
from typing import Annotated, cast

import aiohttp
import typer

from devdoor.core.config import (
    DEFAULT_INSPECTOR_MAX_EXCHANGES,
    ConfigError,
    DevDoorPaths,
    load_global_config,
    resolve_paths,
)
from devdoor.core.engine import control_events_ws_url, is_process_alive, load_daemon_state
from devdoor.core.events import CapturedExchange, format_access_log
from devdoor.core.router import normalize_host
from devdoor.inspector.store import InspectorStore
from devdoor.tui.inspector_app import run_inspect_tui


async def _follow_via_daemon_ws(
    *,
    ws_url: str,
    token: str,
    normalized_domain: str | None,
    stop_event: asyncio.Event | None,
    output_fn: Callable[[str], None],
) -> None:
    timeout = aiohttp.ClientTimeout(total=None, connect=5.0, sock_read=None)
    async with (
        aiohttp.ClientSession(timeout=timeout) as session,
        session.ws_connect(
            ws_url,
            headers={"Authorization": f"Bearer {token}"},
        ) as ws,
    ):
        while stop_event is None or not stop_event.is_set():
            recv_task = asyncio.create_task(ws.receive())
            waiters: set[asyncio.Task[object]] = {cast(asyncio.Task[object], recv_task)}
            stop_task: asyncio.Task[bool] | None = None
            if stop_event is not None:
                stop_task = asyncio.create_task(stop_event.wait())
                waiters.add(cast(asyncio.Task[object], stop_task))

            try:
                done, _ = await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for pending in waiters:
                    if not pending.done():
                        pending.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await pending
            if stop_task is not None and stop_task in done:
                return

            msg = recv_task.result()
            if msg.type == aiohttp.WSMsgType.TEXT:
                raw: object = json.loads(msg.data)
                if isinstance(raw, dict):
                    mapping = {str(k): v for k, v in cast(dict[object, object], raw).items()}
                    exchange = CapturedExchange.from_event_dict(mapping)
                    if normalized_domain and normalize_host(exchange.host) != normalized_domain:
                        continue
                    line = format_access_log(exchange)
                    if line is not None:
                        output_fn(line)
            elif msg.type in {
                aiohttp.WSMsgType.CLOSE,
                aiohttp.WSMsgType.CLOSING,
                aiohttp.WSMsgType.CLOSED,
            }:
                return


async def follow_logs(
    *,
    domain: str | None = None,
    paths: DevDoorPaths | None = None,
    stop_event: asyncio.Event | None = None,
    output_fn: Callable[[str], None] = typer.echo,
    poll_interval: float = 0.25,
) -> None:
    """Stream live formatted access logs from daemon WS events or SQLite WAL polling."""
    resolved = paths or resolve_paths()
    normalized_domain = normalize_host(domain) if domain else None

    state = load_daemon_state(resolved)
    if state is not None and is_process_alive(state.pid):
        ws_url = control_events_ws_url(state.control_url)
        try:
            await _follow_via_daemon_ws(
                ws_url=ws_url,
                token=state.token,
                normalized_domain=normalized_domain,
                stop_event=stop_event,
                output_fn=output_fn,
            )
            return
        except aiohttp.ClientError, TimeoutError, OSError:
            pass

    max_exchanges = DEFAULT_INSPECTOR_MAX_EXCHANGES
    with contextlib.suppress(ConfigError):
        max_exchanges = load_global_config(resolved).inspector_max_exchanges

    seen_ids: set[str] = set()
    async with InspectorStore(paths=resolved, max_exchanges=max_exchanges) as store:
        for initial in await store.list_exchanges(limit=50, host=normalized_domain):
            seen_ids.add(initial.id)
        while stop_event is None or not stop_event.is_set():
            rows = await store.list_exchanges(limit=50, host=normalized_domain)
            for item in reversed(rows):
                if item.id not in seen_ids:
                    seen_ids.add(item.id)
                    line = format_access_log(item)
                    if line is not None:
                        output_fn(line)
            if stop_event is not None:
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=poll_interval)
                    return
                except TimeoutError:
                    continue
            await asyncio.sleep(poll_interval)


def logs_command(
    domain: Annotated[
        str | None,
        typer.Argument(help="Optional domain filter."),
    ] = None,
    follow: Annotated[
        bool,
        typer.Option("--follow", "-f", help="Follow live traffic events as they arrive."),
    ] = False,
    flush: Annotated[
        bool,
        typer.Option("--flush", help="Delete all stored traffic logs from inspector.db."),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip confirmation prompt for --flush."),
    ] = False,
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", help="Maximum recent exchanges to display."),
    ] = 50,
) -> None:
    """View, tail, or clear stored HTTP and tunnel request logs."""
    if flush and (follow or domain is not None):
        typer.secho(
            "Cannot combine --flush with --follow or a [domain] filter.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    paths = resolve_paths()
    try:
        cfg = load_global_config(paths)
    except ConfigError as exc:
        typer.secho(f"Invalid DevDoor config: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    if flush:
        if not yes and not typer.confirm("Clear all stored DevDoor traffic logs?"):
            raise typer.Exit(code=1)

        async def _clear() -> int:
            async with InspectorStore(
                paths=paths, max_exchanges=cfg.inspector_max_exchanges
            ) as store:
                return await store.clear_exchanges()

        deleted = asyncio.run(_clear())
        typer.echo(f"Cleared {deleted} stored exchange(s).")
        return

    normalized_domain = normalize_host(domain) if domain else None

    async def _fetch_recent() -> list[CapturedExchange]:
        async with InspectorStore(paths=paths, max_exchanges=cfg.inspector_max_exchanges) as store:
            return await store.list_exchanges(limit=limit, host=normalized_domain)

    rows = asyncio.run(_fetch_recent())
    printed = 0
    for item in reversed(rows):
        line = format_access_log(item)
        if line is not None:
            typer.echo(line)
            printed += 1

    if not follow and printed == 0:
        typer.echo("No logs recorded yet.")
        return

    if follow:
        with contextlib.suppress(KeyboardInterrupt):
            asyncio.run(follow_logs(domain=normalized_domain, paths=paths))


def launch_inspect_tui(*, domain: str | None = None, limit: int = 200) -> None:
    """Open the interactive Textual inspector UI."""
    asyncio.run(run_inspect_tui(domain=domain, limit=limit, paths=resolve_paths()))


def inspect_command(
    domain: Annotated[
        str | None,
        typer.Option("--domain", "-d", help="Filter captured traffic to a single host."),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", help="Maximum recent exchanges to load."),
    ] = 200,
) -> None:
    """Launch the interactive split-pane TUI traffic inspector."""
    try:
        with contextlib.suppress(KeyboardInterrupt):
            launch_inspect_tui(domain=domain, limit=limit)
    except ConfigError as exc:
        typer.secho(f"Invalid DevDoor config: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
