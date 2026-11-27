"""Implementation of the ``devdoor share`` public streaming tunnel CLI command."""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import signal
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Annotated, Protocol, cast

import typer

from devdoor.core.config import (
    ConfigError,
    LogMode,
    ProjectConfig,
    ServiceConfig,
    load_project_config,
    parse_duration_seconds,
    resolve_paths,
)
from devdoor.core.events import CapturedExchange, TrafficEventBus
from devdoor.core.protocol import RegistrationResponse
from devdoor.core.router import Router
from devdoor.proxy.forwarder import Forwarder
from devdoor.tunnel.auth_client import resolve_auth_token, resolve_relay_url
from devdoor.tunnel.client import (
    TunnelClient,
    TunnelConfig,
    TunnelRejectionError,
    TunnelTerminatedError,
)
from devdoor.tunnel.relay_api import SubdomainValidationError, validate_subdomain

parse_ttl_seconds = parse_duration_seconds


class ShareError(ValueError):
    """Raised when ``devdoor share`` arguments or config cannot be resolved."""


@dataclass(frozen=True, slots=True)
class ShareTarget:
    """Resolved local service and in-process router for ``devdoor share``."""

    service: ServiceConfig
    router: Router
    log_mode: LogMode
    config_path: Path | None = None


def _match_project_service(services: list[ServiceConfig], selector: str) -> ServiceConfig:
    needle = selector.strip().lower()
    matches = [
        svc
        for svc in services
        if (svc.name and svc.name.lower() == needle)
        or svc.domain.lower() == needle
        or svc.domain.split(".", 1)[0].lower() == needle
    ]
    if not matches:
        names = ", ".join(svc.name or svc.domain for svc in services)
        raise ShareError(f"Service {selector!r} not found. Available services: {names}")
    if len(matches) > 1:
        names = ", ".join(svc.domain for svc in matches)
        raise ShareError(f"Ambiguous service selector {selector!r}; matched: {names}")
    return matches[0]


def resolve_share_target(
    *,
    service: str | None = None,
    port: int | None = None,
    config_path: Path | None = None,
    cwd: Path | None = None,
    cors: bool = False,
) -> ShareTarget:
    """Resolve ``--port`` or ``devdoor.yaml`` service routes into an in-process ``Router``."""
    if service is not None and port is not None:
        raise ShareError("Specify either a service name from devdoor.yaml or --port, not both.")

    if port is not None:
        if not (1 <= port <= 65535):
            raise ShareError(f"Port must be between 1 and 65535, got {port}.")
        svc = ServiceConfig(domain="local.test", port=port)
        proj = ProjectConfig(services=[svc], cors=cors)
        return ShareTarget(service=svc, router=Router.from_project(proj), log_mode=proj.log_mode)

    try:
        loaded = load_project_config(start_dir=cwd, config_path=config_path)
    except ConfigError as exc:
        raise ShareError(str(exc)) from exc

    services = loaded.project.services
    if service is None:
        if len(services) > 1:
            choices = ", ".join(svc.name or svc.domain for svc in services)
            raise ShareError(
                f"Multiple services found in {loaded.config_path.name}; specify one: {choices}"
            )
        chosen = services[0]
    else:
        chosen = _match_project_service(services, service)

    effective_log = chosen.log_mode or loaded.project.log_mode
    effective_cors = (
        True if cors else (chosen.cors if chosen.cors is not None else loaded.project.cors)
    )
    scoped_project = ProjectConfig(
        services=[chosen],
        log_mode=effective_log,
        cors=effective_cors,
    )
    return ShareTarget(
        service=chosen,
        router=Router.from_project(scoped_project),
        log_mode=effective_log,
        config_path=loaded.config_path,
    )


def _format_share_log_line(exchange: CapturedExchange) -> str | None:
    if exchange.log_mode == "off":
        return None
    stamp = datetime.now().strftime("%H:%M:%S")
    if exchange.log_mode == "minimal":
        return f"{stamp}  {exchange.host}  {exchange.status}  {exchange.duration_ms:.0f}ms"
    return (
        f"{stamp}  {exchange.method:<6} {exchange.path}  "
        f"{exchange.status}  {exchange.duration_ms:.0f}ms"
    )


async def run_share(
    *,
    target: ShareTarget,
    relay_url: str,
    token: str,
    subdomain: str | None = None,
    domain: str | None = None,
    password: str | None = None,
    ttl_seconds: int | None = None,
    preserve_host: bool = False,
    use_tui: bool = False,
    stop_event: asyncio.Event | None = None,
    output_fn: Callable[[str], None] = typer.echo,
) -> None:
    """Run an interactive public tunnel session cleanly until stopped."""
    event_bus = TrafficEventBus()
    forwarder = Forwarder(event_bus)
    queue = event_bus.subscribe()

    client_cfg = TunnelConfig(
        relay_url=relay_url,
        token=token,
        subdomain=subdomain,
        domain=domain,
        password=password,
        ttl_seconds=ttl_seconds,
        target_domain=target.service.domain,
        preserve_host=preserve_host,
    )

    class _TuiStatus(Protocol):
        url: str
        target: str
        status: str

    class _TuiBannerApp(Protocol):
        def refresh_tunnel_banner(self) -> None: ...

    tui_status_holder: list[_TuiStatus] = []
    tui_app_holder: list[_TuiBannerApp] = []

    if use_tui:
        try:
            tui_mod = importlib.import_module("devdoor.tui.inspector_app")
            status_cls = getattr(tui_mod, "ShareTunnelStatus", None)
            if callable(status_cls):
                status_obj = status_cls(
                    url="connecting...",
                    target=f"127.0.0.1:{target.service.port}",
                    status="connecting",
                )
                tui_status_holder.append(cast(_TuiStatus, status_obj))
        except ModuleNotFoundError:
            pass

    def _on_connected(resp: RegistrationResponse) -> None:
        target_desc = f"127.0.0.1:{target.service.port}"
        if target.service.routes:
            target_desc += f" (+{len(target.service.routes)} routes)"
        if use_tui and tui_status_holder:
            st = tui_status_holder[0]
            st.url = resp.url
            st.target = target_desc
            st.status = "connected"
            if tui_app_holder:
                tui_app_holder[0].refresh_tunnel_banner()
            return
        if use_tui:
            return
        output_fn(f"Tunnel ready: {resp.url} -> {target_desc}")
        if resp.domain:
            custom_url = f"https://{resp.domain}"
            if custom_url.rstrip("/") != resp.url.rstrip("/"):
                output_fn(f"Custom domain ready: {custom_url} -> {target_desc}")
        if password:
            output_fn("Password protection enabled (passphrase set at startup).")

    def _on_reconnecting(attempt: int, delay: float, reason: str) -> None:
        if use_tui and tui_status_holder:
            st = tui_status_holder[0]
            st.status = f"reconnecting ({attempt})"
            if tui_app_holder:
                tui_app_holder[0].refresh_tunnel_banner()
            return
        if not use_tui:
            output_fn(
                f"Connection lost ({reason}); reconnecting in {delay:.1f}s (attempt {attempt})..."
            )

    client = TunnelClient(
        config=client_cfg,
        router=target.router,
        forwarder=forwarder,
        event_bus=event_bus,
        on_connected=_on_connected,
        on_reconnecting=_on_reconnecting,
    )

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, client.request_stop)

    done_event = asyncio.Event()

    async def _log_printer() -> None:
        while not done_event.is_set():
            get_task = asyncio.create_task(queue.get())
            done_task = asyncio.create_task(done_event.wait())
            try:
                done, _ = await asyncio.wait(
                    {get_task, done_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
            finally:
                for pending in (get_task, done_task):
                    if not pending.done():
                        pending.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await pending
            if done_task in done:
                return
            exchange = get_task.result()
            line = _format_share_log_line(exchange)
            if line is not None:
                output_fn(line)

    async def _watch_external_stop() -> None:
        if stop_event is None:
            return
        stop_task = asyncio.create_task(stop_event.wait())
        done_task = asyncio.create_task(done_event.wait())
        try:
            done, _ = await asyncio.wait(
                {stop_task, done_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if stop_task in done:
                client.request_stop()
        finally:
            for pending in (stop_task, done_task):
                if not pending.done():
                    pending.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await pending

    printer_task: asyncio.Task[None] | None = None
    tui_task: asyncio.Task[None] | None = None
    watch_task = asyncio.create_task(_watch_external_stop())

    def _register_tui_app(app: object) -> None:
        tui_app_holder.append(cast(_TuiBannerApp, app))

    if use_tui:
        try:
            tui_mod = importlib.import_module("devdoor.tui.inspector_app")
            runner = getattr(tui_mod, "run_share_tui", None)
        except ModuleNotFoundError:
            runner = None
        if callable(runner):
            coro = cast(Callable[..., Awaitable[None]], runner)(
                event_bus,
                client.request_stop,
                router=target.router,
                forwarder=forwarder,
                tunnel_status=tui_status_holder[0] if tui_status_holder else None,
                on_app_ready=_register_tui_app,
            )
            tui_task = asyncio.create_task(_await_and_stop(coro, client))
        else:
            output_fn("TUI viewer is not available yet; falling back to terminal logs.")
            printer_task = asyncio.create_task(_log_printer())
    else:
        printer_task = asyncio.create_task(_log_printer())

    try:
        await client.run()
    finally:
        done_event.set()
        for bg in (watch_task, printer_task, tui_task):
            if bg is not None:
                if not bg.done():
                    bg.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await bg
        event_bus.unsubscribe(queue)
        await forwarder.close()


async def _await_and_stop(coro: Awaitable[None], client: TunnelClient) -> None:
    try:
        await coro
    finally:
        client.request_stop()


def share_command(
    service: Annotated[
        str | None,
        typer.Argument(help="Optional service name or domain from devdoor.yaml."),
    ] = None,
    port: Annotated[
        int | None,
        typer.Option("--port", "-p", help="Local port to expose."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to devdoor.yaml / .devdoor.yaml."),
    ] = None,
    subdomain: Annotated[
        str | None,
        typer.Option("--subdomain", "-s", help="Request a vanity subdomain on the relay."),
    ] = None,
    domain: Annotated[
        str | None,
        typer.Option("--domain", "-d", help="Expose via a verified custom domain."),
    ] = None,
    password: Annotated[
        str | None,
        typer.Option("--password", help="Protect public URL with HTTP Basic Auth."),
    ] = None,
    ttl: Annotated[
        str | None,
        typer.Option("--ttl", help="Tunnel lifetime (e.g. 30m, 2h, 1d)."),
    ] = None,
    relay: Annotated[
        str | None,
        typer.Option("--relay", help="Override relay server URL."),
    ] = None,
    preserve_host: Annotated[
        bool,
        typer.Option(
            "--preserve-host",
            help="Forward incoming public Host header instead of rewriting to localhost:<port>.",
        ),
    ] = False,
    cors: Annotated[
        bool,
        typer.Option("--cors", help="Inject permissive development CORS headers."),
    ] = False,
    tui: Annotated[
        bool,
        typer.Option("--tui", help="Launch interactive Textual inspector UI alongside tunnel."),
    ] = False,
) -> None:
    """Expose a local service over a secure public HTTPS tunnel."""
    if subdomain is not None and domain is not None:
        typer.secho("Cannot specify both --subdomain and --domain.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    normalized_subdomain: str | None = None
    if subdomain is not None:
        try:
            normalized_subdomain = validate_subdomain(subdomain)
        except SubdomainValidationError as exc:
            typer.secho(f"Invalid subdomain: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1) from exc

    ttl_seconds: int | None = None
    if ttl is not None:
        try:
            ttl_seconds = parse_ttl_seconds(ttl)
        except ValueError as exc:
            typer.secho(f"Invalid --ttl: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1) from exc

    try:
        target = resolve_share_target(
            service=service,
            port=port,
            config_path=config,
            cors=cors,
        )
    except ShareError as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    paths = resolve_paths()
    token = resolve_auth_token(paths=paths)
    if not token:
        typer.secho("Not logged in. Run 'devdoor login' first.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    try:
        relay_url = resolve_relay_url(cli_relay=relay, paths=paths)
    except ValueError as exc:
        typer.secho(f"Invalid relay URL: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    try:
        asyncio.run(
            run_share(
                target=target,
                relay_url=relay_url,
                token=token,
                subdomain=normalized_subdomain,
                domain=domain.strip().lower().rstrip(".") if domain else None,
                password=password,
                ttl_seconds=ttl_seconds,
                preserve_host=preserve_host,
                use_tui=tui,
            )
        )
    except (TunnelRejectionError, TunnelTerminatedError) as exc:
        typer.secho(f"Tunnel stopped: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
