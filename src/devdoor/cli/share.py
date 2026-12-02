"""Implementation of the ``devdoor share`` public streaming tunnel CLI command."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import contextlib
import importlib
import os
import signal
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Annotated, Protocol, cast

import typer

from devdoor.core.config import (
    DEFAULT_TLD,
    DEFAULT_UPSTREAM_HOST,
    ConfigError,
    DevDoorPaths,
    GlobalConfig,
    LogMode,
    ProjectConfig,
    ServiceConfig,
    format_host_port,
    load_global_config,
    load_project_config,
    normalize_cors_origin,
    normalize_upstream_host,
    parse_default_tld,
    parse_duration_seconds,
    resolve_paths,
    safe_urlsplit,
)
from devdoor.core.events import CapturedExchange, TrafficEventBus
from devdoor.core.protocol import RegistrationResponse
from devdoor.core.router import Router
from devdoor.platform import get_platform_adapter
from devdoor.proxy.forwarder import Forwarder
from devdoor.tunnel.auth_client import (
    describe_missing_auth,
    resolve_auth_token,
    resolve_relay_with_source,
)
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
    host: str | None = None,
    config_path: Path | None = None,
    cwd: Path | None = None,
    cors: bool | None = None,
    default_tld: str = DEFAULT_TLD,
    global_log_mode: LogMode = "full",
    global_cors: bool = False,
    global_upstream_host: str = DEFAULT_UPSTREAM_HOST,
) -> ShareTarget:
    """Resolve ``--port`` or ``devdoor.yaml`` service routes into an in-process ``Router``."""
    if service is not None and port is not None:
        raise ShareError("Specify either a service name from devdoor.yaml or --port, not both.")

    try:
        resolved_host = (
            normalize_upstream_host(host)
            if host is not None
            else normalize_upstream_host(global_upstream_host)
        )
        normalized_tld = parse_default_tld(default_tld)
    except ValueError as exc:
        raise ShareError(str(exc)) from exc

    if port is not None:
        if not (1 <= port <= 65535):
            raise ShareError(f"Port must be between 1 and 65535, got {port}.")
        effective_cors = global_cors if cors is None else cors
        svc = ServiceConfig(
            domain=f"local{normalized_tld}",
            port=port,
            host=resolved_host if host is not None else None,
        )
        proj = ProjectConfig(services=[svc], log_mode=global_log_mode, cors=effective_cors)
        return ShareTarget(
            service=svc,
            router=Router.from_project(proj, default_host=resolved_host),
            log_mode=proj.log_mode,
        )

    try:
        loaded = load_project_config(
            start_dir=cwd,
            config_path=config_path,
            default_tld=normalized_tld,
        )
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

    if host is not None:
        chosen = chosen.model_copy(update={"host": resolved_host})

    project_log_mode = (
        loaded.project.log_mode
        if "log_mode" in loaded.project.model_fields_set
        else global_log_mode
    )
    project_cors = loaded.project.cors if "cors" in loaded.project.model_fields_set else global_cors
    effective_log = chosen.log_mode or project_log_mode
    effective_cors = (
        cors if cors is not None else (chosen.cors if chosen.cors is not None else project_cors)
    )
    scoped_project = ProjectConfig(
        services=[chosen],
        log_mode=effective_log,
        cors=effective_cors,
    )
    return ShareTarget(
        service=chosen,
        router=Router.from_project(scoped_project, default_host=resolved_host),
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


def _resolve_share_password(password: str | None) -> str | None:
    if password is not None:
        if not password.strip():
            raise ValueError("Share password must not be empty or whitespace-only.")
        return password
    if "DEVDOOR_SHARE_PASSWORD" in os.environ:
        env_password = os.environ["DEVDOOR_SHARE_PASSWORD"].rstrip("\r\n")
        if not env_password.strip():
            raise ValueError("DEVDOOR_SHARE_PASSWORD must not be empty when set.")
        return env_password
    return None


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
    allow_insecure: bool = False,
    record_secrets: bool = False,
    cors_allowed_origins: tuple[str, ...] = (),
    use_tui: bool = False,
    event_bus: TrafficEventBus | None = None,
    stop_event: asyncio.Event | None = None,
    output_fn: Callable[[str], None] = typer.echo,
    paths: DevDoorPaths | None = None,
    connect_timeout: float | None = None,
    extra_local_tlds: tuple[str, ...] | None = None,
) -> None:
    """Run an interactive public tunnel session cleanly until stopped."""
    resolved_password = _resolve_share_password(password)
    normalized_origins = tuple(
        dict.fromkeys(normalize_cors_origin(origin) for origin in cors_allowed_origins)
    )
    normalized_domain: str | None = None
    if domain is not None:
        normalized_domain = domain.strip().lower().rstrip(".")
        if not normalized_domain:
            raise ValueError("Custom domain must not be blank.")

    resolved_paths = paths or resolve_paths()
    try:
        global_cfg = load_global_config(resolved_paths)
    except ConfigError:
        global_cfg = GlobalConfig()
    effective_timeout = (
        connect_timeout if connect_timeout is not None else global_cfg.connect_timeout_seconds
    )
    effective_extra_tlds = (
        extra_local_tlds
        if extra_local_tlds is not None
        else ((global_cfg.default_tld,) if global_cfg.default_tld else ())
    )
    target_host = target.service.host or global_cfg.upstream_host
    target_addr = format_host_port(target_host, target.service.port)

    event_bus = event_bus or TrafficEventBus()
    forwarder = Forwarder(
        event_bus,
        record_secrets=record_secrets,
        connect_timeout=effective_timeout,
        cors_allowed_origins=normalized_origins,
        extra_local_tlds=effective_extra_tlds,
    )
    queue = event_bus.subscribe()

    client_cfg = TunnelConfig(
        relay_url=relay_url,
        token=token,
        subdomain=subdomain,
        domain=normalized_domain,
        password=resolved_password,
        ttl_seconds=ttl_seconds,
        target_domain=target.service.domain,
        preserve_host=preserve_host,
        allow_insecure=allow_insecure,
        record_secrets=record_secrets,
        cors_allowed_origins=normalized_origins,
        cors_allow_credentials=bool(normalized_origins),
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
                    target=target_addr,
                    status="connecting",
                )
                tui_status_holder.append(cast(_TuiStatus, status_obj))
        except ModuleNotFoundError:
            pass

    def _on_connected(resp: RegistrationResponse) -> None:
        target_desc = target_addr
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
            parsed_url = safe_urlsplit(resp.url)
            custom_scheme = (parsed_url.scheme if parsed_url is not None else "") or "https"
            custom_port = parsed_url.port if parsed_url is not None else None
            custom_authority = (
                format_host_port(resp.domain, custom_port)
                if custom_port is not None
                else resp.domain
            )
            custom_url = f"{custom_scheme}://{custom_authority}"
            if custom_url.rstrip("/") != resp.url.rstrip("/"):
                output_fn(f"Custom domain ready: {custom_url} -> {target_desc}")
        if resolved_password:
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
                paths=resolved_paths,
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
    host: Annotated[
        str | None,
        typer.Option("--host", help="Upstream hostname or IP (defaults to global upstream-host)."),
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
    password_stdin: Annotated[
        bool,
        typer.Option(
            "--password-stdin",
            help="Read the HTTP Basic Auth share password from standard input.",
        ),
    ] = False,
    ttl: Annotated[
        str | None,
        typer.Option("--ttl", help="Tunnel lifetime (e.g. 30m, 2h, 1d)."),
    ] = None,
    relay: Annotated[
        str | None,
        typer.Option("--relay", help="Override relay server URL."),
    ] = None,
    allow_insecure_relay: Annotated[
        bool,
        typer.Option(
            "--allow-insecure-relay",
            help="Allow plaintext http:// relay URLs on non-loopback hosts.",
        ),
    ] = False,
    preserve_host: Annotated[
        bool,
        typer.Option(
            "--preserve-host",
            help="Forward incoming public Host header instead of rewriting to localhost:<port>.",
        ),
    ] = False,
    cors: Annotated[
        bool | None,
        typer.Option(
            "--cors/--no-cors",
            help="Inject permissive development CORS headers (overrides config).",
        ),
    ] = None,
    cors_origin: Annotated[
        list[str] | None,
        typer.Option(
            "--cors-origin",
            help="Explicit browser Origin allowed for credentialed public CORS.",
        ),
    ] = None,
    record_secrets: Annotated[
        bool | None,
        typer.Option(
            "--record-secrets/--no-record-secrets",
            help="Store unredacted Cookie/Authorization headers (overrides global config).",
        ),
    ] = None,
    tui: Annotated[
        bool,
        typer.Option("--tui", help="Launch interactive Textual inspector UI alongside tunnel."),
    ] = False,
) -> None:
    """Expose a local service over a secure public HTTPS tunnel."""
    if password is not None and password_stdin:
        typer.secho(
            "Cannot combine --password and --password-stdin.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    resolved_password = password
    if resolved_password is not None and not resolved_password.strip():
        typer.secho(
            "Share password must not be empty or whitespace-only.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)
    if password_stdin:
        resolved_password = sys.stdin.read().rstrip("\r\n")
        if not resolved_password.strip():
            typer.secho("No password read from stdin.", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1)

    if subdomain is not None and domain is not None:
        typer.secho("Cannot specify both --subdomain and --domain.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    normalized_domain: str | None = None
    if domain is not None:
        normalized_domain = domain.strip().lower().rstrip(".")
        if not normalized_domain:
            typer.secho(
                "Invalid --domain: domain must not be blank.",
                fg=typer.colors.RED,
                err=True,
            )
            raise typer.Exit(code=1)

    normalized_subdomain: str | None = None
    if subdomain is not None:
        try:
            normalized_subdomain = validate_subdomain(subdomain)
        except SubdomainValidationError as exc:
            typer.secho(f"Invalid subdomain: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1) from exc

    normalized_cors_origins: tuple[str, ...] = ()
    if cors_origin:
        try:
            normalized_cors_origins = tuple(
                dict.fromkeys(normalize_cors_origin(origin) for origin in cors_origin)
            )
        except ValueError as exc:
            typer.secho(f"Invalid --cors-origin: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1) from exc

    ttl_seconds: int | None = None
    if ttl is not None:
        try:
            ttl_seconds = parse_ttl_seconds(ttl)
        except ValueError as exc:
            typer.secho(f"Invalid --ttl: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1) from exc

    paths = resolve_paths()
    try:
        cfg = load_global_config(paths)
    except ConfigError as exc:
        typer.secho(f"Configuration error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    effective_cors_origins = (
        ()
        if cors is False and not normalized_cors_origins
        else (normalized_cors_origins or tuple(cfg.cors_allowed_origins))
    )
    cors_override: bool | None = True if effective_cors_origins else cors
    adapter = get_platform_adapter(http_port=cfg.http_port, https_port=cfg.https_port)
    effective_tld = cfg.default_tld or adapter.default_tld

    try:
        target = resolve_share_target(
            service=service,
            port=port,
            host=host,
            config_path=config,
            cors=cors_override,
            default_tld=effective_tld,
            global_log_mode=cfg.log_mode,
            global_cors=cfg.cors,
            global_upstream_host=cfg.upstream_host,
        )
    except ShareError as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    try:
        relay_url, _relay_source = resolve_relay_with_source(
            cli_relay=relay,
            paths=paths,
            allow_insecure=allow_insecure_relay,
        )
    except (ConfigError, ValueError) as exc:
        typer.secho(f"Invalid relay URL: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    try:
        token = resolve_auth_token(paths=paths, relay_url=relay_url)
    except ValueError as exc:
        typer.secho(f"Configuration error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    if not token:
        typer.secho(
            describe_missing_auth(paths=paths, relay_url=relay_url),
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    effective_record_secrets = cfg.record_secrets if record_secrets is None else record_secrets

    try:
        asyncio.run(
            run_share(
                target=target,
                relay_url=relay_url,
                token=token,
                subdomain=normalized_subdomain,
                domain=normalized_domain,
                password=resolved_password,
                ttl_seconds=ttl_seconds,
                preserve_host=preserve_host,
                allow_insecure=allow_insecure_relay,
                record_secrets=effective_record_secrets,
                cors_allowed_origins=effective_cors_origins,
                use_tui=tui,
            )
        )
    except (TunnelRejectionError, TunnelTerminatedError, ValueError) as exc:
        typer.secho(f"Tunnel stopped: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
