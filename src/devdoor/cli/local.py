"""Local HTTPS lifecycle CLI commands: start, stop, up, down, list, doctor, uninstall."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import contextlib
import importlib
import json
import os
import shutil
import signal
import socket
import sys
import tempfile
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, cast

import aiohttp
import typer
from rich.console import Console
from rich.table import Table

from devdoor.cli.validators import parse_cli_log_mode, parse_cli_port, resolve_wait_timeout
from devdoor.core.config import (
    ConfigError,
    DevDoorPaths,
    GlobalConfig,
    RegisteredService,
    RouteConfig,
    format_host_port,
    load_global_config,
    load_project_config,
    mutate_global_config,
    normalize_upstream_host,
    resolve_paths,
    save_global_config,
    validate_domain,
)
from devdoor.core.engine import (
    ControlExtender,
    DaemonState,
    DevDoorEngine,
    check_upstream_tcp,
    is_process_alive,
    launch_detached_process,
    load_daemon_state,
)
from devdoor.core.events import TrafficEventBus
from devdoor.core.router import Router
from devdoor.platform import OSPlatformAdapter, PlatformAdapterError, get_platform_adapter
from devdoor.proxy.certs import RENEWAL_WINDOW_DAYS, CertManager, read_cert_metadata
from devdoor.proxy.forwarder import Forwarder, wait_for_upstream
from devdoor.proxy.https_server import LocalProxyServer
from devdoor.tunnel.auth_client import resolve_auth_token, resolve_relay_with_source
from devdoor.tunnel.httperr import RelayRequestError
from devdoor.tunnel.relay_api import RelayApiClient

DaemonLauncher = Callable[["LocalRuntime"], Awaitable[DaemonState]]
IngressProbe = Callable[[int, int], Awaitable[bool]]
PortAvailabilityProbe = Callable[[int, int], Awaitable[None]]


def parse_route_spec(raw: str) -> RouteConfig:
    """Parse ``/prefix=port`` CLI route argument into a validated ``RouteConfig``."""
    prefix, sep, port_str = raw.partition("=")
    if not sep or not prefix.strip() or not port_str.strip():
        raise typer.BadParameter(f"Expected route format '/prefix=port', got {raw!r}")
    return RouteConfig(path=prefix.strip(), port=parse_cli_port(port_str))


async def _default_daemon_launcher(runtime: LocalRuntime) -> DaemonState:
    return await launch_detached_process(
        [sys.executable, "-m", "devdoor.cli.local"],
        paths=runtime.paths,
        log_filename="daemon.log",
    )


async def _default_ingress_probe(_http_port: int, _https_port: int) -> bool:
    return await check_upstream_tcp(443, timeout=0.3) and await check_upstream_tcp(80, timeout=0.3)


async def _default_port_availability_probe(http_port: int, https_port: int) -> None:
    for port in (http_port, https_port):
        with contextlib.closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError as exc:
                raise PlatformAdapterError(
                    f"Proxy listener port {port} is already in use ({exc})."
                ) from exc


@dataclass(slots=True)
class LocalRuntime:
    """Injectable runtime dependencies for local HTTPS lifecycle commands."""

    paths: DevDoorPaths
    adapter: OSPlatformAdapter
    daemon_launcher: DaemonLauncher = _default_daemon_launcher
    ingress_probe: IngressProbe = _default_ingress_probe
    port_availability_probe: PortAvailabilityProbe = _default_port_availability_probe
    cert_manager: CertManager = field(init=False)

    def __post_init__(self) -> None:
        self.cert_manager = CertManager(paths=self.paths)


def _is_localhost_tld(tld: str | None) -> bool:
    return bool(tld and tld.strip().lstrip(".").lower() == "localhost")


def _is_localhost_domain(domain: str) -> bool:
    return domain.strip().rstrip(".").lower().endswith(".localhost")


def _resolve_windows_elevation(cfg: GlobalConfig | None, *, explicit: bool = False) -> bool:
    if explicit:
        return True
    env_val = os.environ.get("DEVDOOR_WINDOWS_ELEVATED", "").strip().lower()
    if env_val in {"1", "true", "yes"}:
        return True
    return cfg is not None and bool(cfg.default_tld) and not _is_localhost_tld(cfg.default_tld)


def _load_global_config_or_exit(paths: DevDoorPaths) -> GlobalConfig:
    try:
        return load_global_config(paths)
    except ConfigError as exc:
        typer.secho(f"Invalid DevDoor config: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc


def build_local_runtime(*, elevated_windows: bool = False) -> LocalRuntime:
    """Construct the active ``LocalRuntime`` using the detected host OS adapter."""
    paths = resolve_paths()
    cfg: GlobalConfig | None = None
    with contextlib.suppress(ConfigError):
        cfg = load_global_config(paths)
    resolved_elevated = _resolve_windows_elevation(cfg, explicit=elevated_windows)
    adapter = (
        get_platform_adapter(
            elevated_windows=resolved_elevated,
            http_port=cfg.http_port,
            https_port=cfg.https_port,
        )
        if cfg is not None
        else get_platform_adapter(elevated_windows=resolved_elevated)
    )
    return LocalRuntime(paths=paths, adapter=adapter)


async def _control_request(
    state: DaemonState,
    method: str,
    path: str,
) -> tuple[int, dict[str, object]]:
    timeout = aiohttp.ClientTimeout(total=3.0)
    headers = {"Authorization": f"Bearer {state.token}"}
    async with (
        aiohttp.ClientSession(timeout=timeout) as session,
        session.request(method, f"{state.control_url}{path}", headers=headers) as resp,
    ):
        text = await resp.text()
        parsed: object = json.loads(text) if text.strip() else {}
        mapping = cast(dict[object, object], parsed) if isinstance(parsed, dict) else {}
        return resp.status, {str(k): v for k, v in mapping.items()}


async def _probe_live_daemon(
    paths: DevDoorPaths,
) -> tuple[DaemonState | None, dict[str, object] | None]:
    state = load_daemon_state(paths)
    if state is None or not is_process_alive(state.pid):
        return None, None
    try:
        status, payload = await _control_request(state, "GET", "/_control/status")
        if status == 200:
            return state, payload
    except aiohttp.ClientError, TimeoutError, OSError:
        return None, None
    return None, None


async def _request_daemon_shutdown(
    state: DaemonState,
    paths: DevDoorPaths,
    *,
    timeout: float = 2.0,
) -> None:
    """Ask the daemon to shut down and wait briefly until its control socket closes."""
    await _control_request(state, "POST", "/_control/shutdown")
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        current = load_daemon_state(paths)
        state_gone = current is None or current.pid != state.pid or current.token != state.token
        try:
            await _control_request(state, "GET", "/_control/status")
        except aiohttp.ClientError, TimeoutError, OSError:
            if state_gone:
                return
        await asyncio.sleep(0.02)


async def run_local_daemon(*, paths: DevDoorPaths | None = None) -> None:
    """Run the unprivileged local HTTPS reverse proxy and loopback control plane."""
    resolved = paths or resolve_paths()
    config = load_global_config(resolved)
    router = Router.from_global(config)
    event_bus = TrafficEventBus()
    extra_tlds = (config.default_tld,) if config.default_tld else ()
    forwarder = Forwarder(
        event_bus,
        record_secrets=config.record_secrets,
        connect_timeout=config.connect_timeout_seconds,
        cors_allowed_origins=tuple(config.cors_allowed_origins),
        extra_local_tlds=extra_tlds,
    )
    cert_manager = CertManager(paths=resolved)

    adapter = get_platform_adapter(
        elevated_windows=_resolve_windows_elevation(config),
        http_port=config.http_port,
        https_port=config.https_port,
    )
    if config.https_port == 443:
        redirect_with_port = False
    elif _requires_port_forwarding(config, adapter):
        pf_check = getattr(
            adapter,
            "has_port_forwarding_config",
            adapter.is_port_forwarding_active,
        )
        redirect_with_port = not bool(pf_check())
    else:
        redirect_with_port = True
    proxy_server = LocalProxyServer(
        router=router,
        forwarder=forwarder,
        cert_manager=cert_manager,
        http_port=config.http_port,
        https_port=config.https_port,
        redirect_include_port=redirect_with_port,
    )

    await proxy_server.start()
    extender: ControlExtender | None = None
    inspector_cleanup: Callable[[], Awaitable[None]] | None = None
    bound_proxy_ports = (proxy_server.bound_http_port, proxy_server.bound_https_port)
    try:
        bridge = importlib.import_module("devdoor.inspector.daemon_hook")
        attach_fn = getattr(bridge, "attach_inspector_to_engine", None)
        if callable(attach_fn):
            extender, inspector_cleanup = cast(
                tuple[ControlExtender, Callable[[], Awaitable[None]]],
                attach_fn(
                    resolved,
                    event_bus,
                    router,
                    forwarder,
                    blocked_ports=bound_proxy_ports,
                    record_secrets=config.record_secrets,
                    max_exchanges=config.inspector_max_exchanges,
                ),
            )
    except ModuleNotFoundError:
        pass

    async def _shutdown_hook() -> None:
        await proxy_server.stop()
        if inspector_cleanup is not None:
            await inspector_cleanup()

    engine = DevDoorEngine(
        paths=resolved,
        router=router,
        event_bus=event_bus,
        forwarder=forwarder,
        control_port=config.control_port,
        blocked_ports=bound_proxy_ports,
        reload_callback=proxy_server.handle_reload,
        shutdown_callback=_shutdown_hook,
        control_app_extender=extender,
    )
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, lambda: asyncio.create_task(engine.stop()))

    try:
        await engine.start()
        await engine.wait_closed()
    finally:
        await engine.stop()


def _effective_tld(cfg: GlobalConfig, adapter: OSPlatformAdapter) -> str:
    return cfg.default_tld or adapter.default_tld


def _requires_port_forwarding(
    cfg: GlobalConfig,
    adapter: OSPlatformAdapter,
    extra_domains: Iterable[str] = (),
) -> bool:
    if not _is_localhost_tld(_effective_tld(cfg, adapter)):
        return True
    return any(not _is_localhost_domain(dom) for dom in (*cfg.domains.keys(), *extra_domains))


def _ensure_os_environment(
    runtime: LocalRuntime,
    cfg: GlobalConfig,
    *,
    extra_domains: Iterable[str] = (),
) -> None:
    ca_cert_path, _ = runtime.cert_manager.ensure_root_ca()
    if not runtime.adapter.is_ca_trusted(str(ca_cert_path)):
        runtime.adapter.trust_ca(str(ca_cert_path))
    if (
        _requires_port_forwarding(cfg, runtime.adapter, extra_domains)
        and not runtime.adapter.is_port_forwarding_active()
    ):
        runtime.adapter.enable_port_forwarding(cfg.http_port, cfg.https_port)


def _all_service_targets(
    entries: Iterable[RegisteredService],
    *,
    default_host: str,
) -> list[tuple[str, int]]:
    targets: set[tuple[str, int]] = set()
    for entry in entries:
        service_host = entry.host or default_host
        targets.add((service_host, entry.port))
        for route in entry.routes:
            targets.add((route.host or service_host, route.port))
    return sorted(targets)


async def _ensure_port_forwarding_healthy(
    runtime: LocalRuntime,
    cfg: GlobalConfig,
    *,
    extra_domains: Iterable[str] = (),
) -> bool:
    if not _requires_port_forwarding(cfg, runtime.adapter, extra_domains):
        return True
    fwd_active = runtime.adapter.is_port_forwarding_active()
    probe_ok = await runtime.ingress_probe(cfg.http_port, cfg.https_port)
    if fwd_active and probe_ok:
        return True
    with contextlib.suppress(PlatformAdapterError):
        runtime.adapter.enable_port_forwarding(cfg.http_port, cfg.https_port)
    return runtime.adapter.is_port_forwarding_active() and (
        await runtime.ingress_probe(cfg.http_port, cfg.https_port)
    )


async def _rollback_entries(
    runtime: LocalRuntime,
    *,
    previous_domains: dict[str, RegisteredService],
    applied_domains: tuple[str, ...],
    had_live_daemon: bool,
) -> None:
    def _restore(cfg: GlobalConfig) -> GlobalConfig:
        restored = dict(cfg.domains)
        for domain in applied_domains:
            if domain in previous_domains:
                restored[domain] = previous_domains[domain]
            else:
                restored.pop(domain, None)
        return cfg.model_copy(update={"domains": restored})

    updated = mutate_global_config(_restore, paths=runtime.paths)
    for domain in applied_domains:
        if domain not in previous_domains and not _is_localhost_domain(domain):
            with contextlib.suppress(PlatformAdapterError):
                runtime.adapter.remove_host(domain)

    live_state, _ = await _probe_live_daemon(runtime.paths)
    if live_state is None:
        return
    with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError):
        if not had_live_daemon and not updated.domains:
            await _request_daemon_shutdown(live_state, runtime.paths)
        else:
            await _control_request(live_state, "POST", "/_control/reload")


async def _register_and_apply_services(
    runtime: LocalRuntime,
    entries: list[RegisteredService],
    *,
    wait: bool,
    wait_timeout: float,
) -> tuple[DaemonState, GlobalConfig]:
    initial_cfg = load_global_config(runtime.paths)
    live_state, _ = await _probe_live_daemon(runtime.paths)
    had_live_daemon = live_state is not None
    if not had_live_daemon:
        await runtime.port_availability_probe(initial_cfg.http_port, initial_cfg.https_port)

    applied_domains = tuple(entry.domain for entry in entries)
    _ensure_os_environment(runtime, initial_cfg, extra_domains=applied_domains)

    previous_domains = dict(initial_cfg.domains)

    def _apply(cfg: GlobalConfig) -> GlobalConfig:
        updated_domains = dict(cfg.domains)
        for entry in entries:
            updated_domains[entry.domain] = entry
        return cfg.model_copy(update={"domains": updated_domains})

    updated_cfg = mutate_global_config(_apply, paths=runtime.paths)
    for entry in entries:
        runtime.cert_manager.ensure_leaf_cert(entry.domain)
        if not _is_localhost_domain(entry.domain):
            runtime.adapter.add_host(entry.domain)

    if live_state is not None:
        await _control_request(live_state, "POST", "/_control/reload")
        state = live_state
    else:
        state = await runtime.daemon_launcher(runtime)

    if _requires_port_forwarding(updated_cfg, runtime.adapter, applied_domains):
        await _ensure_port_forwarding_healthy(runtime, updated_cfg, extra_domains=applied_domains)

    if wait:
        targets = _all_service_targets(entries, default_host=updated_cfg.upstream_host)
        try:
            await asyncio.gather(
                *(
                    wait_for_upstream(port, host=host, timeout=wait_timeout)
                    for host, port in targets
                )
            )
        except BaseException:
            await _rollback_entries(
                runtime,
                previous_domains=previous_domains,
                applied_domains=applied_domains,
                had_live_daemon=had_live_daemon,
            )
            raise

    return state, updated_cfg


async def _unregister_domains(runtime: LocalRuntime, domains: Iterable[str]) -> bool:
    to_remove = set(domains)

    def _apply(cfg: GlobalConfig) -> GlobalConfig:
        remaining = {k: v for k, v in cfg.domains.items() if k not in to_remove}
        return cfg.model_copy(update={"domains": remaining})

    updated = mutate_global_config(_apply, paths=runtime.paths)
    for domain in sorted(to_remove):
        if not _is_localhost_domain(domain):
            runtime.adapter.remove_host(domain)

    live_state, _ = await _probe_live_daemon(runtime.paths)
    if live_state is None:
        return False

    if updated.domains:
        await _control_request(live_state, "POST", "/_control/reload")
        return True

    await _request_daemon_shutdown(live_state, runtime.paths)
    return False


def _domain_url(domain: str, cfg: GlobalConfig, adapter: OSPlatformAdapter) -> str:
    if cfg.https_port == 443:
        return f"https://{domain}"
    needs_port = _is_localhost_domain(domain) or (
        _is_localhost_tld(adapter.default_tld) and not adapter.is_port_forwarding_active()
    )
    return f"https://{domain}:{cfg.https_port}" if needs_port else f"https://{domain}"


def start_command(
    name: Annotated[
        str, typer.Argument(help="Domain name or bare label (e.g. myapp or myapp.test).")
    ],
    port: Annotated[int, typer.Option("--port", "-p", help="Local upstream TCP port.")],
    host: Annotated[
        str | None,
        typer.Option("--host", help="Upstream hostname or IP (defaults to global upstream-host)."),
    ] = None,
    route: Annotated[
        list[str] | None,
        typer.Option("--route", "-r", help="Additional path route '/api=8080'."),
    ] = None,
    cors: Annotated[
        bool | None,
        typer.Option("--cors/--no-cors", help="Inject or disable permissive dev CORS headers."),
    ] = None,
    log_mode: Annotated[
        str | None,
        typer.Option("--log-mode", help="Logging detail (full, minimal, off)."),
    ] = None,
    wait: Annotated[
        bool,
        typer.Option("--wait", "-w", help="Wait for upstream ports before completing."),
    ] = False,
    timeout: Annotated[
        str | None,
        typer.Option("--timeout", help="Upstream wait timeout (requires --wait), e.g. 30s."),
    ] = None,
) -> None:
    """Expose a local port on a trusted local HTTPS domain."""
    wait_seconds = resolve_wait_timeout(wait, timeout)
    if not (1 <= port <= 65535):
        typer.secho(f"Port must be 1..65535, got {port}.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    normalized_host: str | None = None
    if host is not None:
        try:
            normalized_host = normalize_upstream_host(host)
        except ValueError as exc:
            typer.secho(f"Invalid --host: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1) from exc

    parsed_routes = [parse_route_spec(item) for item in (route or ())]
    parsed_log = parse_cli_log_mode(log_mode) if log_mode is not None else None

    runtime = build_local_runtime()
    cfg = _load_global_config_or_exit(runtime.paths)
    default_tld = _effective_tld(cfg, runtime.adapter)

    try:
        validated = validate_domain(name, default_tld=default_tld)
        for warning in validated.warnings:
            typer.secho(f"Warning: {warning}", fg=typer.colors.YELLOW, err=True)
        entry = RegisteredService(
            domain=validated.domain,
            port=port,
            host=normalized_host,
            routes=parsed_routes,
            cors=cors,
            log_mode=parsed_log,
        )
        _, updated_cfg = asyncio.run(
            _register_and_apply_services(
                runtime,
                [entry],
                wait=wait,
                wait_timeout=wait_seconds,
            )
        )
    except (
        ConfigError,
        PlatformAdapterError,
        TimeoutError,
        aiohttp.ClientError,
        ValueError,
    ) as exc:
        typer.secho(f"Failed to start {name}: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    serving_url = _domain_url(entry.domain, updated_cfg, runtime.adapter)
    upstream_addr = format_host_port(entry.host or updated_cfg.upstream_host, entry.port)
    typer.echo(f"Serving {serving_url} -> {upstream_addr}")


def stop_command(
    name: Annotated[
        str | None,
        typer.Argument(help="Domain name to stop (omit to stop all local domains and daemon)."),
    ] = None,
) -> None:
    """Stop one local HTTPS domain or all local domains and shut down the proxy daemon."""
    runtime = build_local_runtime()
    cfg = _load_global_config_or_exit(runtime.paths)
    if name is None:
        all_domains = tuple(cfg.domains.keys())
        asyncio.run(_unregister_domains(runtime, all_domains))
        typer.echo("Stopped all local domains and shut down DevDoor proxy.")
        return

    default_tld = _effective_tld(cfg, runtime.adapter)
    try:
        target = validate_domain(name, default_tld=default_tld).domain
    except ConfigError as exc:
        typer.secho(f"Invalid domain: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    if target not in cfg.domains:
        typer.secho(f"Domain {target!r} is not currently registered.", fg=typer.colors.YELLOW)
        return

    asyncio.run(_unregister_domains(runtime, (target,)))
    typer.echo(f"Stopped {target}.")


def up_command(
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to devdoor.yaml / .devdoor.yaml."),
    ] = None,
    wait: Annotated[
        bool,
        typer.Option("--wait", "-w", help="Wait for all configured upstream ports."),
    ] = False,
    timeout: Annotated[
        str | None,
        typer.Option("--timeout", help="Upstream wait timeout (requires --wait), e.g. 30s."),
    ] = None,
) -> None:
    """Start all local HTTPS services defined in ``devdoor.yaml``."""
    wait_seconds = resolve_wait_timeout(wait, timeout)

    runtime = build_local_runtime()
    cfg = _load_global_config_or_exit(runtime.paths)
    default_tld = _effective_tld(cfg, runtime.adapter)

    try:
        loaded = load_project_config(config_path=config, default_tld=default_tld)
        for warning in loaded.warnings:
            typer.secho(f"Warning: {warning}", fg=typer.colors.YELLOW, err=True)

        project_cors = (
            loaded.project.cors if "cors" in loaded.project.model_fields_set else cfg.cors
        )
        project_log_mode = (
            loaded.project.log_mode
            if "log_mode" in loaded.project.model_fields_set
            else cfg.log_mode
        )
        entries = [
            RegisteredService(
                name=svc.name,
                domain=svc.domain,
                port=svc.port,
                host=svc.host,
                routes=svc.routes,
                cors=svc.cors if svc.cors is not None else project_cors,
                log_mode=svc.log_mode or project_log_mode,
                project_dir=str(loaded.config_path.parent),
            )
            for svc in loaded.project.services
        ]
        _, updated_cfg = asyncio.run(
            _register_and_apply_services(
                runtime,
                entries,
                wait=wait,
                wait_timeout=wait_seconds,
            )
        )
    except (ConfigError, PlatformAdapterError, TimeoutError, aiohttp.ClientError) as exc:
        typer.secho(f"Failed to start project services: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    for entry in entries:
        upstream_addr = format_host_port(entry.host or updated_cfg.upstream_host, entry.port)
        typer.echo(
            f"Serving {_domain_url(entry.domain, updated_cfg, runtime.adapter)} -> {upstream_addr}"
        )


def down_command(
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to devdoor.yaml / .devdoor.yaml."),
    ] = None,
) -> None:
    """Stop only the services declared in the current project's ``devdoor.yaml``."""
    runtime = build_local_runtime()
    cfg = _load_global_config_or_exit(runtime.paths)
    default_tld = _effective_tld(cfg, runtime.adapter)
    try:
        loaded = load_project_config(config_path=config, default_tld=default_tld)
    except ConfigError as exc:
        typer.secho(f"Failed to read project config: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    domains = [svc.domain for svc in loaded.project.services]
    asyncio.run(_unregister_domains(runtime, domains))
    typer.echo(f"Stopped project domains: {', '.join(domains)}")


def list_command(
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Print active local domains and public tunnels as JSON."),
    ] = False,
    relay: Annotated[
        str | None,
        typer.Option("--relay", help="Relay server URL to query for active public tunnels."),
    ] = None,
    allow_insecure_relay: Annotated[
        bool,
        typer.Option(
            "--allow-insecure-relay",
            help="Allow plaintext http:// relay URLs on non-loopback hosts.",
        ),
    ] = False,
) -> None:
    """List local HTTPS domains and active public tunnels."""
    runtime = build_local_runtime()
    cfg = _load_global_config_or_exit(runtime.paths)

    if relay is not None:
        try:
            resolve_relay_with_source(
                cli_relay=relay,
                paths=runtime.paths,
                allow_insecure=allow_insecure_relay,
            )
        except (ConfigError, ValueError) as exc:
            typer.secho(f"Invalid relay URL: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=1) from exc

    async def _collect() -> dict[str, object]:
        live_state, status_payload = await _probe_live_daemon(runtime.paths)
        daemon_running = live_state is not None

        ingress_healthy = True
        if daemon_running:
            ingress_healthy = await _ensure_port_forwarding_healthy(runtime, cfg)

        health_by_domain: dict[str, bool] = {}
        if status_payload and isinstance(status_payload.get("domains"), list):
            for raw_item in cast(list[object], status_payload["domains"]):
                if isinstance(raw_item, dict):
                    item = cast(dict[object, object], raw_item)
                    dom = item.get("domain")
                    healthy = item.get("healthy")
                    if isinstance(dom, str) and isinstance(healthy, bool):
                        health_by_domain[dom] = healthy

        local_items: list[dict[str, object]] = []
        for dom, entry in sorted(cfg.domains.items()):
            url = _domain_url(dom, cfg, runtime.adapter)
            upstream_host = entry.host or cfg.upstream_host
            upstream_addr = format_host_port(upstream_host, entry.port)
            if not daemon_running:
                status_text = "daemon stopped"
            elif not ingress_healthy:
                status_text = "● ingress down"
            elif health_by_domain.get(dom, False):
                status_text = "● healthy"
            else:
                status_text = "○ upstream unreachable"
            local_items.append(
                {
                    "domain": dom,
                    "url": url,
                    "host": upstream_host,
                    "port": entry.port,
                    "target": upstream_addr,
                    "routes": [r.model_dump() for r in entry.routes],
                    "status": status_text,
                }
            )

        tunnels: list[dict[str, object]] = []
        with contextlib.suppress(RelayRequestError, ValueError, ConfigError):
            relay_url, _ = resolve_relay_with_source(
                cli_relay=relay,
                paths=runtime.paths,
                allow_insecure=allow_insecure_relay,
            )
            token = resolve_auth_token(paths=runtime.paths, relay_url=relay_url)
            if token:
                async with RelayApiClient(
                    relay_url=relay_url,
                    token=token,
                    allow_insecure=allow_insecure_relay,
                ) as api:
                    tunnels = [t.model_dump() for t in await api.list_active_tunnels()]

        return {
            "daemon_running": daemon_running,
            "ingress_healthy": ingress_healthy,
            "local": local_items,
            "tunnels": tunnels,
        }

    result = asyncio.run(_collect())
    if json_output:
        typer.echo(json.dumps(result, indent=2))
        return

    local_rows = cast(list[dict[str, object]], result["local"])
    tunnel_rows = cast(list[dict[str, object]], result["tunnels"])

    local_table = Table(title="Local Domains")
    local_table.add_column("Domain", style="cyan")
    local_table.add_column("Target")
    local_table.add_column("Status")
    for item in local_rows:
        local_table.add_row(str(item["url"]), str(item["target"]), str(item["status"]))

    console = Console()
    console.print(local_table)

    if tunnel_rows:
        tun_table = Table(title="Active Public Tunnels")
        tun_table.add_column("Subdomain / Domain", style="green")
        tun_table.add_column("URL")
        for tun in tunnel_rows:
            tun_table.add_row(str(tun.get("domain") or tun["subdomain"]), str(tun["url"]))
        console.print(tun_table)


def doctor_command(
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Print diagnostic checks as JSON."),
    ] = False,
) -> None:
    """Inspect Root CA health, OS trust, port forwarding, hosts entries, and daemon state."""
    runtime = build_local_runtime()
    cfg = _load_global_config_or_exit(runtime.paths)
    checks: list[dict[str, str]] = []

    def _add(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})

    # 1. Root CA health + <30d expiry
    ca_cert = runtime.cert_manager.root_ca_cert_path
    if not ca_cert.is_file():
        _add("root-ca", "fail", f"Missing Root CA at {ca_cert}")
        trusted = False
    else:
        meta = read_cert_metadata(ca_cert)
        if meta.remaining_days <= 0:
            _add("root-ca", "fail", "Root CA has expired.")
        elif meta.remaining_days < RENEWAL_WINDOW_DAYS:
            _add("root-ca", "warn", f"Root CA expires in {meta.remaining_days:.0f} days.")
        else:
            _add("root-ca", "ok", f"Valid ({meta.remaining_days:.0f} days left)")
        trusted = runtime.adapter.is_ca_trusted(str(ca_cert))

    _add(
        "ca-trust",
        "ok" if trusted else "fail",
        "Trusted by OS store" if trusted else "Root CA is not trusted in OS store",
    )

    # 2. Hosts entries & daemon status (check daemon before ingress probe)
    managed_hosts = set(runtime.adapter.list_hosts())
    missing_hosts = [
        d for d in sorted(cfg.domains) if not _is_localhost_domain(d) and d not in managed_hosts
    ]

    live_state, _ = asyncio.run(_probe_live_daemon(runtime.paths))

    # 3. Port forwarding + live ingress health
    if not _requires_port_forwarding(cfg, runtime.adapter):
        _add("port-forwarding", "ok", "Zero-admin .localhost mode active")
    else:
        pf_ok = runtime.adapter.is_port_forwarding_active()
        ingress_ok = True
        if pf_ok and live_state is not None:
            ingress_ok = asyncio.run(runtime.ingress_probe(cfg.http_port, cfg.https_port))
        if not pf_ok:
            _add("port-forwarding", "fail", "Port forwarding rules inactive")
        elif not ingress_ok:
            _add(
                "port-forwarding",
                "fail",
                f"Port forwarding active but ingress probe failed (80/443 -> "
                f"{cfg.http_port}/{cfg.https_port})",
            )
        else:
            _add(
                "port-forwarding",
                "ok",
                f"Ports 80/443 redirected to {cfg.http_port}/{cfg.https_port}",
            )

    if missing_hosts:
        _add("hosts", "fail", f"Missing hosts entries: {', '.join(missing_hosts)}")
    else:
        _add("hosts", "ok", f"{len(managed_hosts)} managed host entry/entries")

    # 4. Daemon status
    _add(
        "daemon",
        "ok" if live_state is not None else "warn",
        f"Running (pid {live_state.pid})" if live_state is not None else "Proxy daemon not running",
    )

    # 5. Per-domain leaf cert expiry
    for domain in sorted(cfg.domains):
        leaf_path = runtime.cert_manager.leaf_cert_path(domain)
        if not leaf_path.is_file():
            _add(f"leaf:{domain}", "fail", "Leaf certificate missing")
            continue
        leaf_meta = read_cert_metadata(leaf_path)
        if leaf_meta.remaining_days <= 0:
            _add(f"leaf:{domain}", "fail", "Leaf certificate expired")
        elif leaf_meta.remaining_days < RENEWAL_WINDOW_DAYS:
            _add(
                f"leaf:{domain}",
                "warn",
                f"Leaf certificate expires in {leaf_meta.remaining_days:.0f} days",
            )
        else:
            _add(f"leaf:{domain}", "ok", f"Valid ({leaf_meta.remaining_days:.0f} days left)")

    has_failures = any(item["status"] == "fail" for item in checks)
    if json_output:
        typer.echo(json.dumps({"ok": not has_failures, "checks": checks}, indent=2))
    else:
        table = Table(title="DevDoor Doctor")
        table.add_column("Check", style="cyan")
        table.add_column("Status")
        table.add_column("Details")
        for item in checks:
            table.add_row(item["name"], item["status"].upper(), item["detail"])
        Console().print(table)

    if has_failures:
        raise typer.Exit(code=1)


_KNOWN_DEVDOOR_EXTRA_FILES = (
    "daemon.log",
    "inspector.db-shm",
    "inspector.db-wal",
    "pf-token",
)


def _ensure_safe_devdoor_home(home: Path) -> Path:
    env_home = os.environ.get("DEVDOOR_HOME", "").strip()
    if env_home:
        raw_env_path = Path(env_home).expanduser()
        if raw_env_path.is_symlink():
            raise typer.BadParameter(f"Refusing to delete symlink DEVDOOR_HOME: {raw_env_path}")
    else:
        default_home = Path.home() / ".devdoor"
        if default_home.is_symlink():
            raise typer.BadParameter(f"Refusing to delete symlink DEVDOOR_HOME: {default_home}")
    if home.is_symlink():
        raise typer.BadParameter(f"Refusing to delete symlink DEVDOOR_HOME: {home}")

    resolved = home.resolve()
    if resolved.exists() and not resolved.is_dir():
        raise typer.BadParameter(f"Refusing to uninstall non-directory DEVDOOR_HOME: {resolved}")

    user_home = Path.home().resolve()
    temp_root = Path(tempfile.gettempdir()).resolve()
    raw_temp_root = Path(tempfile.gettempdir())
    static_roots = (
        "/",
        "/Users",
        "/home",
        "/etc",
        "/private/etc",
        "/usr",
        "/usr/local",
        "/usr/bin",
        "/bin",
        "/sbin",
        "/opt",
        "/var",
        "/var/log",
        "/private/var",
        "/Library",
        "/System",
        "/Applications",
        "C:\\Windows",
        "C:\\Program Files",
        "C:\\Program Files (x86)",
    )
    system_roots = {Path(p) for p in static_roots} | {temp_root, raw_temp_root}
    resolved_system = {p.resolve() for p in system_roots if p.exists()} | system_roots
    min_parts = 2 if os.name == "nt" else 3
    if (
        resolved in resolved_system
        or resolved == resolved.parent
        or len(resolved.parts) < min_parts
        or user_home == resolved
        or user_home.is_relative_to(resolved)
    ):
        raise typer.BadParameter(f"Refusing to delete unsafe DEVDOOR_HOME directory: {resolved}")
    return resolved


def _cleanup_reset_artifacts(
    paths: DevDoorPaths,
    resolved: Path,
    *,
    config_corrupt: bool,
) -> None:
    if not resolved.exists():
        return

    for directory in (paths.ca_dir, paths.certs_dir):
        if directory.exists() and not directory.is_symlink():
            shutil.rmtree(directory)

    for candidate in (
        paths.daemon_file,
        paths.config_lock,
        resolved / "daemon.pid",
        resolved / "pf-token",
    ):
        if candidate.is_file() or candidate.is_symlink():
            candidate.unlink(missing_ok=True)

    if config_corrupt:
        save_global_config(GlobalConfig(), paths=paths)
    elif paths.config_file.is_file():
        mutate_global_config(lambda c: c.model_copy(update={"domains": {}}), paths=paths)


def _cleanup_devdoor_home(paths: DevDoorPaths, resolved: Path) -> None:
    if not resolved.exists():
        return

    for directory in (paths.ca_dir, paths.certs_dir, paths.logs_dir):
        if directory.exists() and not directory.is_symlink():
            shutil.rmtree(directory)

    known_files = (
        paths.config_file,
        paths.config_lock,
        paths.auth_file,
        paths.daemon_file,
        paths.inspector_db,
        *(resolved / name for name in _KNOWN_DEVDOOR_EXTRA_FILES),
    )
    for candidate in known_files:
        if candidate.is_file() or candidate.is_symlink():
            candidate.unlink(missing_ok=True)

    with contextlib.suppress(OSError):
        resolved.rmdir()


@dataclass(frozen=True, slots=True)
class _ResetPlan:
    safe_home: Path
    config_corrupt: bool
    live_state: DaemonState | None
    needs_pf_cleanup: bool
    managed_hosts: tuple[str, ...]
    ca_trusted: bool
    cert_path: Path
    domain_count: int


def _collect_reset_plan(
    runtime: LocalRuntime,
    cfg: GlobalConfig | None,
    safe_home: Path,
    *,
    config_corrupt: bool,
) -> _ResetPlan:
    async def _probe_daemon() -> DaemonState | None:
        state, _ = await _probe_live_daemon(runtime.paths)
        return state

    live_state = asyncio.run(_probe_daemon())
    cert_path = runtime.cert_manager.root_ca_cert_path
    ca_arg = str(cert_path) if cert_path.is_file() else None
    has_pf_fn = getattr(
        runtime.adapter,
        "has_port_forwarding_config",
        runtime.adapter.is_port_forwarding_active,
    )
    pf_detected = bool(has_pf_fn())
    has_local_state = (
        (cfg is not None and bool(cfg.domains))
        or runtime.paths.ca_dir.exists()
        or runtime.paths.daemon_file.exists()
    )
    return _ResetPlan(
        safe_home=safe_home,
        config_corrupt=config_corrupt,
        live_state=live_state,
        needs_pf_cleanup=pf_detected or (sys.platform.startswith("linux") and has_local_state),
        managed_hosts=runtime.adapter.list_hosts(),
        ca_trusted=runtime.adapter.is_ca_trusted(ca_arg) or runtime.adapter.is_ca_trusted(None),
        cert_path=cert_path,
        domain_count=len(cfg.domains) if cfg is not None else 0,
    )


def _print_reset_plan(plan: _ResetPlan, *, all_data: bool) -> None:
    typer.echo("Planned reset actions:")
    typer.echo(
        "  - Proxy daemon: "
        + ("stop live process" if plan.live_state is not None else "not running (skip)")
    )
    typer.echo(
        "  - Port forwarding: "
        + ("remove DevDoor rules" if plan.needs_pf_cleanup else "none detected (skip)")
    )
    typer.echo(
        "  - Hosts entries: "
        + (
            f"remove {', '.join(plan.managed_hosts)}"
            if plan.managed_hosts
            else "none detected (skip)"
        )
    )
    typer.echo(
        "  - Root CA trust: "
        + ("remove DevDoor Root CA from OS store" if plan.ca_trusted else "not trusted (skip)")
    )
    if all_data:
        typer.echo(f"  - Local state: remove DevDoor runtime files under {plan.safe_home}")
    else:
        typer.echo(
            f"  - Local state: clear {plan.domain_count} configured domain(s), "
            "remove CA/leaf certs (keep auth.json, inspector.db, and global settings)"
        )


def _apply_os_undo(runtime: LocalRuntime, plan: _ResetPlan) -> list[tuple[str, str]]:
    if plan.live_state is not None:

        async def _stop_daemon(state: DaemonState = plan.live_state) -> None:
            with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError):
                await _request_daemon_shutdown(state, runtime.paths)

        asyncio.run(_stop_daemon())
        typer.echo("  [ok] Stopped DevDoor proxy daemon.")
    else:
        typer.echo("  [skipped] Proxy daemon not running.")

    failures: list[tuple[str, str]] = []
    steps: tuple[tuple[str, bool, Callable[[], None], str, str], ...] = (
        (
            "port-forwarding",
            plan.needs_pf_cleanup,
            runtime.adapter.disable_port_forwarding,
            "Removed DevDoor port-forwarding rules.",
            "No DevDoor port-forwarding rules found.",
        ),
        (
            "hosts",
            bool(plan.managed_hosts),
            runtime.adapter.remove_all_hosts,
            f"Removed {len(plan.managed_hosts)} # devdoor hosts entry/entries.",
            "No # devdoor hosts entries found.",
        ),
        (
            "ca-trust",
            plan.ca_trusted,
            lambda: runtime.adapter.untrust_ca(str(plan.cert_path)),
            "Removed DevDoor Root CA trust.",
            "DevDoor Root CA not trusted in OS store.",
        ),
    )
    for step_name, active, action, ok_msg, skip_msg in steps:
        if not active:
            typer.echo(f"  [skipped] {skip_msg}")
            continue
        try:
            action()
            typer.echo(f"  [ok] {ok_msg}")
        except (PlatformAdapterError, OSError) as exc:
            failures.append((step_name, str(exc)))
            typer.secho(f"  [failed] {step_name}: {exc}", fg=typer.colors.RED, err=True)
    return failures


def _execute_reset(
    *,
    all_data: bool,
    dry_run: bool,
    yes: bool,
) -> None:
    runtime = build_local_runtime()
    try:
        safe_home = _ensure_safe_devdoor_home(runtime.paths.home)
    except typer.BadParameter as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    cfg: GlobalConfig | None = None
    config_corrupt = False
    try:
        cfg = load_global_config(runtime.paths)
    except ConfigError as exc:
        config_corrupt = True
        typer.secho(
            f"Warning: {runtime.paths.config_file} is invalid ({exc}); resetting safely.",
            fg=typer.colors.YELLOW,
            err=True,
        )

    plan = _collect_reset_plan(runtime, cfg, safe_home, config_corrupt=config_corrupt)
    _print_reset_plan(plan, all_data=all_data)
    if dry_run:
        typer.echo("Dry run: no system or local changes were made.")
        return

    prompt = (
        "Remove DevDoor Root CA trust, hosts entries, firewall rules, and ~/.devdoor runtime files?"
        if all_data
        else "Revert DevDoor OS changes (CA, hosts, firewall) and clear local CA/domains?"
    )
    if not yes and not typer.confirm(prompt):
        raise typer.Exit(code=1)

    failures = _apply_os_undo(runtime, plan)
    if failures:
        typer.secho(
            "OS cleanup did not finish cleanly; keeping local CA/state files so you can retry "
            "'devdoor reset' safely.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    if all_data:
        _cleanup_devdoor_home(runtime.paths, safe_home)
        typer.echo("Uninstalled DevDoor OS configuration and removed runtime directory.")
    else:
        _cleanup_reset_artifacts(runtime.paths, safe_home, config_corrupt=config_corrupt)
        typer.echo("Reset DevDoor OS configuration and local domains cleanly.")


def reset_command(
    all_data: Annotated[
        bool,
        typer.Option(
            "--all",
            help="Also remove auth credentials, config.yaml, and inspector.db history.",
        ),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Preview undo actions without modifying OS or disk."),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip confirmation prompt."),
    ] = False,
) -> None:
    """Safely revert all OS configuration made by DevDoor without losing account/logs."""
    _execute_reset(all_data=all_data, dry_run=dry_run, yes=yes)


def uninstall_command(
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Preview uninstall actions without modifying OS or disk."),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip confirmation prompt."),
    ] = False,
) -> None:
    """Shut down daemon, remove OS trust/hosts/port rules, and delete ``~/.devdoor`` state."""
    _execute_reset(all_data=True, dry_run=dry_run, yes=yes)


def daemon_entrypoint() -> None:
    """Entrypoint executed by background daemon child processes."""
    asyncio.run(run_local_daemon())


if __name__ == "__main__":
    daemon_entrypoint()
