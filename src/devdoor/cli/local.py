"""Local HTTPS lifecycle CLI commands: start, stop, up, down, list, doctor, uninstall."""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import json
import shutil
import signal
import socket
import sys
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
    load_global_config,
    load_project_config,
    mutate_global_config,
    resolve_paths,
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
from devdoor.tunnel.auth_client import resolve_auth_token, resolve_relay_url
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


def build_local_runtime(*, elevated_windows: bool = False) -> LocalRuntime:
    """Construct the active ``LocalRuntime`` using the detected host OS adapter."""
    return LocalRuntime(
        paths=resolve_paths(),
        adapter=get_platform_adapter(elevated_windows=elevated_windows),
    )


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
    forwarder = Forwarder(event_bus)
    cert_manager = CertManager(paths=resolved)

    adapter = get_platform_adapter()
    redirect_with_port = (
        config.default_tld == ".localhost"
        or adapter.default_tld == ".localhost"
        or not adapter.is_port_forwarding_active()
    )
    proxy_server = LocalProxyServer(
        router=router,
        forwarder=forwarder,
        cert_manager=cert_manager,
        http_port=config.http_port,
        https_port=config.https_port,
        redirect_include_port=redirect_with_port,
    )

    extender: ControlExtender | None = None
    inspector_cleanup: Callable[[], Awaitable[None]] | None = None
    try:
        bridge = importlib.import_module("devdoor.inspector.daemon_hook")
        attach_fn = getattr(bridge, "attach_inspector_to_engine", None)
        if callable(attach_fn):
            extender, inspector_cleanup = cast(
                tuple[ControlExtender, Callable[[], Awaitable[None]]],
                attach_fn(resolved, event_bus, router, forwarder),
            )
    except ModuleNotFoundError:
        pass

    async def _shutdown_hook() -> None:
        await proxy_server.stop()
        if inspector_cleanup is not None:
            await inspector_cleanup()

    await proxy_server.start()
    engine = DevDoorEngine(
        paths=resolved,
        router=router,
        event_bus=event_bus,
        forwarder=forwarder,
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


def _ensure_os_environment(runtime: LocalRuntime, cfg: GlobalConfig) -> None:
    ca_cert_path, _ = runtime.cert_manager.ensure_root_ca()
    if not runtime.adapter.is_ca_trusted(str(ca_cert_path)):
        runtime.adapter.trust_ca(str(ca_cert_path))
    if (
        _effective_tld(cfg, runtime.adapter) != ".localhost"
        and not runtime.adapter.is_port_forwarding_active()
    ):
        runtime.adapter.enable_port_forwarding(cfg.http_port, cfg.https_port)


def _all_service_ports(entries: Iterable[RegisteredService]) -> list[int]:
    ports: set[int] = set()
    for entry in entries:
        ports.add(entry.port)
        for route in entry.routes:
            ports.add(route.port)
    return sorted(ports)


async def _ensure_port_forwarding_healthy(runtime: LocalRuntime, cfg: GlobalConfig) -> bool:
    if _effective_tld(cfg, runtime.adapter) == ".localhost":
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
        if domain not in previous_domains and not domain.endswith(".localhost"):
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

    _ensure_os_environment(runtime, initial_cfg)

    previous_domains = dict(initial_cfg.domains)
    applied_domains = tuple(entry.domain for entry in entries)

    def _apply(cfg: GlobalConfig) -> GlobalConfig:
        updated_domains = dict(cfg.domains)
        for entry in entries:
            updated_domains[entry.domain] = entry
        return cfg.model_copy(update={"domains": updated_domains})

    updated_cfg = mutate_global_config(_apply, paths=runtime.paths)
    for entry in entries:
        runtime.cert_manager.ensure_leaf_cert(entry.domain)
        if not entry.domain.endswith(".localhost"):
            runtime.adapter.add_host(entry.domain)

    if live_state is not None:
        await _control_request(live_state, "POST", "/_control/reload")
        state = live_state
    else:
        state = await runtime.daemon_launcher(runtime)

    if _effective_tld(updated_cfg, runtime.adapter) != ".localhost":
        await _ensure_port_forwarding_healthy(runtime, updated_cfg)

    if wait:
        ports = _all_service_ports(entries)
        try:
            await asyncio.gather(*(wait_for_upstream(port, timeout=wait_timeout) for port in ports))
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
        if not domain.endswith(".localhost"):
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
    needs_port = domain.endswith(".localhost") or (
        adapter.default_tld == ".localhost" and not adapter.is_port_forwarding_active()
    )
    return f"https://{domain}:{cfg.https_port}" if needs_port else f"https://{domain}"


def start_command(
    name: Annotated[
        str, typer.Argument(help="Domain name or bare label (e.g. myapp or myapp.test).")
    ],
    port: Annotated[int, typer.Option("--port", "-p", help="Local upstream TCP port.")],
    route: Annotated[
        list[str] | None,
        typer.Option("--route", "-r", help="Additional path route '/api=8080'."),
    ] = None,
    cors: Annotated[
        bool, typer.Option("--cors", help="Inject permissive dev CORS headers.")
    ] = False,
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

    parsed_routes = [parse_route_spec(item) for item in (route or ())]
    parsed_log = parse_cli_log_mode(log_mode) if log_mode is not None else None

    runtime = build_local_runtime()
    cfg = load_global_config(runtime.paths)
    default_tld = _effective_tld(cfg, runtime.adapter)

    try:
        validated = validate_domain(name, default_tld=default_tld)
        for warning in validated.warnings:
            typer.secho(f"Warning: {warning}", fg=typer.colors.YELLOW, err=True)
        entry = RegisteredService(
            domain=validated.domain,
            port=port,
            routes=parsed_routes,
            cors=cors or None,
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
    typer.echo(f"Serving {serving_url} -> 127.0.0.1:{entry.port}")


def stop_command(
    name: Annotated[
        str | None,
        typer.Argument(help="Domain name to stop (omit to stop all local domains and daemon)."),
    ] = None,
) -> None:
    """Stop one local HTTPS domain or all local domains and shut down the proxy daemon."""
    runtime = build_local_runtime()
    cfg = load_global_config(runtime.paths)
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
    cfg = load_global_config(runtime.paths)
    default_tld = _effective_tld(cfg, runtime.adapter)

    try:
        loaded = load_project_config(config_path=config, default_tld=default_tld)
        for warning in loaded.warnings:
            typer.secho(f"Warning: {warning}", fg=typer.colors.YELLOW, err=True)

        entries = [
            RegisteredService(
                name=svc.name,
                domain=svc.domain,
                port=svc.port,
                routes=svc.routes,
                cors=svc.cors if svc.cors is not None else loaded.project.cors,
                log_mode=svc.log_mode or loaded.project.log_mode,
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
        typer.echo(
            f"Serving {_domain_url(entry.domain, updated_cfg, runtime.adapter)} "
            f"-> 127.0.0.1:{entry.port}"
        )


def down_command(
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to devdoor.yaml / .devdoor.yaml."),
    ] = None,
) -> None:
    """Stop only the services declared in the current project's ``devdoor.yaml``."""
    runtime = build_local_runtime()
    cfg = load_global_config(runtime.paths)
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
) -> None:
    """List local HTTPS domains and active public tunnels."""
    runtime = build_local_runtime()
    cfg = load_global_config(runtime.paths)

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
                    "port": entry.port,
                    "routes": [r.model_dump() for r in entry.routes],
                    "status": status_text,
                }
            )

        tunnels: list[dict[str, object]] = []
        token = resolve_auth_token(paths=runtime.paths)
        if token:
            relay_url = resolve_relay_url(paths=runtime.paths)
            with contextlib.suppress(RelayRequestError, ValueError):
                async with RelayApiClient(relay_url=relay_url, token=token) as api:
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
        local_table.add_row(str(item["url"]), f"127.0.0.1:{item['port']}", str(item["status"]))

    console = Console()
    console.print(local_table)

    if tunnel_rows:
        tun_table = Table(title="Active Public Tunnels")
        tun_table.add_column("Subdomain", style="green")
        tun_table.add_column("URL")
        for tun in tunnel_rows:
            tun_table.add_row(str(tun["subdomain"]), str(tun["url"]))
        console.print(tun_table)


def doctor_command(
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Print diagnostic checks as JSON."),
    ] = False,
) -> None:
    """Inspect Root CA health, OS trust, port forwarding, hosts entries, and daemon state."""
    runtime = build_local_runtime()
    cfg = load_global_config(runtime.paths)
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

    # 2. Port forwarding
    if _effective_tld(cfg, runtime.adapter) == ".localhost":
        _add("port-forwarding", "ok", "Zero-admin .localhost mode active")
    else:
        pf_ok = runtime.adapter.is_port_forwarding_active()
        _add(
            "port-forwarding",
            "ok" if pf_ok else "fail",
            "Ports 80/443 redirected cleanly" if pf_ok else "Port forwarding rules inactive",
        )

    # 3. Hosts entries
    managed_hosts = set(runtime.adapter.list_hosts())
    missing_hosts = [
        d for d in sorted(cfg.domains) if not d.endswith(".localhost") and d not in managed_hosts
    ]
    if missing_hosts:
        _add("hosts", "fail", f"Missing hosts entries: {', '.join(missing_hosts)}")
    else:
        _add("hosts", "ok", f"{len(managed_hosts)} managed host entry/entries")

    # 4. Daemon status
    live_state, _ = asyncio.run(_probe_live_daemon(runtime.paths))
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


def uninstall_command(
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip confirmation prompt."),
    ] = False,
) -> None:
    """Shut down daemon, remove OS trust/hosts/port rules, and delete ``~/.devdoor`` state."""
    if not yes and not typer.confirm(
        "Remove DevDoor Root CA trust, hosts entries, firewall rules, and ~/.devdoor runtime files?"
    ):
        raise typer.Exit(code=1)

    runtime = build_local_runtime()

    async def _stop_daemon() -> None:
        live_state, _ = await _probe_live_daemon(runtime.paths)
        if live_state is not None:
            with contextlib.suppress(aiohttp.ClientError, TimeoutError, OSError):
                await _request_daemon_shutdown(live_state, runtime.paths)

    asyncio.run(_stop_daemon())
    runtime.adapter.disable_port_forwarding()
    runtime.adapter.remove_all_hosts()
    runtime.adapter.untrust_ca(str(runtime.cert_manager.root_ca_cert_path))

    if runtime.paths.home.exists():
        shutil.rmtree(runtime.paths.home)
    typer.echo("Uninstalled DevDoor OS configuration and removed runtime directory.")


def daemon_entrypoint() -> None:
    """Entrypoint executed by background daemon child processes."""
    asyncio.run(run_local_daemon())


if __name__ == "__main__":
    daemon_entrypoint()
