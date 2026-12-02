"""Loopback bearer-authenticated control plane and cross-platform daemon lifecycle."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import hmac
import inspect
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable, Iterable, Sequence
from contextlib import closing, suppress
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

import aiohttp
import psutil
from aiohttp import web
from aiohttp.typedefs import Handler
from pydantic import BaseModel, ConfigDict, ValidationError

from devdoor.core.config import (
    DevDoorPaths,
    GlobalConfig,
    atomic_write_text,
    load_global_config,
    resolve_paths,
)
from devdoor.core.events import TrafficEventBus
from devdoor.core.router import Router
from devdoor.proxy.forwarder import Forwarder

ReloadHook = Callable[[GlobalConfig], Awaitable[None] | None]
ShutdownHook = Callable[[], Awaitable[None] | None]
ControlExtender = Callable[[web.Application], None]
DEVDOOR_BLOCKED_PORTS_KEY: web.AppKey[set[int]] = web.AppKey("devdoor_blocked_ports", set)


def control_events_ws_url(control_url: str) -> str:
    """Convert an HTTP(S) control base URL into a ``/_control/events`` WebSocket URL."""
    parsed = urlsplit(control_url)
    ws_scheme = "wss" if parsed.scheme.lower() in {"https", "wss"} else "ws"
    base_path = parsed.path.rstrip("/")
    return f"{ws_scheme}://{parsed.netloc}{base_path}/_control/events"


class DaemonState(BaseModel):
    """Runtime coordinates persisted to ``~/.devdoor/daemon.json``."""

    model_config = ConfigDict(extra="forbid")

    pid: int
    control_url: str
    token: str


def load_daemon_state(paths: DevDoorPaths | None = None) -> DaemonState | None:
    """Load ``daemon.json`` if present and valid; return ``None`` if absent or invalid."""
    resolved = paths or resolve_paths()
    if not resolved.daemon_file.is_file():
        return None
    try:
        raw = resolved.daemon_file.read_text(encoding="utf-8")
        return DaemonState.model_validate_json(raw)
    except OSError, ValidationError:
        return None


def save_daemon_state(state: DaemonState, paths: DevDoorPaths | None = None) -> None:
    """Persist ``daemon.json`` atomically with ``0600`` permissions on POSIX."""
    resolved = paths or resolve_paths()
    atomic_write_text(resolved.daemon_file, state.model_dump_json(indent=2), mode=0o600)


def remove_daemon_state(
    paths: DevDoorPaths | None = None,
    *,
    expected_pid: int | None = None,
    expected_token: str | None = None,
) -> None:
    """Remove ``daemon.json`` when present and owned by the matching daemon run."""
    resolved = paths or resolve_paths()
    if not resolved.daemon_file.exists():
        return
    if expected_pid is not None or expected_token is not None:
        current = load_daemon_state(resolved)
        if current is None:
            return
        if expected_pid is not None and current.pid != expected_pid:
            return
        if expected_token is not None and not hmac.compare_digest(current.token, expected_token):
            return
    resolved.daemon_file.unlink(missing_ok=True)


def is_process_alive(pid: int) -> bool:
    """Check whether ``pid`` identifies a live, non-zombie OS process via ``psutil``."""
    if pid <= 0 or not psutil.pid_exists(pid):
        return False
    try:
        return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess, psutil.ZombieProcess:
        return False
    except psutil.AccessDenied:
        return True


def is_spawned_process(parent_pid: int, candidate_pid: int) -> bool:
    """Return True when ``candidate_pid`` matches ``parent_pid`` or descends from it."""
    if parent_pid <= 0 or candidate_pid <= 0:
        return False
    if candidate_pid == parent_pid:
        return True
    try:
        parents = psutil.Process(candidate_pid).parents()
        return any(ancestor.pid == parent_pid for ancestor in parents)
    except psutil.Error:
        return False


def _read_log_tail(log_path: Path, max_chars: int = 800) -> str:
    if not log_path.is_file():
        return ""
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    return text[-max_chars:]


def _terminate_process_tree(proc: subprocess.Popen[bytes]) -> None:
    with suppress(psutil.Error, OSError):
        for child in psutil.Process(proc.pid).children(recursive=True):
            with suppress(psutil.Error, OSError):
                child.terminate()
    with suppress(OSError):
        proc.terminate()
    with suppress(OSError, subprocess.TimeoutExpired):
        proc.wait(timeout=1.0)


def build_detached_popen_kwargs() -> dict[str, object]:
    """Return cross-platform ``subprocess.Popen`` kwargs for detached background execution."""
    if sys.platform == "win32":
        detached = int(getattr(subprocess, "DETACHED_PROCESS", 0x00000008))
        new_group = int(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200))
        return {"creationflags": detached | new_group, "close_fds": True}
    return {"start_new_session": True, "close_fds": True}


def _spawn_detached(
    args: Sequence[str],
    *,
    log_path: Path,
    env: dict[str, str],
) -> subprocess.Popen[bytes]:
    if not args:
        raise ValueError("Detached launch command must not be empty.")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        os.chmod(log_path.parent, 0o700)

    cmd = list(args)
    popen_kwargs = build_detached_popen_kwargs()
    close_fds = bool(popen_kwargs.get("close_fds", True))
    with log_path.open("ab") as log_file:
        if "creationflags" in popen_kwargs:
            return subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=log_file,
                env=env,
                creationflags=int(cast(int, popen_kwargs["creationflags"])),
                close_fds=close_fds,
            )
        return subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=log_file,
            stderr=log_file,
            env=env,
            start_new_session=bool(popen_kwargs.get("start_new_session", True)),
            close_fds=close_fds,
        )


async def launch_detached_process(
    command: Sequence[str],
    *,
    paths: DevDoorPaths | None = None,
    log_filename: str = "daemon.log",
    ready_timeout: float = 10.0,
) -> DaemonState:
    """Spawn a detached daemon process and wait until its control plane answers ``/status``."""
    resolved = paths or resolve_paths()
    env = dict(os.environ)
    env["DEVDOOR_HOME"] = str(resolved.home)
    log_path = resolved.logs_dir / log_filename
    proc = _spawn_detached(command, log_path=log_path, env=env)

    deadline = time.monotonic() + ready_timeout
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=1.0)) as client:
        while time.monotonic() < deadline:
            exit_code = proc.poll()
            if exit_code is not None:
                tail = _read_log_tail(log_path)
                detail = f": {tail}" if tail else ""
                raise RuntimeError(f"Detached daemon exited early with status {exit_code}{detail}")

            state = load_daemon_state(resolved)
            if (
                state is not None
                and is_spawned_process(proc.pid, state.pid)
                and is_process_alive(state.pid)
            ):
                try:
                    async with client.get(
                        f"{state.control_url}/_control/status",
                        headers={"Authorization": f"Bearer {state.token}"},
                    ) as resp:
                        if resp.status == 200:
                            return state
                except aiohttp.ClientError, TimeoutError, OSError:
                    pass

            await asyncio.sleep(0.05)

    _terminate_process_tree(proc)
    tail = _read_log_tail(log_path)
    detail = f" (log: {tail})" if tail else ""
    raise TimeoutError(f"Detached daemon did not become ready within {ready_timeout:.1f}s{detail}")


async def check_upstream_tcp(
    port: int,
    *,
    host: str = "127.0.0.1",
    timeout: float = 0.4,
) -> bool:
    """Probe whether ``host:port`` accepts TCP connections."""
    loop = asyncio.get_running_loop()
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with closing(socket.socket(family, socket.SOCK_STREAM)) as sock:
        sock.setblocking(False)
        try:
            await asyncio.wait_for(loop.sock_connect(sock, (host, port)), timeout=timeout)
            return True
        except OSError, TimeoutError:
            return False


class DevDoorEngine:
    """Loopback control-plane server managing router reload, health checks, and WS events."""

    def __init__(
        self,
        *,
        paths: DevDoorPaths | None = None,
        router: Router | None = None,
        event_bus: TrafficEventBus | None = None,
        forwarder: Forwarder | None = None,
        control_port: int = 0,
        blocked_ports: Iterable[int] = (),
        reload_callback: ReloadHook | None = None,
        shutdown_callback: ShutdownHook | None = None,
        control_app_extender: ControlExtender | None = None,
    ) -> None:
        self._paths = paths or resolve_paths()
        self._global_config = load_global_config(self._paths)
        self._router = router or Router.from_global(self._global_config)
        self._event_bus = event_bus or TrafficEventBus()
        extra_tlds = (self._global_config.default_tld,) if self._global_config.default_tld else ()
        self._forwarder = forwarder or Forwarder(
            self._event_bus,
            connect_timeout=self._global_config.connect_timeout_seconds,
            record_secrets=self._global_config.record_secrets,
            cors_allowed_origins=tuple(self._global_config.cors_allowed_origins),
            extra_local_tlds=extra_tlds,
        )
        self._control_port = control_port
        self._blocked_ports = frozenset(blocked_ports)
        self._reload_callback = reload_callback
        self._shutdown_callback = shutdown_callback
        self._control_app_extender = control_app_extender

        self._token = secrets.token_urlsafe(32)
        self._state: DaemonState | None = None
        self._runner: web.AppRunner | None = None
        self._shutdown_event = asyncio.Event()
        self._shutdown_requested = False
        self._stopping = False
        self._stop_task: asyncio.Task[None] | None = None
        self._active_ws: set[web.WebSocketResponse] = set()

    @property
    def router(self) -> Router:
        return self._router

    @property
    def event_bus(self) -> TrafficEventBus:
        return self._event_bus

    @property
    def forwarder(self) -> Forwarder:
        return self._forwarder

    @property
    def state(self) -> DaemonState | None:
        return self._state

    def _build_control_app(self) -> web.Application:
        expected_auth = f"Bearer {self._token}"

        @web.middleware
        async def _bearer_auth(request: web.Request, handler: Handler) -> web.StreamResponse:
            provided = request.headers.get("Authorization", "")
            if not hmac.compare_digest(provided, expected_auth):
                return web.json_response({"error": "unauthorized"}, status=401)
            return await handler(request)

        app = web.Application(client_max_size=2 * 1024 * 1024, middlewares=[_bearer_auth])
        app[DEVDOOR_BLOCKED_PORTS_KEY] = set(self._blocked_ports)
        app.router.add_get("/_control/status", self._handle_status)
        app.router.add_post("/_control/reload", self._handle_reload)
        app.router.add_post("/_control/shutdown", self._handle_shutdown)
        app.router.add_get("/_control/events", self._handle_events)
        if self._control_app_extender is not None:
            self._control_app_extender(app)
        return app

    async def start(self) -> DaemonState:
        """Start the loopback control server and persist ``daemon.json``."""
        if self._state is not None:
            return self._state

        self._global_config = load_global_config(self._paths)
        self._forwarder.set_record_secrets(self._global_config.record_secrets)
        if not self._router.domains and self._global_config.domains:
            self._router.reload_global(self._global_config)

        app = self._build_control_app()
        runner = web.AppRunner(app)
        await runner.setup()
        try:
            site = web.TCPSite(runner, "127.0.0.1", self._control_port)
            await site.start()

            if not runner.addresses:
                raise RuntimeError("Failed to bind loopback control server.")

            bound_port = int(runner.addresses[0][1])
            app[DEVDOOR_BLOCKED_PORTS_KEY].add(bound_port)
        except BaseException:
            await runner.cleanup()
            raise
        self._runner = runner
        self._state = DaemonState(
            pid=os.getpid(),
            control_url=f"http://127.0.0.1:{bound_port}",
            token=self._token,
        )
        save_daemon_state(self._state, self._paths)
        return self._state

    async def wait_closed(self) -> None:
        """Wait until ``stop()`` has completed."""
        await self._shutdown_event.wait()

    async def stop(self) -> None:
        """Gracefully close control sockets, hooks, forwarder, and ``daemon.json``."""
        if self._stopping:
            await self._shutdown_event.wait()
            return
        self._stopping = True

        for ws in tuple(self._active_ws):
            with suppress(OSError, aiohttp.ClientError):
                await ws.close()

        try:
            if self._shutdown_callback is not None:
                result = self._shutdown_callback()
                if inspect.isawaitable(result):
                    await result
        finally:
            try:
                await self._forwarder.close()
            finally:
                if self._runner is not None:
                    await self._runner.cleanup()
                    self._runner = None
                if self._state is not None:
                    remove_daemon_state(
                        self._paths,
                        expected_pid=self._state.pid,
                        expected_token=self._state.token,
                    )
                    self._state = None
                self._shutdown_event.set()

    def _schedule_stop(self) -> None:
        if self._stop_task is None:
            self._stop_task = asyncio.create_task(self.stop())

    async def _handle_status(self, _request: web.Request) -> web.Response:
        if self._stopping or self._shutdown_requested:
            return web.json_response({"error": "shutting_down"}, status=503)
        domains_map = self._global_config.domains
        default_host = self._global_config.upstream_host
        unique_targets: set[tuple[str, int]] = set()
        for entry in domains_map.values():
            entry_host = entry.host or default_host
            unique_targets.add((entry_host, entry.port))
            for route in entry.routes:
                unique_targets.add((route.host or entry_host, route.port))

        target_list = sorted(unique_targets)
        health_results = await asyncio.gather(
            *(check_upstream_tcp(port, host=host) for host, port in target_list)
        )
        health_by_target = dict(zip(target_list, health_results, strict=True))

        domain_payloads: list[dict[str, object]] = []
        for domain in sorted(domains_map.keys()):
            entry = domains_map[domain]
            entry_host = entry.host or default_host
            domain_payloads.append(
                {
                    "domain": domain,
                    "host": entry_host,
                    "port": entry.port,
                    "healthy": health_by_target.get((entry_host, entry.port), False),
                    "project_dir": entry.project_dir,
                    "routes": [
                        {
                            "path": route.path,
                            "host": route.host or entry_host,
                            "port": route.port,
                            "strip_prefix": route.strip_prefix,
                            "healthy": health_by_target.get(
                                (route.host or entry_host, route.port), False
                            ),
                        }
                        for route in entry.routes
                    ],
                }
            )

        control_url = self._state.control_url if self._state is not None else ""
        return web.json_response(
            {
                "pid": os.getpid(),
                "control_url": control_url,
                "domains": domain_payloads,
            }
        )

    async def _handle_reload(self, _request: web.Request) -> web.Response:
        if self._stopping or self._shutdown_requested:
            return web.json_response({"error": "shutting_down"}, status=503)
        config = load_global_config(self._paths)
        self._global_config = config
        self._forwarder.set_record_secrets(config.record_secrets)
        extra_tlds = (config.default_tld,) if config.default_tld else ()
        self._forwarder.set_cors_allowed_origins(
            config.cors_allowed_origins,
            extra_local_tlds=extra_tlds,
        )
        self._router.reload_global(config)
        if self._reload_callback is not None:
            result = self._reload_callback(config)
            if inspect.isawaitable(result):
                await result
        return web.json_response({"ok": True, "domains": sorted(self._router.domains)})

    async def _handle_shutdown(self, _request: web.Request) -> web.Response:
        self._shutdown_requested = True
        if self._state is not None:
            remove_daemon_state(
                self._paths,
                expected_pid=self._state.pid,
                expected_token=self._state.token,
            )
        loop = asyncio.get_running_loop()
        loop.call_later(0.01, self._schedule_stop)
        return web.json_response({"ok": True})

    async def _handle_events(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        self._active_ws.add(ws)
        queue = self._event_bus.subscribe()

        recv_task = asyncio.create_task(ws.receive())
        shutdown_task = asyncio.create_task(self._shutdown_event.wait())
        get_task = asyncio.create_task(queue.get())
        try:
            while not ws.closed:
                done, _ = await asyncio.wait(
                    {recv_task, shutdown_task, get_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if shutdown_task in done:
                    break
                if get_task in done:
                    exchange = get_task.result()
                    await ws.send_str(json.dumps(exchange.to_event_dict()))
                    get_task = asyncio.create_task(queue.get())
                if recv_task in done:
                    msg = recv_task.result()
                    if msg.type in {
                        aiohttp.WSMsgType.CLOSE,
                        aiohttp.WSMsgType.CLOSING,
                        aiohttp.WSMsgType.CLOSED,
                    }:
                        break
                    recv_task = asyncio.create_task(ws.receive())
        finally:
            for pending in (recv_task, shutdown_task, get_task):
                if not pending.done():
                    pending.cancel()
                    with suppress(asyncio.CancelledError):
                        await pending
            self._event_bus.unsubscribe(queue)
            self._active_ws.discard(ws)
            if not ws.closed:
                await ws.close()

        return ws
