"""Interactive Textual terminal UI for live request inspection and replay."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import ClassVar, Literal, cast
from urllib.parse import urlsplit

import aiohttp
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Static,
    TabbedContent,
    TabPane,
    TextArea,
)

from devdoor.core.config import (
    DEFAULT_UPSTREAM_HOST,
    ConfigError,
    DevDoorPaths,
    GlobalConfig,
    format_host_port,
    load_global_config,
    resolve_paths,
)
from devdoor.core.engine import control_events_ws_url, is_process_alive, load_daemon_state
from devdoor.core.events import CapturedExchange, TrafficEventBus, redact_headers
from devdoor.core.router import Router, normalize_host
from devdoor.inspector.curl import build_curl_command, format_exchange_url
from devdoor.inspector.replay import (
    ExchangeNotFoundError,
    ReplayService,
    ReplayValidationError,
    TruncatedBodyError,
)
from devdoor.inspector.store import InspectorStore
from devdoor.proxy.forwarder import Forwarder


@dataclass(slots=True)
class ShareTunnelStatus:
    """Mutable tunnel status displayed in ``devdoor share --tui`` header banner."""

    url: str = "connecting..."
    target: str = ""
    status: str = "connecting"


def _format_body_preview(raw: bytes) -> str:
    if not raw:
        return "(empty body)"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return f"<binary {len(raw)} bytes>"
    stripped = text.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed: object = json.loads(stripped)
            return json.dumps(parsed, indent=2)
        except ValueError:
            pass
    return text


def format_exchange_detail(
    exchange: CapturedExchange,
    *,
    side: Literal["request", "response"],
    reveal_secrets: bool,
    https_port: int = 443,
    upstream_host: str = DEFAULT_UPSTREAM_HOST,
) -> str:
    """Format request or response headers + body preview for Textual detail pane."""
    lines: list[str] = []
    if side == "request":
        lines.append(f"{exchange.method} {format_exchange_url(exchange, https_port=https_port)}")
        lines.append(
            f"Target: {format_host_port(upstream_host, exchange.target_port)} "
            f"(source={exchange.source})"
        )
        headers = redact_headers(exchange.req_headers, include_secrets=reveal_secrets)
        truncated = exchange.req_body_truncated
        body = exchange.req_body_preview
    else:
        lines.append(f"HTTP {exchange.status} ({exchange.duration_ms:.1f}ms)")
        headers = redact_headers(exchange.resp_headers, include_secrets=reveal_secrets)
        truncated = exchange.resp_body_truncated
        body = exchange.resp_body_preview

    if exchange.replayed_from_id:
        lines.append(f"Replayed from: {exchange.replayed_from_id}")
    lines.append("")
    lines.append("--- Headers ---")
    if headers:
        for name, value in headers:
            lines.append(f"{name}: {value}")
    else:
        lines.append("(none)")

    lines.append("")
    badge = " [TRUNCATED AT 1 MiB]" if truncated else ""
    lines.append(f"--- Body{badge} ---")
    lines.append(_format_body_preview(body))
    return "\n".join(lines)


def matches_exchange_filter(
    exchange: CapturedExchange,
    query: str,
    *,
    domain_filter: str | None = None,
) -> bool:
    """Return whether ``exchange`` satisfies optional domain scope and text filter."""
    if domain_filter and normalize_host(exchange.host) != domain_filter:
        return False
    needle = query.strip().lower()
    if not needle:
        return True
    haystack = " ".join(
        (
            exchange.path.lower(),
            exchange.method.lower(),
            exchange.host.lower(),
            exchange.source.lower(),
            str(exchange.status),
        )
    )
    return needle in haystack


class EditReplayModal(ModalScreen[tuple[tuple[tuple[str, str], ...], bytes] | None]):
    """Modal editor allowing header/body edits prior to local replay."""

    DEFAULT_CSS = """
    EditReplayModal {
        align: center middle;
    }
    #edit-modal-box {
        width: 80;
        height: 30;
        border: round $accent;
        background: $surface;
        padding: 1 2;
    }
    #edit-headers, #edit-body {
        height: 1fr;
        margin-bottom: 1;
    }
    """

    def __init__(self, exchange: CapturedExchange) -> None:
        super().__init__()
        self._exchange = exchange

    def compose(self) -> ComposeResult:
        headers_text = "\n".join(f"{k}: {v}" for k, v in self._exchange.req_headers)
        try:
            body_text = self._exchange.req_body_preview.decode("utf-8")
        except UnicodeDecodeError:
            body_text = ""

        with Vertical(id="edit-modal-box"):
            yield Static(
                f"Edit & Replay {self._exchange.method} {self._exchange.path}",
                markup=False,
            )
            yield Static("Headers (Name: Value per line):", markup=False)
            yield TextArea(headers_text, id="edit-headers")
            yield Static("Body:", markup=False)
            yield TextArea(body_text, id="edit-body")
            with Horizontal():
                yield Button("Send Replay", variant="primary", id="btn-send")
                yield Button("Cancel", id="btn-cancel")

    @on(Button.Pressed, "#btn-cancel")
    def _cancel(self) -> None:
        self.dismiss(None)

    @on(Button.Pressed, "#btn-send")
    def _submit(self) -> None:
        raw_headers = self.query_one("#edit-headers", TextArea).text
        raw_body = self.query_one("#edit-body", TextArea).text
        parsed_headers: list[tuple[str, str]] = []
        for line in raw_headers.splitlines():
            if ":" not in line:
                continue
            name, _, val = line.partition(":")
            if name.strip():
                parsed_headers.append((name.strip(), val.strip()))
        self.dismiss((tuple(parsed_headers), raw_body.encode("utf-8")))


class ConfirmClearModal(ModalScreen[bool]):
    """Confirmation dialog before clearing captured traffic history."""

    DEFAULT_CSS = """
    ConfirmClearModal {
        align: center middle;
    }
    #confirm-box {
        width: 54;
        height: 9;
        border: round $warning;
        background: $surface;
        padding: 1 2;
    }
    """

    def compose(self) -> ComposeResult:
        with Vertical(id="confirm-box"):
            yield Static("Clear all captured exchanges from inspector.db?", markup=False)
            with Horizontal():
                yield Button("Clear History", variant="error", id="btn-confirm-clear")
                yield Button("Cancel", id="btn-cancel-clear")

    @on(Button.Pressed, "#btn-cancel-clear")
    def _cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed, "#btn-confirm-clear")
    def _confirm(self) -> None:
        self.dismiss(True)


class InspectorApp(App[None]):
    """Split-pane Textual TUI displaying live HTTP traffic, headers/bodies, cURL, and replay."""

    TITLE = "DevDoor Inspector"

    CSS = """
    Screen {
        layout: vertical;
    }
    #tunnel-banner {
        height: 1;
        background: $boost;
        color: $text;
        padding: 0 1;
    }
    #main-split {
        height: 1fr;
    }
    #list-pane {
        width: 1fr;
        border-right: solid $primary-darken-2;
    }
    #detail-pane {
        width: 2fr;
        padding: 0 1;
    }
    #filter-input {
        margin: 0 0 1 0;
    }
    #exchange-table {
        height: 1fr;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("/", "focus_filter", "Filter"),
        Binding("r", "replay_selected", "Replay"),
        Binding("e", "edit_replay", "Edit"),
        Binding("c", "copy_curl", "cURL"),
        Binding("s", "toggle_secrets", "Secrets"),
        Binding("x", "clear_history", "Clear"),
        Binding("q", "quit", "Quit"),
        Binding("escape", "focus_table", "Table", show=False),
    ]

    def __init__(
        self,
        *,
        store: InspectorStore,
        event_bus: TrafficEventBus | None = None,
        replay_service: ReplayService | None = None,
        paths: DevDoorPaths | None = None,
        domain_filter: str | None = None,
        limit: int = 200,
        tunnel_status: ShareTunnelStatus | None = None,
        https_port: int = 443,
        default_upstream_host: str = DEFAULT_UPSTREAM_HOST,
        router: Router | None = None,
    ) -> None:
        super().__init__()
        self._store = store
        self._event_bus = event_bus
        self._replay_service = replay_service
        self._paths = paths or resolve_paths()
        self._domain_filter = normalize_host(domain_filter) if domain_filter else None
        self._limit = limit
        self._tunnel_status = tunnel_status
        self._https_port = https_port
        self._default_upstream_host = default_upstream_host
        self._router = router

        self._all_exchanges: list[CapturedExchange] = []
        self._visible_exchanges: list[CapturedExchange] = []
        self._selected_id: str | None = None
        self._filter_query = ""
        self._reveal_secrets = False
        self._bus_queue: asyncio.Queue[CapturedExchange] | None = None

    @property
    def all_exchanges(self) -> tuple[CapturedExchange, ...]:
        return tuple(self._all_exchanges)

    @property
    def visible_exchanges(self) -> tuple[CapturedExchange, ...]:
        return tuple(self._visible_exchanges)

    def compose(self) -> ComposeResult:
        yield Header()
        if self._tunnel_status is not None:
            yield Static(self._format_banner_text(), id="tunnel-banner", markup=False)
        with Horizontal(id="main-split"):
            with Vertical(id="list-pane"):
                yield Input(
                    placeholder="Filter path, method, host, status (/ to focus)...",
                    id="filter-input",
                )
                yield DataTable(id="exchange-table", cursor_type="row")
            with Vertical(id="detail-pane"), TabbedContent(id="detail-tabs"):
                with TabPane("Request", id="tab-request"):
                    yield Static("Select a request to inspect.", id="req-view", markup=False)
                with TabPane("Response", id="tab-response"):
                    yield Static("Select a request to inspect.", id="resp-view", markup=False)
                with TabPane("cURL", id="tab-curl"):
                    yield Static("Select a request to export cURL.", id="curl-view", markup=False)
        yield Footer()

    def _format_banner_text(self) -> str:
        if self._tunnel_status is None:
            return ""
        target_part = f" -> {self._tunnel_status.target}" if self._tunnel_status.target else ""
        return f"Tunnel [{self._tunnel_status.status}] {self._tunnel_status.url}{target_part}"

    def refresh_tunnel_banner(self) -> None:
        """Refresh the top share-tunnel status banner safely from async callbacks."""
        if self._tunnel_status is None:
            return
        with contextlib.suppress(LookupError):
            self.query_one("#tunnel-banner", Static).update(self._format_banner_text())

    def _exchange_table(self) -> DataTable[str]:
        return cast(DataTable[str], self.query_one("#exchange-table", DataTable))

    async def on_mount(self) -> None:
        table = self._exchange_table()
        table.add_columns("TIME", "SRC", "METHOD", "PATH", "STATUS", "LATENCY")
        table.focus()
        await self._load_initial_history()
        self._listen_for_events()

    async def on_unmount(self) -> None:
        if self._event_bus is not None and self._bus_queue is not None:
            self._event_bus.unsubscribe(self._bus_queue)
            self._bus_queue = None

    async def _load_initial_history(self) -> None:
        rows = await self._store.list_exchanges(
            limit=self._limit,
            host=self._domain_filter,
        )
        self._all_exchanges = rows
        self._rebuild_table()

    def _selected_exchange(self) -> CapturedExchange | None:
        if self._selected_id is not None:
            for item in self._visible_exchanges:
                if item.id == self._selected_id:
                    return item
        return self._visible_exchanges[0] if self._visible_exchanges else None

    def _rebuild_table(self) -> None:
        table = self._exchange_table()
        prev_id = self._selected_id
        self._visible_exchanges = [
            item
            for item in self._all_exchanges
            if matches_exchange_filter(
                item,
                self._filter_query,
                domain_filter=self._domain_filter,
            )
        ]

        table.clear()
        for item in self._visible_exchanges:
            stamp = datetime.fromtimestamp(item.created_at_ms / 1000.0).strftime("%H:%M:%S")
            table.add_row(
                stamp,
                item.source,
                item.method,
                item.path,
                str(item.status),
                f"{item.duration_ms:.0f}ms",
                key=item.id,
            )

        if self._visible_exchanges:
            target_idx = 0
            if prev_id is not None:
                for idx, item in enumerate(self._visible_exchanges):
                    if item.id == prev_id:
                        target_idx = idx
                        break
            self._selected_id = self._visible_exchanges[target_idx].id
            table.move_cursor(row=target_idx)
        else:
            self._selected_id = None
        self._render_detail_panes()

    def _render_detail_panes(self) -> None:
        selected = self._selected_exchange()
        req_widget = self.query_one("#req-view", Static)
        resp_widget = self.query_one("#resp-view", Static)
        curl_widget = self.query_one("#curl-view", Static)
        if selected is None:
            req_widget.update("No matching requests captured.")
            resp_widget.update("No matching requests captured.")
            curl_widget.update("")
            return
        upstream_host = self._default_upstream_host
        if self._router is not None:
            match = self._router.match(selected.host, selected.path)
            if match is not None:
                upstream_host = match.upstream_host
        req_widget.update(
            format_exchange_detail(
                selected,
                side="request",
                reveal_secrets=self._reveal_secrets,
                https_port=self._https_port,
                upstream_host=upstream_host,
            )
        )
        resp_widget.update(
            format_exchange_detail(
                selected,
                side="response",
                reveal_secrets=self._reveal_secrets,
                https_port=self._https_port,
                upstream_host=upstream_host,
            )
        )
        curl_widget.update(
            build_curl_command(
                selected,
                https_port=self._https_port,
                reveal_secrets=self._reveal_secrets,
            )
        )

    def _ingest_live_exchange(self, exchange: CapturedExchange) -> None:
        self._all_exchanges = [
            exchange,
            *(item for item in self._all_exchanges if item.id != exchange.id),
        ][: self._limit]
        self._rebuild_table()

    @work(exclusive=True)
    async def _listen_for_events(self) -> None:
        if self._event_bus is not None:
            queue = self._event_bus.subscribe()
            self._bus_queue = queue
            try:
                while True:
                    exchange = await queue.get()
                    self._ingest_live_exchange(exchange)
            except asyncio.CancelledError:
                return
            finally:
                self._event_bus.unsubscribe(queue)
                if self._bus_queue is queue:
                    self._bus_queue = None

        state = load_daemon_state(self._paths)
        if state is None or not is_process_alive(state.pid):
            return
        ws_url = control_events_ws_url(state.control_url)
        with contextlib.suppress(
            aiohttp.ClientError, TimeoutError, OSError, asyncio.CancelledError
        ):
            async with (
                aiohttp.ClientSession() as session,
                session.ws_connect(
                    ws_url,
                    headers={"Authorization": f"Bearer {state.token}"},
                ) as ws,
            ):
                async for msg in ws:
                    if msg.type == aiohttp.WSMsgType.TEXT:
                        raw: object = json.loads(msg.data)
                        if isinstance(raw, dict):
                            mapping = {
                                str(k): v for k, v in cast(dict[object, object], raw).items()
                            }
                            self._ingest_live_exchange(CapturedExchange.from_event_dict(mapping))

    @on(DataTable.RowHighlighted, "#exchange-table")
    def _on_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key.value is not None:
            self._selected_id = str(event.row_key.value)
            self._render_detail_panes()

    @on(Input.Changed, "#filter-input")
    def _on_filter_changed(self, event: Input.Changed) -> None:
        self._filter_query = event.value
        self._rebuild_table()

    def action_focus_filter(self) -> None:
        self.query_one("#filter-input", Input).focus()

    def action_focus_table(self) -> None:
        self.query_one("#exchange-table", DataTable).focus()

    def action_toggle_secrets(self) -> None:
        self._reveal_secrets = not self._reveal_secrets
        self._render_detail_panes()

    def action_copy_curl(self) -> None:
        selected = self._selected_exchange()
        if selected is None:
            self.notify("No exchange selected.", severity="warning")
            return
        cmd = build_curl_command(
            selected,
            https_port=self._https_port,
            reveal_secrets=self._reveal_secrets,
        )
        self.copy_to_clipboard(cmd)
        self.notify("Copied cURL command.")

    def action_replay_selected(self) -> None:
        selected = self._selected_exchange()
        if selected is None:
            return
        self._dispatch_replay(selected.id, headers_override=None, body_override=None)

    def action_edit_replay(self) -> None:
        selected = self._selected_exchange()
        if selected is None:
            return

        def _after_edit(
            result: tuple[tuple[tuple[str, str], ...], bytes] | None,
        ) -> None:
            if result is None:
                return
            headers_override, body_override = result
            self._dispatch_replay(
                selected.id,
                headers_override=headers_override,
                body_override=body_override,
            )

        self.push_screen(EditReplayModal(selected), _after_edit)

    def action_clear_history(self) -> None:
        def _after_confirm(confirmed: bool | None) -> None:
            if confirmed:
                self._clear_all()

        self.push_screen(ConfirmClearModal(), _after_confirm)

    @work(exclusive=True)
    async def _clear_all(self) -> None:
        await self._store.clear_exchanges()
        self._all_exchanges = []
        self._rebuild_table()

    @work(exclusive=False)
    async def _dispatch_replay(
        self,
        exchange_id: str,
        *,
        headers_override: tuple[tuple[str, str], ...] | None,
        body_override: bytes | None,
    ) -> None:
        if self._replay_service is not None:
            try:
                child = await self._replay_service.replay(
                    exchange_id,
                    headers_override=headers_override,
                    body_override=body_override,
                )
            except (TruncatedBodyError, ReplayValidationError) as exc:
                self.notify(str(exc), severity="warning")
                return
            except (ExchangeNotFoundError, aiohttp.ClientError, TimeoutError, OSError) as exc:
                self.notify(f"Replay failed: {exc}", severity="error")
                return
            self._ingest_live_exchange(child)
            self.notify(f"Replayed -> {child.status}")
            return

        state = load_daemon_state(self._paths)
        if state is None or not is_process_alive(state.pid):
            self.notify("Daemon not running; cannot replay via control API.", severity="error")
            return

        payload: dict[str, object] = {}
        if headers_override is not None:
            payload["headers"] = [[k, v] for k, v in headers_override]
        if body_override is not None:
            try:
                payload["body"] = body_override.decode("utf-8")
            except UnicodeDecodeError:
                payload["body_b64"] = base64.b64encode(body_override).decode("ascii")

        try:
            async with (
                aiohttp.ClientSession() as session,
                session.post(
                    f"{state.control_url}/_control/replay/{exchange_id}",
                    headers={"Authorization": f"Bearer {state.token}"},
                    json=payload or None,
                ) as resp,
            ):
                data: object = await resp.json()
                if resp.status >= 400:
                    msg = (
                        str(cast(dict[object, object], data).get("message", f"HTTP {resp.status}"))
                        if isinstance(data, dict)
                        else f"HTTP {resp.status}"
                    )
                    self.notify(msg, severity="warning")
                    return
                if isinstance(data, dict):
                    mapping = {str(k): v for k, v in cast(dict[object, object], data).items()}
                    child = CapturedExchange.from_event_dict(mapping)
                    self._ingest_live_exchange(child)
                    self.notify(f"Replayed -> {child.status}")
        except (aiohttp.ClientError, TimeoutError, OSError) as exc:
            self.notify(f"Replay error: {exc}", severity="error")


def _resolve_blocked_ports(
    paths: DevDoorPaths, *, config: GlobalConfig | None = None
) -> tuple[int, ...]:
    ports: list[int] = []
    cfg = config
    if cfg is None:
        try:
            cfg = load_global_config(paths)
        except ConfigError:
            cfg = GlobalConfig()
    ports.extend((cfg.http_port, cfg.https_port))
    state = load_daemon_state(paths)
    if state is not None and is_process_alive(state.pid):
        try:
            parsed_port = urlsplit(state.control_url).port
        except ValueError:
            parsed_port = None
        if parsed_port is not None:
            ports.append(parsed_port)
    return tuple(ports)


async def run_inspect_tui(
    *,
    domain: str | None = None,
    limit: int = 200,
    paths: DevDoorPaths | None = None,
) -> None:
    """Launch standalone ``devdoor inspect`` TUI backed by WAL SQLite and loopback daemon."""
    resolved = paths or resolve_paths()
    cfg = load_global_config(resolved)
    extra_tlds = (cfg.default_tld,) if cfg.default_tld else ()
    bus = TrafficEventBus()
    forwarder = Forwarder(
        bus,
        record_secrets=cfg.record_secrets,
        connect_timeout=cfg.connect_timeout_seconds,
        cors_allowed_origins=tuple(cfg.cors_allowed_origins),
        extra_local_tlds=extra_tlds,
    )
    router = Router.from_global(cfg)
    blocked_ports = _resolve_blocked_ports(resolved, config=cfg)
    async with InspectorStore(paths=resolved, max_exchanges=cfg.inspector_max_exchanges) as store:
        replay = ReplayService(
            store=store,
            forwarder=forwarder,
            event_bus=bus,
            router=router,
            blocked_ports=blocked_ports,
            record_secrets=cfg.record_secrets,
        )
        tui = InspectorApp(
            store=store,
            event_bus=None,
            replay_service=replay,
            paths=resolved,
            domain_filter=domain,
            limit=limit,
            https_port=cfg.https_port,
            default_upstream_host=cfg.upstream_host,
            router=router,
        )
        try:
            await tui.run_async()
        finally:
            await forwarder.close()


async def run_share_tui(
    event_bus: TrafficEventBus,
    stop_callback: Callable[[], None],
    *,
    router: Router | None = None,
    forwarder: Forwarder | None = None,
    paths: DevDoorPaths | None = None,
    tunnel_status: ShareTunnelStatus | None = None,
    on_app_ready: Callable[[InspectorApp], None] | None = None,
) -> None:
    """Run ``InspectorApp`` live alongside ``devdoor share --tui``."""
    resolved = paths or resolve_paths()
    cfg = load_global_config(resolved)
    extra_tlds = (cfg.default_tld,) if cfg.default_tld else ()
    owned_forwarder = forwarder is None
    active_forwarder = forwarder or Forwarder(
        event_bus,
        record_secrets=cfg.record_secrets,
        connect_timeout=cfg.connect_timeout_seconds,
        cors_allowed_origins=tuple(cfg.cors_allowed_origins),
        extra_local_tlds=extra_tlds,
    )
    blocked_ports = _resolve_blocked_ports(resolved, config=cfg)
    async with InspectorStore(paths=resolved, max_exchanges=cfg.inspector_max_exchanges) as store:
        stop_writer = store.start_bus_writer(event_bus)
        replay = ReplayService(
            store=store,
            forwarder=active_forwarder,
            event_bus=event_bus,
            router=router,
            blocked_ports=blocked_ports,
            record_secrets=active_forwarder.record_secrets,
        )
        tui = InspectorApp(
            store=store,
            event_bus=event_bus,
            replay_service=replay,
            paths=resolved,
            tunnel_status=tunnel_status or ShareTunnelStatus(),
            https_port=cfg.https_port,
            default_upstream_host=cfg.upstream_host,
            router=router,
        )
        if on_app_ready is not None:
            on_app_ready(tui)
        try:
            await tui.run_async()
        finally:
            await stop_writer()
            if owned_forwarder:
                await active_forwarder.close()
            stop_callback()
