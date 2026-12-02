"""Control-plane HTTP extensions exposing inspector history and local replay."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Awaitable, Callable, Iterable
from typing import cast

import aiohttp
from aiohttp import web

from devdoor.core.config import DevDoorPaths
from devdoor.core.engine import DEVDOOR_BLOCKED_PORTS_KEY, ControlExtender
from devdoor.core.events import MAX_BODY_CAPTURE_BYTES, TrafficEventBus
from devdoor.core.router import Router
from devdoor.inspector.replay import (
    ExchangeNotFoundError,
    ReplayService,
    ReplayValidationError,
    TruncatedBodyError,
    validate_header_pairs,
    validate_replay_target,
)
from devdoor.inspector.store import MAX_STORED_EXCHANGES, InspectorStore
from devdoor.proxy.forwarder import Forwarder


def create_inspector_control_extender(
    store: InspectorStore,
    replay_service: ReplayService,
) -> ControlExtender:
    """Return a callback mounting ``/_control/exchanges*`` and ``/_control/replay/*``."""

    def _extend(app: web.Application) -> None:
        async def list_exchanges(request: web.Request) -> web.Response:
            raw_limit = request.query.get("limit", "100")
            try:
                limit = int(raw_limit)
            except ValueError:
                return web.json_response({"error": "invalid_limit"}, status=400)
            items = await store.list_exchanges(
                limit=limit,
                host=request.query.get("host"),
                source=request.query.get("source"),
                query=request.query.get("q"),
            )
            return web.json_response({"exchanges": [item.to_event_dict() for item in items]})

        async def get_exchange(request: web.Request) -> web.Response:
            exchange_id = request.match_info["exchange_id"]
            item = await store.get_exchange(exchange_id)
            if item is None:
                return web.json_response({"error": "not_found"}, status=404)
            return web.json_response(item.to_event_dict())

        async def replay_exchange(request: web.Request) -> web.Response:
            exchange_id = request.match_info["exchange_id"]
            try:
                raw_bytes = await request.read()
                raw_text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError, LookupError:
                return web.json_response({"error": "invalid_encoding"}, status=400)
            headers_override: tuple[tuple[str, str], ...] | None = None
            body_override: bytes | None = None
            target_port_override: int | None = None
            path_override: str | None = None
            default_blocked: set[int] = set()
            blocked_ports = frozenset(request.app.get(DEVDOOR_BLOCKED_PORTS_KEY, default_blocked))

            if raw_text.strip():
                try:
                    parsed: object = json.loads(raw_text)
                except ValueError:
                    return web.json_response({"error": "invalid_json"}, status=400)
                if not isinstance(parsed, dict):
                    return web.json_response({"error": "expected_json_object"}, status=400)
                data = cast(dict[object, object], parsed)

                raw_headers = data.get("headers")
                if raw_headers is not None:
                    if not isinstance(raw_headers, list):
                        return web.json_response({"error": "invalid_headers"}, status=400)
                    pairs: list[tuple[str, str]] = []
                    for entry in cast(list[object], raw_headers):
                        if not isinstance(entry, (list, tuple)):
                            return web.json_response({"error": "invalid_headers"}, status=400)
                        seq = cast(list[object] | tuple[object, ...], entry)
                        if (
                            len(seq) != 2
                            or not isinstance(seq[0], str)
                            or not isinstance(seq[1], str)
                        ):
                            return web.json_response({"error": "invalid_headers"}, status=400)
                        pairs.append((seq[0], seq[1]))
                    try:
                        headers_override = validate_header_pairs(pairs)
                    except ReplayValidationError as exc:
                        return web.json_response(
                            {"error": "invalid_headers", "message": str(exc)},
                            status=400,
                        )

                has_b64 = data.get("body_b64") is not None
                has_body = data.get("body") is not None
                if has_b64 and has_body:
                    return web.json_response(
                        {"error": "conflicting_body_fields"},
                        status=400,
                    )

                if has_b64:
                    raw_b64 = data["body_b64"]
                    if not isinstance(raw_b64, str):
                        return web.json_response({"error": "invalid_body_b64"}, status=400)
                    try:
                        body_override = base64.b64decode(raw_b64.encode("ascii"), validate=True)
                    except ValueError, binascii.Error:
                        return web.json_response({"error": "invalid_body_b64"}, status=400)
                    if len(body_override) > MAX_BODY_CAPTURE_BYTES:
                        return web.json_response({"error": "body_too_large"}, status=400)
                elif has_body:
                    raw_body = data["body"]
                    if not isinstance(raw_body, str):
                        return web.json_response({"error": "invalid_body"}, status=400)
                    body_override = raw_body.encode("utf-8")
                    if len(body_override) > MAX_BODY_CAPTURE_BYTES:
                        return web.json_response({"error": "body_too_large"}, status=400)

                if "target_port" in data and data["target_port"] is not None:
                    raw_port = data["target_port"]
                    if isinstance(raw_port, bool) or not isinstance(raw_port, int):
                        return web.json_response({"error": "invalid_target_port"}, status=400)
                    try:
                        validate_replay_target(raw_port, "/", blocked_ports=blocked_ports)
                    except ReplayValidationError as exc:
                        return web.json_response(
                            {"error": "invalid_target_port", "message": str(exc)},
                            status=400,
                        )
                    target_port_override = raw_port

                if "path" in data and data["path"] is not None:
                    raw_path = data["path"]
                    if not isinstance(raw_path, str):
                        return web.json_response({"error": "invalid_path"}, status=400)
                    try:
                        _, normalized_path = validate_replay_target(80, raw_path)
                    except ReplayValidationError as exc:
                        return web.json_response(
                            {"error": "invalid_path", "message": str(exc)},
                            status=400,
                        )
                    path_override = normalized_path

            try:
                child = await replay_service.replay(
                    exchange_id,
                    headers_override=headers_override,
                    body_override=body_override,
                    target_port_override=target_port_override,
                    path_override=path_override,
                    blocked_ports=blocked_ports,
                )
            except ExchangeNotFoundError as exc:
                return web.json_response({"error": "not_found", "message": str(exc)}, status=404)
            except ReplayValidationError as exc:
                return web.json_response(
                    {"error": "invalid_target", "message": str(exc)},
                    status=400,
                )
            except TruncatedBodyError as exc:
                return web.json_response(
                    {"error": "body_truncated", "message": str(exc)},
                    status=409,
                )
            except (aiohttp.ClientError, TimeoutError, OSError) as exc:
                return web.json_response(
                    {"error": "upstream_error", "message": str(exc)},
                    status=502,
                )
            return web.json_response(child.to_event_dict())

        async def clear_exchanges(_request: web.Request) -> web.Response:
            deleted = await store.clear_exchanges()
            return web.json_response({"deleted": deleted})

        app.router.add_get("/_control/exchanges", list_exchanges)
        app.router.add_get("/_control/exchanges/{exchange_id}", get_exchange)
        app.router.add_post("/_control/replay/{exchange_id}", replay_exchange)
        app.router.add_delete("/_control/exchanges", clear_exchanges)

    return _extend


def attach_inspector_to_engine(
    paths: DevDoorPaths,
    event_bus: TrafficEventBus,
    router: Router,
    forwarder: Forwarder,
    *,
    blocked_ports: Iterable[int] = (),
    record_secrets: bool | None = None,
    max_exchanges: int = MAX_STORED_EXCHANGES,
) -> tuple[ControlExtender, Callable[[], Awaitable[None]]]:
    """Wire WAL ``InspectorStore`` and ``ReplayService`` into the local proxy daemon."""
    store = InspectorStore(paths=paths, max_exchanges=max_exchanges)
    replay_service = ReplayService(
        store=store,
        forwarder=forwarder,
        event_bus=event_bus,
        router=router,
        blocked_ports=blocked_ports,
        record_secrets=record_secrets,
    )
    base_extender = create_inspector_control_extender(store, replay_service)
    stop_writer_holder: list[Callable[[], Awaitable[None]]] = []

    def _extend_with_lifecycle(app: web.Application) -> None:
        base_extender(app)

        async def _on_startup(_app: web.Application) -> None:
            await store.open()
            stop_writer_holder.append(store.start_bus_writer(event_bus))

        app.on_startup.append(_on_startup)

    async def _cleanup() -> None:
        for stop_writer in stop_writer_holder:
            await stop_writer()
        await store.close()

    return _extend_with_lifecycle, _cleanup
