"""Control-plane HTTP extensions exposing inspector history and local replay."""

from __future__ import annotations

import base64
import json
from collections.abc import Awaitable, Callable
from typing import cast

from aiohttp import web

from devdoor.core.config import DevDoorPaths
from devdoor.core.engine import ControlExtender
from devdoor.core.events import TrafficEventBus
from devdoor.core.router import Router
from devdoor.inspector.replay import (
    ExchangeNotFoundError,
    ReplayService,
    TruncatedBodyError,
)
from devdoor.inspector.store import InspectorStore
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
            raw_text = await request.text()
            headers_override: tuple[tuple[str, str], ...] | None = None
            body_override: bytes | None = None
            target_port_override: int | None = None

            if raw_text.strip():
                try:
                    parsed: object = json.loads(raw_text)
                except ValueError:
                    return web.json_response({"error": "invalid_json"}, status=400)
                if not isinstance(parsed, dict):
                    return web.json_response({"error": "expected_json_object"}, status=400)
                data = cast(dict[object, object], parsed)

                raw_headers = data.get("headers")
                if isinstance(raw_headers, list):
                    pairs: list[tuple[str, str]] = []
                    for entry in cast(list[object], raw_headers):
                        if isinstance(entry, (list, tuple)):
                            seq = cast(list[object] | tuple[object, ...], entry)
                            if len(seq) == 2:
                                pairs.append((str(seq[0]), str(seq[1])))
                    headers_override = tuple(pairs)

                if isinstance(data.get("body_b64"), str):
                    body_override = base64.b64decode(cast(str, data["body_b64"]).encode("ascii"))
                elif isinstance(data.get("body"), str):
                    body_override = cast(str, data["body"]).encode("utf-8")

                raw_port = data.get("target_port")
                if isinstance(raw_port, int) and not isinstance(raw_port, bool):
                    target_port_override = raw_port

            try:
                child = await replay_service.replay(
                    exchange_id,
                    headers_override=headers_override,
                    body_override=body_override,
                    target_port_override=target_port_override,
                )
            except ExchangeNotFoundError as exc:
                return web.json_response({"error": "not_found", "message": str(exc)}, status=404)
            except TruncatedBodyError as exc:
                return web.json_response(
                    {"error": "body_truncated", "message": str(exc)},
                    status=409,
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
) -> tuple[ControlExtender, Callable[[], Awaitable[None]]]:
    """Wire WAL ``InspectorStore`` and ``ReplayService`` into the local proxy daemon."""
    store = InspectorStore(paths=paths)
    replay_service = ReplayService(
        store=store,
        forwarder=forwarder,
        event_bus=event_bus,
        router=router,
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
