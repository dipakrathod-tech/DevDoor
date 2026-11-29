"""Deterministic local replay service for captured inspector exchanges."""

from __future__ import annotations

import time
from collections.abc import Sequence

from devdoor.core.events import BodyTapBuffer, CapturedExchange, TrafficEventBus
from devdoor.core.router import Router
from devdoor.inspector.store import InspectorStore
from devdoor.proxy.forwarder import Forwarder, build_upstream_headers


class ExchangeNotFoundError(LookupError):
    """Raised when the requested exchange ID does not exist in ``InspectorStore``."""


class TruncatedBodyError(ValueError):
    """Raised when attempting to replay a truncated request body without an override."""


class ReplayService:
    """Re-dispatches captured requests against local upstream services via ``Forwarder``."""

    def __init__(
        self,
        *,
        store: InspectorStore,
        forwarder: Forwarder,
        event_bus: TrafficEventBus,
        router: Router | None = None,
    ) -> None:
        self._store = store
        self._forwarder = forwarder
        self._event_bus = event_bus
        self._router = router

    async def replay(
        self,
        exchange_id: str,
        *,
        headers_override: Sequence[tuple[str, str]] | None = None,
        body_override: bytes | None = None,
        target_port_override: int | None = None,
    ) -> CapturedExchange:
        """Replay ``exchange_id`` locally and persist + emit the resulting child exchange."""
        original = await self._store.get_exchange(exchange_id)
        if original is None:
            raise ExchangeNotFoundError(f"Captured exchange {exchange_id!r} was not found.")

        if original.req_body_truncated and body_override is None:
            raise TruncatedBodyError(
                "Original request body exceeded 1 MiB and was truncated; "
                "provide an explicit body override before replaying."
            )

        target_port = target_port_override or original.target_port
        target_path = original.path or "/"
        if target_port_override is None and self._router is not None:
            match = self._router.match(original.host, target_path)
            if match is not None:
                target_port = match.port
                target_path = match.target_path

        raw_headers = tuple(
            headers_override if headers_override is not None else original.req_headers
        )
        body_bytes = body_override if body_override is not None else original.req_body_preview
        send_body = body_bytes if body_bytes else None

        upstream_headers = build_upstream_headers(
            raw_headers,
            client_ip="127.0.0.1",
            proto="http",
            original_host=original.host,
            host_override=None,
            drop_content_length=True,
        )
        if send_body is not None:
            upstream_headers["Content-Length"] = str(len(send_body))

        req_tap = BodyTapBuffer()
        if send_body is not None:
            req_tap.write(send_body)
        resp_tap = BodyTapBuffer()
        started = time.perf_counter()

        url = f"http://127.0.0.1:{target_port}{target_path}"
        async with self._forwarder.get_session().request(
            original.method,
            url,
            headers=upstream_headers,
            data=send_body,
            allow_redirects=False,
        ) as resp:
            resp_headers = tuple(resp.headers.items())
            async for chunk in resp.content.iter_any():
                if chunk:
                    resp_tap.write(chunk)
            status = resp.status

        req_preview, req_truncated = req_tap.snapshot()
        resp_preview, resp_truncated = resp_tap.snapshot()
        child = self._event_bus.emit_exchange(
            source="local",
            host=original.host,
            method=original.method,
            path=original.path,
            target_port=target_port,
            status=status,
            duration_ms=(time.perf_counter() - started) * 1000.0,
            req_headers=tuple(upstream_headers.items()),
            resp_headers=resp_headers,
            req_body_preview=req_preview,
            resp_body_preview=resp_preview,
            req_body_truncated=req_truncated,
            resp_body_truncated=resp_truncated,
            log_mode=original.log_mode,
            replayed_from_id=original.id,
        )
        await self._store.save_exchange(child)
        return child
