"""Streaming HTTP and bidirectional WebSocket upstream forwarder."""

from __future__ import annotations

import asyncio
import html
import json
import time
from collections.abc import AsyncIterator, Iterable
from contextlib import suppress

import aiohttp
from aiohttp import web
from multidict import CIMultiDict

from devdoor.core.events import BodyTapBuffer, TrafficEventBus, TrafficSource
from devdoor.core.router import RouteMatch

HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)

_WS_HANDSHAKE_HEADERS: frozenset[str] = frozenset(
    {
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-protocol",
    }
)

DEFAULT_CONNECT_TIMEOUT_S = 5.0
_DEFAULT_CORS_ALLOW_HEADERS = "Accept, Authorization, Content-Type, X-Requested-With"


def _connection_tokens(headers: Iterable[tuple[str, str]]) -> set[str]:
    tokens: set[str] = set()
    for name, value in headers:
        if name.lower() == "connection":
            for item in value.split(","):
                token = item.strip().lower()
                if token:
                    tokens.add(token)
    return tokens


def build_upstream_headers(
    raw_headers: Iterable[tuple[str, str]],
    *,
    client_ip: str | None,
    proto: str,
    original_host: str,
    host_override: str | None = None,
    drop_content_length: bool = False,
    for_websocket: bool = False,
) -> CIMultiDict[str]:
    """Filter hop-by-hop headers and set proxy forwarding metadata."""
    header_list = list(raw_headers)
    blocked = set(HOP_BY_HOP_HEADERS) | _connection_tokens(header_list)
    if for_websocket:
        blocked |= _WS_HANDSHAKE_HEADERS

    out: CIMultiDict[str] = CIMultiDict()
    prior_forwarded_for: list[str] = []

    for name, value in header_list:
        lower = name.lower()
        if lower in blocked:
            continue
        if drop_content_length and lower == "content-length":
            continue
        if lower == "host":
            continue
        if lower == "x-forwarded-for":
            prior_forwarded_for.append(value)
            continue
        out.add(name, value)

    out["Host"] = host_override if host_override is not None else original_host
    forwarded_for_parts = [*prior_forwarded_for]
    if client_ip:
        forwarded_for_parts.append(client_ip)
    if forwarded_for_parts:
        out["X-Forwarded-For"] = ", ".join(forwarded_for_parts)
    out["X-Forwarded-Proto"] = proto
    out["X-Forwarded-Host"] = original_host
    return out


def build_downstream_headers(
    raw_headers: Iterable[tuple[str, str]],
    *,
    cors_enabled: bool,
    request_origin: str | None,
    request_headers: str | None = None,
) -> CIMultiDict[str]:
    """Filter hop-by-hop response headers and optionally apply dev CORS headers."""
    header_list = list(raw_headers)
    blocked = set(HOP_BY_HOP_HEADERS) | _connection_tokens(header_list)
    apply_cors = cors_enabled and bool(request_origin)

    out: CIMultiDict[str] = CIMultiDict()
    for name, value in header_list:
        lower = name.lower()
        if lower in blocked:
            continue
        if apply_cors and lower.startswith("access-control-"):
            continue
        out.add(name, value)

    if apply_cors and request_origin is not None:
        out["Access-Control-Allow-Origin"] = request_origin
        out["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD"
        out["Access-Control-Allow-Headers"] = request_headers or _DEFAULT_CORS_ALLOW_HEADERS
        out["Access-Control-Allow-Credentials"] = "true"
        out["Access-Control-Max-Age"] = "86400"
        out["Vary"] = "Origin"
    return out


def _upstream_down_response(request: web.Request, target_port: int) -> web.Response:
    headers = {"X-DevDoor-Error": "upstream-down"}
    accept = request.headers.get("Accept", "")
    if "application/json" in accept:
        payload = json.dumps(
            {
                "error": "upstream-down",
                "message": f"Upstream service on 127.0.0.1:{target_port} is unreachable.",
            }
        )
        return web.Response(
            status=502,
            text=payload,
            content_type="application/json",
            headers=headers,
        )
    escaped_host = html.escape(request.host)
    body = (
        "<!doctype html><html><body>"
        f"<h1>502 Bad Gateway</h1><p>No upstream service responded on "
        f"<code>127.0.0.1:{target_port}</code> for <code>{escaped_host}</code>.</p>"
        "</body></html>"
    )
    return web.Response(
        status=502,
        text=body,
        content_type="text/html",
        headers=headers,
    )


async def wait_for_upstream(
    port: int,
    timeout: float = 10.0,
    *,
    host: str = "127.0.0.1",
    poll_interval: float = 0.05,
) -> None:
    """Wait until ``host:port`` accepts TCP connections or raise ``TimeoutError``."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=min(1.0, max(0.05, deadline - time.monotonic())),
            )
            writer.close()
            with suppress(OSError):
                await writer.wait_closed()
            return
        except (OSError, TimeoutError) as exc:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Upstream {host}:{port} did not become ready within {timeout:.2f}s"
                ) from exc
            await asyncio.sleep(min(poll_interval, remaining))


async def _stream_request_body(
    request: web.Request,
    tap: BodyTapBuffer,
) -> AsyncIterator[bytes]:
    async for chunk in request.content.iter_chunked(65_536):
        if chunk:
            tap.write(chunk)
            yield chunk


async def _pump_ws(
    src: web.WebSocketResponse | aiohttp.ClientWebSocketResponse,
    dst: web.WebSocketResponse | aiohttp.ClientWebSocketResponse,
) -> None:
    async for msg in src:
        if msg.type == aiohttp.WSMsgType.TEXT:
            await dst.send_str(msg.data)
        elif msg.type == aiohttp.WSMsgType.BINARY:
            await dst.send_bytes(msg.data)
        elif msg.type == aiohttp.WSMsgType.CLOSE:
            await dst.close(code=msg.data or aiohttp.WSCloseCode.OK)
            return
    if not dst.closed:
        await dst.close()


class Forwarder:
    """Streaming HTTP and WebSocket forwarder targeting ``127.0.0.1:<port>``."""

    def __init__(
        self,
        event_bus: TrafficEventBus,
        *,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_S,
    ) -> None:
        self._event_bus = event_bus
        self._connect_timeout = connect_timeout
        self._session: aiohttp.ClientSession | None = None

    def get_session(self) -> aiohttp.ClientSession:
        """Lazily create and return the shared streaming ``aiohttp.ClientSession``."""
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(
                total=None,
                connect=self._connect_timeout,
                sock_connect=self._connect_timeout,
                sock_read=None,
            )
            connector = aiohttp.TCPConnector(
                limit=256,
                limit_per_host=128,
                keepalive_timeout=300.0,
            )
            self._session = aiohttp.ClientSession(
                connector=connector,
                auto_decompress=False,
                cookie_jar=aiohttp.DummyCookieJar(),
                timeout=timeout,
            )
        return self._session

    async def close(self) -> None:
        """Close the shared upstream HTTP client session."""
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    async def handle_request(
        self,
        request: web.Request,
        match: RouteMatch,
        *,
        source: TrafficSource = "local",
        host_override: str | None = None,
    ) -> web.StreamResponse:
        """Forward an incoming HTTP or WebSocket request using ``match``."""
        if request.headers.get("Upgrade", "").lower() == "websocket":
            return await self._handle_websocket(
                request,
                match,
                source=source,
                host_override=host_override,
            )

        started = time.perf_counter()
        req_tap = BodyTapBuffer()
        resp_tap = BodyTapBuffer()
        original_host = request.host or match.domain
        origin = request.headers.get("Origin")

        if request.method.upper() == "OPTIONS" and match.cors and origin:
            cors_headers = build_downstream_headers(
                (),
                cors_enabled=True,
                request_origin=origin,
                request_headers=request.headers.get("Access-Control-Request-Headers"),
            )
            resp = web.Response(status=204, headers=cors_headers)
            self._emit(
                request=request,
                match=match,
                source=source,
                status=204,
                started=started,
                resp_headers=tuple(resp.headers.items()),
                req_tap=req_tap,
                resp_tap=resp_tap,
            )
            return resp

        has_body = request.can_read_body
        upstream_headers = build_upstream_headers(
            request.headers.items(),
            client_ip=request.remote,
            proto=request.scheme or "http",
            original_host=original_host,
            host_override=host_override,
            drop_content_length=has_body,
        )
        upstream_url = f"http://127.0.0.1:{match.port}{match.target_path}"
        request_data = _stream_request_body(request, req_tap) if has_body else None

        try:
            async with self.get_session().request(
                request.method,
                upstream_url,
                headers=upstream_headers,
                data=request_data,
                allow_redirects=False,
            ) as upstream_resp:
                downstream_headers = build_downstream_headers(
                    upstream_resp.headers.items(),
                    cors_enabled=match.cors,
                    request_origin=origin,
                    request_headers=request.headers.get("Access-Control-Request-Headers"),
                )
                stream_resp = web.StreamResponse(
                    status=upstream_resp.status,
                    reason=upstream_resp.reason,
                    headers=downstream_headers,
                )
                await stream_resp.prepare(request)
                async for chunk in upstream_resp.content.iter_any():
                    if chunk:
                        resp_tap.write(chunk)
                        await stream_resp.write(chunk)
                await stream_resp.write_eof()

                self._emit(
                    request=request,
                    match=match,
                    source=source,
                    status=upstream_resp.status,
                    started=started,
                    resp_headers=tuple(stream_resp.headers.items()),
                    req_tap=req_tap,
                    resp_tap=resp_tap,
                )
                return stream_resp
        except aiohttp.ClientError, TimeoutError, OSError:
            err_resp = _upstream_down_response(request, match.port)
            self._emit(
                request=request,
                match=match,
                source=source,
                status=502,
                started=started,
                resp_headers=tuple(err_resp.headers.items()),
                req_tap=req_tap,
                resp_tap=resp_tap,
            )
            return err_resp

    async def _handle_websocket(
        self,
        request: web.Request,
        match: RouteMatch,
        *,
        source: TrafficSource,
        host_override: str | None,
    ) -> web.StreamResponse:
        started = time.perf_counter()
        req_tap = BodyTapBuffer()
        resp_tap = BodyTapBuffer()
        original_host = request.host or match.domain
        upstream_headers = build_upstream_headers(
            request.headers.items(),
            client_ip=request.remote,
            proto=request.scheme or "http",
            original_host=original_host,
            host_override=host_override,
            for_websocket=True,
        )
        raw_protocols = request.headers.get("Sec-WebSocket-Protocol", "")
        protocols = [item.strip() for item in raw_protocols.split(",") if item.strip()]
        ws_url = f"ws://127.0.0.1:{match.port}{match.target_path}"

        try:
            async with self.get_session().ws_connect(
                ws_url,
                headers=upstream_headers,
                protocols=protocols,
                autoclose=False,
            ) as upstream_ws:
                downstream_protocols = (upstream_ws.protocol,) if upstream_ws.protocol else ()
                downstream_ws = web.WebSocketResponse(
                    protocols=downstream_protocols,
                    autoclose=False,
                )
                await downstream_ws.prepare(request)
                self._emit(
                    request=request,
                    match=match,
                    source=source,
                    status=101,
                    started=started,
                    resp_headers=tuple(downstream_ws.headers.items()),
                    req_tap=req_tap,
                    resp_tap=resp_tap,
                )
                async with asyncio.TaskGroup() as group:
                    group.create_task(_pump_ws(downstream_ws, upstream_ws))
                    group.create_task(_pump_ws(upstream_ws, downstream_ws))
                return downstream_ws
        except aiohttp.ClientError, TimeoutError, OSError:
            err_resp = _upstream_down_response(request, match.port)
            self._emit(
                request=request,
                match=match,
                source=source,
                status=502,
                started=started,
                resp_headers=tuple(err_resp.headers.items()),
                req_tap=req_tap,
                resp_tap=resp_tap,
            )
            return err_resp

    def _emit(
        self,
        *,
        request: web.Request,
        match: RouteMatch,
        source: TrafficSource,
        status: int,
        started: float,
        resp_headers: tuple[tuple[str, str], ...],
        req_tap: BodyTapBuffer,
        resp_tap: BodyTapBuffer,
    ) -> None:
        req_preview, req_truncated = req_tap.snapshot()
        resp_preview, resp_truncated = resp_tap.snapshot()
        duration_ms = (time.perf_counter() - started) * 1000.0
        self._event_bus.emit_exchange(
            source=source,
            host=match.domain,
            method=request.method,
            path=request.raw_path or "/",
            target_port=match.port,
            status=status,
            duration_ms=duration_ms,
            req_headers=tuple(request.headers.items()),
            resp_headers=resp_headers,
            req_body_preview=req_preview,
            resp_body_preview=resp_preview,
            req_body_truncated=req_truncated,
            resp_body_truncated=resp_truncated,
            log_mode=match.log_mode,
        )
