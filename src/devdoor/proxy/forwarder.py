"""Streaming HTTP and bidirectional WebSocket upstream forwarder."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import html
import ipaddress
import json
import time
from collections.abc import AsyncIterator, Iterable
from contextlib import suppress

import aiohttp
from aiohttp import web
from multidict import CIMultiDict

from devdoor.core.config import (
    DEFAULT_CONNECT_TIMEOUT_S,
    format_host_port,
    normalize_cors_origin,
    safe_urlsplit,
)
from devdoor.core.events import (
    BodyTapBuffer,
    TrafficEventBus,
    TrafficSource,
    prepare_exchange_capture,
)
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

_DEFAULT_CORS_ALLOW_HEADERS = "Accept, Authorization, Content-Type, X-Requested-With"
_BUILTIN_LOCAL_TLDS: tuple[str, ...] = (".localhost", ".test", ".local")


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


def _safe_allow_origins_list(origins: Iterable[str]) -> tuple[str, ...]:
    normalized: list[str] = []
    for item in origins:
        cleaned = item.strip()
        if not cleaned or cleaned == "*":
            continue
        with suppress(ValueError):
            norm = normalize_cors_origin(cleaned)
            if norm not in normalized:
                normalized.append(norm)
    return tuple(normalized)


def is_local_dev_origin(origin: str, *, extra_local_tlds: Iterable[str] = ()) -> bool:
    """Return whether ``origin`` is a valid loopback or local dev TLD HTTP(S) origin."""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in origin):
        return False
    parts = safe_urlsplit(origin.strip())
    if parts is None:
        return False
    scheme, host, _port, path, query, fragment, user, pwd = parts
    if (
        scheme not in {"http", "https"}
        or not host
        or user is not None
        or pwd is not None
        or path not in {"", "/"}
        or query
        or fragment
    ):
        return False
    custom_tlds = tuple(
        "." + tld.strip().lower().lstrip(".")
        for tld in extra_local_tlds
        if tld and tld.strip().lstrip(".")
    )
    allowed_tlds = (*_BUILTIN_LOCAL_TLDS, *custom_tlds)
    if host == "localhost" or host.endswith(allowed_tlds):
        return True
    candidate_ip = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate_ip).is_loopback
    except ValueError:
        return False


def _sanitize_allow_headers(raw: str | None) -> str:
    if not raw or any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in raw):
        return _DEFAULT_CORS_ALLOW_HEADERS
    cleaned = raw.strip()
    return cleaned or _DEFAULT_CORS_ALLOW_HEADERS


def build_downstream_headers(
    raw_headers: Iterable[tuple[str, str]],
    *,
    cors_enabled: bool,
    request_origin: str | None,
    request_headers: str | None = None,
    allowed_origins: tuple[str, ...] = (),
    allow_credentials: bool | None = None,
    extra_local_tlds: Iterable[str] = (),
) -> CIMultiDict[str]:
    """Filter hop-by-hop response headers and safely apply development CORS headers."""
    header_list = list(raw_headers)
    blocked = set(HOP_BY_HOP_HEADERS) | _connection_tokens(header_list)
    raw_origin = request_origin.strip() if request_origin else None
    normalized_origin: str | None = None
    if raw_origin and raw_origin != "*":
        with suppress(ValueError):
            normalized_origin = normalize_cors_origin(raw_origin)
    clean_allowed = _safe_allow_origins_list(allowed_origins)

    allow_origin_value: str | None = None
    grant_credentials = False
    if cors_enabled and raw_origin is not None:
        if clean_allowed:
            if normalized_origin is not None and normalized_origin in clean_allowed:
                allow_origin_value = raw_origin
                grant_credentials = True if allow_credentials is None else allow_credentials
        elif allow_credentials is False:
            allow_origin_value = "*"
            grant_credentials = False
        elif is_local_dev_origin(raw_origin, extra_local_tlds=extra_local_tlds):
            allow_origin_value = raw_origin
            grant_credentials = True if allow_credentials is None else allow_credentials
        else:
            allow_origin_value = "*"
            grant_credentials = False

    apply_cors = allow_origin_value is not None

    out: CIMultiDict[str] = CIMultiDict()
    for name, value in header_list:
        lower = name.lower()
        if lower in blocked:
            continue
        if apply_cors and lower.startswith("access-control-"):
            continue
        out.add(name, value)

    if allow_origin_value is not None:
        out["Access-Control-Allow-Origin"] = allow_origin_value
        out["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD"
        out["Access-Control-Allow-Headers"] = _sanitize_allow_headers(request_headers)
        out["Access-Control-Max-Age"] = "86400"
        if grant_credentials and allow_origin_value != "*":
            out["Access-Control-Allow-Credentials"] = "true"
        if allow_origin_value != "*":
            existing_vary = [v.strip() for v in out.getall("Vary", []) if v.strip()]
            tokens = [t.strip() for v in existing_vary for t in v.split(",") if t.strip()]
            if not any(t.lower() == "origin" for t in tokens):
                tokens.append("Origin")
            out["Vary"] = ", ".join(tokens)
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


def _should_intercept_cors_preflight(
    *,
    method: str,
    cors_enabled: bool,
    origin: str | None,
    allowed_origins: tuple[str, ...],
) -> bool:
    if method.upper() != "OPTIONS" or not cors_enabled or not origin:
        return False
    if not allowed_origins:
        return True
    try:
        return normalize_cors_origin(origin) in allowed_origins
    except ValueError:
        return False


class Forwarder:
    """Streaming HTTP and WebSocket forwarder targeting configured local upstreams."""

    def __init__(
        self,
        event_bus: TrafficEventBus,
        *,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_S,
        record_secrets: bool = False,
        cors_allowed_origins: tuple[str, ...] = (),
        extra_local_tlds: Iterable[str] = (),
    ) -> None:
        self._event_bus = event_bus
        self._connect_timeout = connect_timeout
        self._record_secrets = record_secrets
        self._cors_allowed_origins = _safe_allow_origins_list(cors_allowed_origins)
        self._extra_local_tlds = tuple(extra_local_tlds)
        self._session: aiohttp.ClientSession | None = None

    @property
    def record_secrets(self) -> bool:
        """Return whether captured headers preserve unredacted authentication values."""
        return self._record_secrets

    def set_record_secrets(self, enabled: bool) -> None:
        """Update secret-header capture policy dynamically across config reloads."""
        self._record_secrets = enabled

    def set_cors_allowed_origins(
        self,
        origins: Iterable[str],
        *,
        extra_local_tlds: Iterable[str] | None = None,
    ) -> None:
        """Update allowed CORS origins (and local dev TLDs) across config reloads."""
        self._cors_allowed_origins = _safe_allow_origins_list(origins)
        if extra_local_tlds is not None:
            self._extra_local_tlds = tuple(extra_local_tlds)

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
        capture_bodies = match.log_mode == "full"
        req_tap = BodyTapBuffer(enabled=capture_bodies)
        resp_tap = BodyTapBuffer(enabled=capture_bodies)
        original_host = request.host or match.domain
        origin = request.headers.get("Origin")

        allow_creds = False if (source == "tunnel" and not self._cors_allowed_origins) else None
        if _should_intercept_cors_preflight(
            method=request.method,
            cors_enabled=match.cors,
            origin=origin,
            allowed_origins=self._cors_allowed_origins,
        ):
            cors_headers = build_downstream_headers(
                (),
                cors_enabled=True,
                request_origin=origin,
                request_headers=request.headers.get("Access-Control-Request-Headers"),
                allowed_origins=self._cors_allowed_origins,
                allow_credentials=allow_creds,
                extra_local_tlds=self._extra_local_tlds,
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
        upstream_target = format_host_port(match.upstream_host, match.port)
        upstream_url = f"http://{upstream_target}{match.target_path}"
        request_data = _stream_request_body(request, req_tap) if has_body else None

        headers_sent = False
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
                    allowed_origins=self._cors_allowed_origins,
                    allow_credentials=allow_creds,
                    extra_local_tlds=self._extra_local_tlds,
                )
                stream_resp = web.StreamResponse(
                    status=upstream_resp.status,
                    reason=upstream_resp.reason,
                    headers=downstream_headers,
                )
                await stream_resp.prepare(request)
                headers_sent = True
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
            if headers_sent:
                return web.StreamResponse(status=502)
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
        capture_bodies = match.log_mode == "full"
        req_tap = BodyTapBuffer(enabled=capture_bodies)
        resp_tap = BodyTapBuffer(enabled=capture_bodies)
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
        ws_url = f"ws://{format_host_port(match.upstream_host, match.port)}{match.target_path}"

        upgrade_ok = False
        ws_result: web.StreamResponse | None = None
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
                upgrade_ok = True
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
                ws_result = downstream_ws
        except* aiohttp.ClientError, TimeoutError, OSError:
            pass

        if ws_result is not None:
            return ws_result
        if upgrade_ok:
            return web.StreamResponse(status=101)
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
        if match.log_mode == "off":
            return
        prepared = prepare_exchange_capture(
            log_mode=match.log_mode,
            req_headers=tuple(request.headers.items()),
            resp_headers=resp_headers,
            req_tap=req_tap,
            resp_tap=resp_tap,
            record_secrets=self._record_secrets,
        )
        if prepared is None:
            return
        duration_ms = (time.perf_counter() - started) * 1000.0
        self._event_bus.emit_exchange(
            source=source,
            host=match.domain,
            method=request.method,
            path=request.raw_path or "/",
            target_port=match.port,
            status=status,
            duration_ms=duration_ms,
            req_headers=prepared.req_headers,
            resp_headers=prepared.resp_headers,
            req_body_preview=prepared.req_body_preview,
            resp_body_preview=prepared.resp_body_preview,
            req_body_truncated=prepared.req_body_truncated,
            resp_body_truncated=prepared.resp_body_truncated,
            log_mode=match.log_mode,
        )
