"""Deterministic local replay service for captured inspector exchanges."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import re
import time
from collections.abc import Iterable, Sequence
from urllib.parse import urlsplit

from devdoor.core.config import DEFAULT_UPSTREAM_HOST, format_host_port
from devdoor.core.events import (
    MAX_BODY_CAPTURE_BYTES,
    BodyTapBuffer,
    CapturedExchange,
    TrafficEventBus,
    prepare_exchange_capture,
)
from devdoor.core.router import Router
from devdoor.inspector.store import InspectorStore
from devdoor.proxy.forwarder import Forwarder, build_upstream_headers

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HTTP_METHOD_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class ExchangeNotFoundError(LookupError):
    """Raised when the requested exchange ID does not exist in ``InspectorStore``."""


class TruncatedBodyError(ValueError):
    """Raised when attempting to replay a truncated request body without an override."""


class ReplayValidationError(ValueError):
    """Raised when replay target coordinates, headers, or body fail validation."""


def validate_header_pairs(headers: Sequence[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    """Validate HTTP header names and values against control characters and syntax errors."""
    validated: list[tuple[str, str]] = []
    for name, value in headers:
        if not name or not _HEADER_NAME_RE.fullmatch(name):
            raise ReplayValidationError(f"Invalid header name: {name!r}")
        if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in value):
            raise ReplayValidationError(f"Header {name!r} contains forbidden control characters.")
        validated.append((name, value))
    return tuple(validated)


def validate_replay_target(
    port: int,
    path: str,
    *,
    blocked_ports: Iterable[int] = (),
) -> tuple[int, str]:
    """Validate loopback replay port bounds, exclusion list, and path safety."""
    if isinstance(port, bool) or not (1 <= port <= 65535):
        raise ReplayValidationError(f"Invalid replay target_port: {port!r}")
    if port in set(blocked_ports):
        raise ReplayValidationError(f"Refusing replay into DevDoor internal port {port}.")
    normalized = path or "/"
    if (
        not normalized.startswith("/")
        or normalized.startswith("//")
        or "\\" in normalized
        or "#" in normalized
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in normalized)
    ):
        raise ReplayValidationError(f"Unsafe replay target path: {path!r}")
    try:
        parsed = urlsplit(f"http://127.0.0.1:{port}{normalized}")
    except ValueError as exc:
        raise ReplayValidationError(f"Unsafe replay target path: {path!r}") from exc
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or parsed.port != port
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ReplayValidationError(f"Unsafe replay target URL constructed for path: {path!r}")
    return port, normalized


class ReplayService:
    """Re-dispatches captured requests against local upstream services via ``Forwarder``."""

    def __init__(
        self,
        *,
        store: InspectorStore,
        forwarder: Forwarder,
        event_bus: TrafficEventBus,
        router: Router | None = None,
        blocked_ports: Iterable[int] = (),
        record_secrets: bool | None = None,
    ) -> None:
        self._store = store
        self._forwarder = forwarder
        self._event_bus = event_bus
        self._router = router
        self._blocked_ports = frozenset(blocked_ports)
        self._record_secrets = record_secrets

    def set_record_secrets(self, enabled: bool | None) -> None:
        """Update secret-header persistence behavior for replayed child exchanges."""
        self._record_secrets = enabled

    async def replay(
        self,
        exchange_id: str,
        *,
        headers_override: Sequence[tuple[str, str]] | None = None,
        body_override: bytes | None = None,
        target_port_override: int | None = None,
        path_override: str | None = None,
        blocked_ports: Iterable[int] = (),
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

        if not _HTTP_METHOD_RE.fullmatch(original.method):
            raise ReplayValidationError(f"Invalid stored HTTP method: {original.method!r}")
        if not original.host or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in original.host):
            raise ReplayValidationError(f"Unsafe stored host header: {original.host!r}")

        if body_override is not None and len(body_override) > MAX_BODY_CAPTURE_BYTES:
            raise ReplayValidationError(
                f"Replay body exceeds {MAX_BODY_CAPTURE_BYTES} bytes limit."
            )

        target_port = (
            target_port_override if target_port_override is not None else original.target_port
        )
        effective_path = (
            (path_override or "/") if path_override is not None else (original.path or "/")
        )
        target_path = effective_path
        target_host = DEFAULT_UPSTREAM_HOST
        effective_log_mode = original.log_mode
        if self._router is not None:
            match = self._router.match(original.host, effective_path)
            if match is not None:
                effective_log_mode = match.log_mode
                target_host = match.upstream_host
                if target_port_override is None:
                    target_port = match.port
                    target_path = match.target_path

        merged_blocked = self._blocked_ports | frozenset(blocked_ports)
        validated_port, validated_path = validate_replay_target(
            target_port,
            target_path,
            blocked_ports=merged_blocked,
        )
        _, validated_recorded_path = validate_replay_target(
            validated_port,
            effective_path,
            blocked_ports=merged_blocked,
        )

        raw_headers = validate_header_pairs(
            tuple(headers_override) if headers_override is not None else original.req_headers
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

        capture_bodies = effective_log_mode == "full"
        req_tap = BodyTapBuffer(enabled=capture_bodies)
        if send_body is not None:
            req_tap.write(send_body)
        resp_tap = BodyTapBuffer(enabled=capture_bodies)
        started = time.perf_counter()

        url = f"http://{format_host_port(target_host, validated_port)}{validated_path}"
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

        duration_ms = (time.perf_counter() - started) * 1000.0
        effective_record_secrets = (
            self._forwarder.record_secrets if self._record_secrets is None else self._record_secrets
        )
        prepared = prepare_exchange_capture(
            log_mode=effective_log_mode,
            req_headers=tuple(upstream_headers.items()),
            resp_headers=resp_headers,
            req_tap=req_tap,
            resp_tap=resp_tap,
            record_secrets=effective_record_secrets,
        )
        if prepared is None:
            return CapturedExchange(
                id=f"replay-{original.id}",
                created_at_ms=int(time.time() * 1000),
                source="local",
                host=original.host,
                method=original.method,
                path=validated_recorded_path,
                target_port=validated_port,
                status=status,
                duration_ms=duration_ms,
                log_mode="off",
                replayed_from_id=original.id,
            )

        child = self._event_bus.emit_exchange(
            source="local",
            host=original.host,
            method=original.method,
            path=validated_recorded_path,
            target_port=validated_port,
            status=status,
            duration_ms=duration_ms,
            req_headers=prepared.req_headers,
            resp_headers=prepared.resp_headers,
            req_body_preview=prepared.req_body_preview,
            resp_body_preview=prepared.resp_body_preview,
            req_body_truncated=prepared.req_body_truncated,
            resp_body_truncated=prepared.resp_body_truncated,
            log_mode=effective_log_mode,
            replayed_from_id=original.id,
        )
        await self._store.save_exchange(child)
        return child
