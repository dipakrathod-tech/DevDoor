"""Non-blocking traffic capture event bus with bounded body previews and redaction."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import base64
import itertools
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal, cast

from pydantic import BaseModel, ConfigDict, computed_field

from devdoor.core.config import LogMode

MAX_BODY_CAPTURE_BYTES = 1_048_576
DEFAULT_SUBSCRIBER_QUEUE_SIZE = 256

TrafficSource = Literal["local", "tunnel"]

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
    }
)


class BodyTapBuffer:
    """Bounded in-memory byte tap that caps captured body previews at ``max_bytes``."""

    def __init__(self, *, max_bytes: int = MAX_BODY_CAPTURE_BYTES, enabled: bool = True) -> None:
        self._max_bytes = max_bytes
        self._enabled = enabled
        self._buffer: bytearray | None = bytearray() if enabled else None
        self._truncated = False

    def write(self, chunk: bytes) -> None:
        """Tee ``chunk`` into the bounded preview without buffering excess bytes."""
        if not self._enabled or self._buffer is None or not chunk or self._truncated:
            if self._enabled and chunk:
                self._truncated = True
            return

        remaining = self._max_bytes - len(self._buffer)
        if remaining <= 0:
            self._truncated = True
            return

        if len(chunk) > remaining:
            self._buffer.extend(chunk[:remaining])
            self._truncated = True
        else:
            self._buffer.extend(chunk)

    def snapshot(self) -> tuple[bytes, bool]:
        """Return ``(preview_bytes, truncated)``."""
        if not self._enabled or self._buffer is None:
            return b"", False
        return bytes(self._buffer), self._truncated


def redact_headers(
    headers: Sequence[tuple[str, str]],
    *,
    include_secrets: bool = False,
) -> tuple[tuple[str, str], ...]:
    """Mask sensitive authentication and cookie headers unless ``include_secrets`` is set."""
    if include_secrets:
        return tuple((name, value) for name, value in headers)
    return tuple(
        (name, "[REDACTED]" if name.lower() in SENSITIVE_HEADER_NAMES else value)
        for name, value in headers
    )


@dataclass(frozen=True, slots=True)
class PreparedExchangeCapture:
    """Filtered headers and bounded previews produced for one exchange event."""

    req_headers: tuple[tuple[str, str], ...]
    resp_headers: tuple[tuple[str, str], ...]
    req_body_preview: bytes
    resp_body_preview: bytes
    req_body_truncated: bool
    resp_body_truncated: bool


def prepare_exchange_capture(
    *,
    log_mode: LogMode,
    req_headers: tuple[tuple[str, str], ...],
    resp_headers: tuple[tuple[str, str], ...],
    req_tap: BodyTapBuffer,
    resp_tap: BodyTapBuffer,
    record_secrets: bool = False,
) -> PreparedExchangeCapture | None:
    """Apply ``log_mode`` suppression and default header redaction before event emission."""
    if log_mode == "off":
        return None
    if log_mode == "minimal":
        return PreparedExchangeCapture(
            req_headers=(),
            resp_headers=(),
            req_body_preview=b"",
            resp_body_preview=b"",
            req_body_truncated=False,
            resp_body_truncated=False,
        )
    req_preview, req_truncated = req_tap.snapshot()
    resp_preview, resp_truncated = resp_tap.snapshot()
    return PreparedExchangeCapture(
        req_headers=redact_headers(req_headers, include_secrets=record_secrets),
        resp_headers=redact_headers(resp_headers, include_secrets=record_secrets),
        req_body_preview=req_preview,
        resp_body_preview=resp_preview,
        req_body_truncated=req_truncated,
        resp_body_truncated=resp_truncated,
    )


_EXCHANGE_COUNTER = itertools.count(1)


def coerce_traffic_source(raw: object) -> TrafficSource:
    """Coerce serialized source strings to a valid ``TrafficSource``."""
    return "tunnel" if str(raw) == "tunnel" else "local"


def coerce_log_mode(raw: object) -> LogMode:
    """Coerce serialized log-mode strings to a valid ``LogMode``."""
    mode = str(raw)
    if mode == "minimal":
        return "minimal"
    if mode == "off":
        return "off"
    return "full"


def coerce_header_pairs(raw: object) -> tuple[tuple[str, str], ...]:
    """Decode JSON-serialized ``[[name, value], ...]`` header lists into immutable tuples."""
    if not isinstance(raw, list):
        return ()
    out: list[tuple[str, str]] = []
    for entry in cast(list[object], raw):
        if isinstance(entry, (list, tuple)):
            seq = cast(list[object] | tuple[object, ...], entry)
            if len(seq) == 2:
                out.append((str(seq[0]), str(seq[1])))
    return tuple(out)


def _new_exchange_id(created_at_ms: int) -> str:
    return f"{created_at_ms:013x}-{next(_EXCHANGE_COUNTER):08x}-{uuid.uuid4().hex[:6]}"


class CapturedExchange(BaseModel):
    """Immutable snapshot of a single proxied HTTP or WebSocket exchange."""

    model_config = ConfigDict(frozen=True)

    id: str
    created_at_ms: int
    source: TrafficSource
    host: str
    method: str
    path: str
    target_port: int
    status: int
    duration_ms: float
    req_headers: tuple[tuple[str, str], ...] = ()
    resp_headers: tuple[tuple[str, str], ...] = ()
    req_body_preview: bytes = b""
    resp_body_preview: bytes = b""
    req_body_truncated: bool = False
    resp_body_truncated: bool = False
    log_mode: LogMode = "full"
    replayed_from_id: str | None = None

    @computed_field
    @property
    def body_truncated(self) -> bool:
        """Return whether either captured request or response preview was truncated."""
        return self.req_body_truncated or self.resp_body_truncated

    def to_event_dict(self) -> dict[str, object]:
        """Serialize exchange metadata cleanly for control-plane WebSocket events."""
        return {
            "id": self.id,
            "created_at_ms": self.created_at_ms,
            "source": self.source,
            "host": self.host,
            "method": self.method,
            "path": self.path,
            "target_port": self.target_port,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 2),
            "req_headers": [[k, v] for k, v in self.req_headers],
            "resp_headers": [[k, v] for k, v in self.resp_headers],
            "req_body_b64": base64.b64encode(self.req_body_preview).decode("ascii"),
            "resp_body_b64": base64.b64encode(self.resp_body_preview).decode("ascii"),
            "req_body_truncated": self.req_body_truncated,
            "resp_body_truncated": self.resp_body_truncated,
            "body_truncated": self.body_truncated,
            "log_mode": self.log_mode,
            "replayed_from_id": self.replayed_from_id,
        }

    @classmethod
    def from_event_dict(cls, raw: dict[str, object]) -> CapturedExchange:
        """Deserialize a control-plane JSON dict back into ``CapturedExchange``."""

        def _b64(val: object) -> bytes:
            if not isinstance(val, str) or not val:
                return b""
            return base64.b64decode(val.encode("ascii"))

        rep = raw.get("replayed_from_id")
        return cls(
            id=str(raw.get("id", "")),
            created_at_ms=int(cast(int, raw.get("created_at_ms", 0))),
            source=coerce_traffic_source(raw.get("source", "local")),
            host=str(raw.get("host", "")),
            method=str(raw.get("method", "GET")),
            path=str(raw.get("path", "/")),
            target_port=int(cast(int, raw.get("target_port", 0))),
            status=int(cast(int, raw.get("status", 0))),
            duration_ms=float(cast(float, raw.get("duration_ms", 0.0))),
            req_headers=coerce_header_pairs(raw.get("req_headers")),
            resp_headers=coerce_header_pairs(raw.get("resp_headers")),
            req_body_preview=_b64(raw.get("req_body_b64")),
            resp_body_preview=_b64(raw.get("resp_body_b64")),
            req_body_truncated=bool(raw.get("req_body_truncated", False)),
            resp_body_truncated=bool(raw.get("resp_body_truncated", False)),
            log_mode=coerce_log_mode(raw.get("log_mode", "full")),
            replayed_from_id=str(rep) if rep is not None else None,
        )


def format_access_log(exchange: CapturedExchange) -> str | None:
    """Format an access log line obeying ``exchange.log_mode``."""
    if exchange.log_mode == "off":
        return None
    if exchange.log_mode == "minimal":
        return (
            f"[{exchange.source}] {exchange.host} "
            f"-> {exchange.status} ({exchange.duration_ms:.1f}ms)"
        )
    return (
        f"[{exchange.source}] {exchange.method} {exchange.host}{exchange.path} "
        f"-> 127.0.0.1:{exchange.target_port} [{exchange.status}] ({exchange.duration_ms:.1f}ms)"
    )


class TrafficEventBus:
    """Non-blocking fan-out bus dropping oldest events on slow subscribers."""

    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue[CapturedExchange]] = set()
        self.dropped_count = 0

    def subscribe(
        self,
        *,
        maxsize: int = DEFAULT_SUBSCRIBER_QUEUE_SIZE,
    ) -> asyncio.Queue[CapturedExchange]:
        """Register a bounded subscriber queue and return it."""
        queue: asyncio.Queue[CapturedExchange] = asyncio.Queue(maxsize=maxsize)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[CapturedExchange]) -> None:
        """Detach a subscriber queue."""
        self._subscribers.discard(queue)

    def publish(self, exchange: CapturedExchange) -> None:
        """Broadcast ``exchange`` to all active subscribers without blocking callers."""
        for queue in tuple(self._subscribers):
            if queue.full():
                try:
                    queue.get_nowait()
                    self.dropped_count += 1
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(exchange)
            except asyncio.QueueFull:
                self.dropped_count += 1

    def emit_exchange(
        self,
        *,
        source: TrafficSource,
        host: str,
        method: str,
        path: str,
        target_port: int,
        status: int,
        duration_ms: float,
        req_headers: Sequence[tuple[str, str]] = (),
        resp_headers: Sequence[tuple[str, str]] = (),
        req_body_preview: bytes = b"",
        resp_body_preview: bytes = b"",
        req_body_truncated: bool = False,
        resp_body_truncated: bool = False,
        log_mode: LogMode = "full",
        replayed_from_id: str | None = None,
    ) -> CapturedExchange:
        """Construct, publish, and return a ``CapturedExchange``."""
        created_at_ms = int(time.time() * 1000)
        exchange = CapturedExchange(
            id=_new_exchange_id(created_at_ms),
            created_at_ms=created_at_ms,
            source=source,
            host=host,
            method=method,
            path=path,
            target_port=target_port,
            status=status,
            duration_ms=duration_ms,
            req_headers=tuple(req_headers),
            resp_headers=tuple(resp_headers),
            req_body_preview=req_body_preview,
            resp_body_preview=resp_body_preview,
            req_body_truncated=req_body_truncated,
            resp_body_truncated=resp_body_truncated,
            log_mode=log_mode,
            replayed_from_id=replayed_from_id,
        )
        self.publish(exchange)
        return exchange
