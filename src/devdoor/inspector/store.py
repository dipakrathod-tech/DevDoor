"""Async WAL-backed SQLite persistence for captured HTTP and WebSocket exchanges."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sys
from collections.abc import Awaitable, Callable
from typing import Self, cast

import aiosqlite

from devdoor.core.config import DevDoorPaths, resolve_paths
from devdoor.core.events import (
    MAX_BODY_CAPTURE_BYTES,
    CapturedExchange,
    TrafficEventBus,
    coerce_header_pairs,
    coerce_log_mode,
    coerce_traffic_source,
)

MAX_STORED_EXCHANGES = 1000

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS exchanges (
    id TEXT PRIMARY KEY,
    created_at_ms INTEGER NOT NULL,
    source TEXT NOT NULL,
    host TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    status INTEGER NOT NULL,
    duration_ms REAL NOT NULL,
    req_headers_json TEXT NOT NULL,
    resp_headers_json TEXT NOT NULL,
    req_body BLOB NOT NULL,
    resp_body BLOB NOT NULL,
    req_body_truncated INTEGER NOT NULL,
    resp_body_truncated INTEGER NOT NULL,
    log_mode TEXT NOT NULL DEFAULT 'full',
    replayed_from_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_exchanges_created_at_ms
    ON exchanges(created_at_ms DESC, id DESC);
"""

_SELECT_COLUMNS = (
    "id, created_at_ms, source, host, method, path, target_port, status, duration_ms, "
    "req_headers_json, resp_headers_json, req_body, resp_body, "
    "req_body_truncated, resp_body_truncated, log_mode, replayed_from_id"
)

_LIST_SQL = (
    "SELECT "
    + _SELECT_COLUMNS
    + " FROM exchanges "
    + "WHERE (? IS NULL OR source = ?) "
    + "AND (? IS NULL OR LOWER(host) = LOWER(?)) "
    + "AND (? IS NULL OR path LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\' "
    + "OR method LIKE ? ESCAPE '\\' OR CAST(status AS TEXT) LIKE ? ESCAPE '\\') "
    + "ORDER BY created_at_ms DESC, id DESC LIMIT ?"
)


def _escape_like(raw: str) -> str:
    return raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _encode_headers_json(headers: tuple[tuple[str, str], ...]) -> str:
    return json.dumps([[name, value] for name, value in headers], separators=(",", ":"))


def _decode_headers_json(raw: str) -> tuple[tuple[str, str], ...]:
    parsed: object = json.loads(raw) if raw else []
    return coerce_header_pairs(parsed)


def _row_to_exchange(row: tuple[object, ...]) -> CapturedExchange:
    replayed = str(row[16]) if row[16] is not None else None
    return CapturedExchange(
        id=str(row[0]),
        created_at_ms=int(cast(int, row[1])),
        source=coerce_traffic_source(row[2]),
        host=str(row[3]),
        method=str(row[4]),
        path=str(row[5]),
        target_port=int(cast(int, row[6])),
        status=int(cast(int, row[7])),
        duration_ms=float(cast(float, row[8])),
        req_headers=_decode_headers_json(str(row[9])),
        resp_headers=_decode_headers_json(str(row[10])),
        req_body_preview=bytes(cast(bytes, row[11])),
        resp_body_preview=bytes(cast(bytes, row[12])),
        req_body_truncated=bool(row[13]),
        resp_body_truncated=bool(row[14]),
        log_mode=coerce_log_mode(row[15]),
        replayed_from_id=replayed,
    )


class InspectorStore:
    """Async SQLite store managing bounded traffic captures under WAL concurrency."""

    def __init__(
        self,
        *,
        paths: DevDoorPaths | None = None,
        max_exchanges: int = MAX_STORED_EXCHANGES,
    ) -> None:
        self._paths = paths or resolve_paths()
        self._max_exchanges = max(1, max_exchanges)
        self._db: aiosqlite.Connection | None = None
        self._write_lock = asyncio.Lock()
        self._writes_since_prune = 0
        self._prune_interval = 1 if self._max_exchanges < 100 else 25

    async def __aenter__(self) -> Self:
        await self.open()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close()

    async def open(self) -> None:
        """Open ``inspector.db`` in WAL mode with ``0600`` POSIX permissions."""
        async with self._write_lock:
            if self._db is not None:
                return
            self._paths.home.mkdir(parents=True, exist_ok=True)
            if sys.platform != "win32":
                os.chmod(self._paths.home, 0o700)

            db = await aiosqlite.connect(str(self._paths.inspector_db))
            try:
                await db.execute("PRAGMA journal_mode=WAL;")
                await db.execute("PRAGMA synchronous=NORMAL;")
                await db.execute("PRAGMA busy_timeout=3000;")
                await db.executescript(_SCHEMA_SQL)
                await db.commit()
                if sys.platform != "win32" and self._paths.inspector_db.exists():
                    os.chmod(self._paths.inspector_db, 0o600)
            except BaseException:
                await db.close()
                raise
            self._db = db

    async def _prune_locked(self, db: aiosqlite.Connection) -> None:
        await db.execute(
            """
            DELETE FROM exchanges WHERE id IN (
                SELECT id FROM exchanges
                ORDER BY created_at_ms DESC, id DESC
                LIMIT -1 OFFSET ?
            )
            """,
            (self._max_exchanges,),
        )

    async def close(self) -> None:
        """Flush any deferred pruning and close the SQLite connection."""
        async with self._write_lock:
            db = self._db
            if db is None:
                return
            try:
                if self._writes_since_prune > 0:
                    await self._prune_locked(db)
                    await db.commit()
                    self._writes_since_prune = 0
            finally:
                with contextlib.suppress(aiosqlite.Error, OSError):
                    await db.close()
                self._db = None
                self._writes_since_prune = 0

    def _require_db(self) -> aiosqlite.Connection:
        if self._db is None:
            raise RuntimeError("InspectorStore is not open; call open() or use async with.")
        return self._db

    async def journal_mode(self) -> str:
        """Return active SQLite journal mode (e.g. ``'wal'``)."""
        db = self._require_db()
        async with db.execute("PRAGMA journal_mode;") as cursor:
            row = await cursor.fetchone()
            return str(row[0]).lower() if row is not None else ""

    async def save_exchange(self, exchange: CapturedExchange) -> None:
        """Persist ``exchange`` capped at ``1 MiB`` per body and prune excess history."""
        db = self._require_db()
        req_blob = exchange.req_body_preview[:MAX_BODY_CAPTURE_BYTES]
        resp_blob = exchange.resp_body_preview[:MAX_BODY_CAPTURE_BYTES]

        async with self._write_lock:
            db = self._require_db()
            try:
                await db.execute(
                    """
                    INSERT OR REPLACE INTO exchanges (
                        id, created_at_ms, source, host, method, path, target_port,
                        status, duration_ms, req_headers_json, resp_headers_json,
                        req_body, resp_body, req_body_truncated, resp_body_truncated,
                        log_mode, replayed_from_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        exchange.id,
                        exchange.created_at_ms,
                        exchange.source,
                        exchange.host,
                        exchange.method,
                        exchange.path,
                        exchange.target_port,
                        exchange.status,
                        exchange.duration_ms,
                        _encode_headers_json(exchange.req_headers),
                        _encode_headers_json(exchange.resp_headers),
                        req_blob,
                        resp_blob,
                        1 if exchange.req_body_truncated else 0,
                        1 if exchange.resp_body_truncated else 0,
                        exchange.log_mode,
                        exchange.replayed_from_id,
                    ),
                )
                pending_writes = self._writes_since_prune + 1
                did_prune = pending_writes >= self._prune_interval
                if did_prune:
                    await self._prune_locked(db)
                await db.commit()
                self._writes_since_prune = 0 if did_prune else pending_writes
            except BaseException:
                with contextlib.suppress(aiosqlite.Error, ValueError):
                    await db.rollback()
                raise

    async def list_exchanges(
        self,
        *,
        limit: int = 100,
        host: str | None = None,
        source: str | None = None,
        query: str | None = None,
    ) -> list[CapturedExchange]:
        """List stored exchanges ordered newest-first with optional filters."""
        db = self._require_db()
        clean_source = source.strip().lower() if source and source.strip() else None
        clean_host = host.strip().lower() if host and host.strip() else None
        pattern = f"%{_escape_like(query.strip())}%" if query and query.strip() else None
        capped_limit = max(1, min(limit, self._max_exchanges))

        params = (
            clean_source,
            clean_source,
            clean_host,
            clean_host,
            pattern,
            pattern,
            pattern,
            pattern,
            pattern,
            capped_limit,
        )
        async with db.execute(_LIST_SQL, params) as cursor:
            rows = await cursor.fetchall()
        return [_row_to_exchange(tuple(row)) for row in rows]

    async def get_exchange(self, exchange_id: str) -> CapturedExchange | None:
        """Fetch a single stored exchange by ``exchange_id``."""
        db = self._require_db()
        sql = "SELECT " + _SELECT_COLUMNS + " FROM exchanges WHERE id = ?"
        async with db.execute(sql, (exchange_id,)) as cursor:
            row = await cursor.fetchone()
        return _row_to_exchange(tuple(row)) if row is not None else None

    async def clear_exchanges(self) -> int:
        """Delete all stored exchanges and return deleted row count."""
        async with self._write_lock:
            db = self._require_db()
            cursor = await db.execute("DELETE FROM exchanges")
            await db.commit()
            self._writes_since_prune = 0
            return int(cursor.rowcount)

    def start_bus_writer(self, event_bus: TrafficEventBus) -> Callable[[], Awaitable[None]]:
        """Subscribe asynchronously to ``event_bus`` and persist events without blocking proxy."""
        queue = event_bus.subscribe()
        stop_event = asyncio.Event()

        async def _persist_safe(item: CapturedExchange) -> None:
            if item.log_mode == "off":
                return
            with contextlib.suppress(aiosqlite.Error, OSError, RuntimeError):
                await self.save_exchange(item)

        async def _worker() -> None:
            try:
                while not stop_event.is_set() or not queue.empty():
                    if not queue.empty():
                        await _persist_safe(queue.get_nowait())
                        continue
                    get_task = asyncio.create_task(queue.get())
                    stop_task = asyncio.create_task(stop_event.wait())
                    try:
                        done, _ = await asyncio.wait(
                            {get_task, stop_task},
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                    finally:
                        for pending in (get_task, stop_task):
                            if not pending.done():
                                pending.cancel()
                                with contextlib.suppress(asyncio.CancelledError):
                                    await pending
                    if get_task in done and not get_task.cancelled():
                        await _persist_safe(get_task.result())
            finally:
                event_bus.unsubscribe(queue)

        task = asyncio.create_task(_worker())

        async def _stop() -> None:
            stop_event.set()
            await task

        return _stop
