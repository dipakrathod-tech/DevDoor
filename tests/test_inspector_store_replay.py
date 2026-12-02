# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import os
import stat
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
from aiohttp import web

from devdoor.core.config import resolve_paths
from devdoor.core.events import MAX_BODY_CAPTURE_BYTES, TrafficEventBus, redact_headers
from devdoor.inspector.replay import (
    ExchangeNotFoundError,
    ReplayService,
    TruncatedBodyError,
)
from devdoor.inspector.store import InspectorStore
from devdoor.proxy.forwarder import Forwarder


@asynccontextmanager
async def _run_upstream(app: web.Application) -> AsyncGenerator[int]:
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    assert runner.addresses
    port = int(runner.addresses[0][1])
    try:
        yield port
    finally:
        await runner.cleanup()


async def test_inspector_store_wal_pruning_filtering_and_concurrency(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "insp-home"))
    paths = resolve_paths()

    bus = TrafficEventBus()
    async with (
        InspectorStore(paths=paths, max_exchanges=5) as writer_store,
        InspectorStore(paths=paths, max_exchanges=5) as reader_store,
    ):
        assert await writer_store.journal_mode() == "wal"
        if os.name == "posix":
            assert stat.S_IMODE(paths.inspector_db.stat().st_mode) == 0o600

        for idx in range(8):
            ex = bus.emit_exchange(
                source="local" if idx % 2 == 0 else "tunnel",
                host="api.test" if idx % 2 == 0 else "demo.devdoor.dev",
                method="POST",
                path=f"/webhooks/{idx}",
                target_port=3000,
                status=201 if idx == 7 else 200,
                duration_ms=2.5 + idx,
                req_headers=(
                    ("Authorization", "Bearer top-secret"),
                    ("X-Custom", f"val-{idx}"),
                ),
                resp_headers=(("Set-Cookie", "sid=123"),),
                req_body_preview=b"hello-" + str(idx).encode(),
                resp_body_preview=b"ok",
                req_body_truncated=False,
                resp_body_truncated=False,
            )
            await writer_store.save_exchange(ex)

        # Concurrent WAL read verifies pruning kept strictly the newest 5 records
        recent = await reader_store.list_exchanges(limit=20)
        assert len(recent) == 5
        paths_kept = [item.path for item in recent]
        assert paths_kept == [
            "/webhooks/7",
            "/webhooks/6",
            "/webhooks/5",
            "/webhooks/4",
            "/webhooks/3",
        ]

        # Filtering by source, host, and text query
        only_tunnel = await reader_store.list_exchanges(source="tunnel")
        assert all(item.source == "tunnel" for item in only_tunnel)
        assert {item.path for item in only_tunnel} == {"/webhooks/7", "/webhooks/5", "/webhooks/3"}

        only_query = await reader_store.list_exchanges(query="/webhooks/6")
        assert len(only_query) == 1 and only_query[0].host == "api.test"

        # Secret masking defaults on headers
        masked = dict(redact_headers(recent[0].req_headers))
        assert masked["Authorization"] == "[REDACTED]"
        assert masked["X-Custom"] == "val-7"

        # Exceeding 1 MiB preview slice gets bounded cleanly
        oversized = bus.emit_exchange(
            source="local",
            host="big.test",
            method="POST",
            path="/upload",
            target_port=3000,
            status=200,
            duration_ms=10.0,
            req_body_preview=b"a" * (MAX_BODY_CAPTURE_BYTES + 100),
            req_body_truncated=True,
        )
        await writer_store.save_exchange(oversized)
        loaded_big = await reader_store.get_exchange(oversized.id)
        assert loaded_big is not None
        assert len(loaded_big.req_body_preview) == MAX_BODY_CAPTURE_BYTES
        assert loaded_big.req_body_truncated is True

        cleared = await writer_store.clear_exchanges()
        assert cleared == 5
        assert await reader_store.list_exchanges() == []

        # Background TrafficEventBus writer persists async events and stops cleanly
        stop_writer = writer_store.start_bus_writer(bus)
        bus.emit_exchange(
            source="local",
            host="bus.test",
            method="GET",
            path="/health",
            target_port=3000,
            status=200,
            duration_ms=1.1,
        )
        await stop_writer()
        persisted = await reader_store.list_exchanges()
        assert len(persisted) == 1 and persisted[0].host == "bus.test"


async def test_replay_service_reexecutes_requests_and_guards_truncated_bodies(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("DEVDOOR_HOME", str(tmp_path / "replay-home"))
    paths = resolve_paths()

    received: list[tuple[str, str, dict[str, str], bytes]] = []

    async def webhook_handler(request: web.Request) -> web.Response:
        body = await request.read()
        received.append((request.method, request.raw_path, dict(request.headers), body))
        return web.json_response({"replayed_bytes": len(body)}, status=202)

    upstream = web.Application()
    upstream.router.add_route("*", "/{tail:.*}", webhook_handler)

    bus = TrafficEventBus()
    forwarder = Forwarder(bus)

    async with (
        _run_upstream(upstream) as upstream_port,
        InspectorStore(paths=paths) as store,
    ):
        try:
            service = ReplayService(store=store, forwarder=forwarder, event_bus=bus)

            with pytest.raises(ExchangeNotFoundError):
                await service.replay("missing-id")

            # Normal exchange replays cleanly and records replayed_from_id
            original = bus.emit_exchange(
                source="tunnel",
                host="hooks.devdoor.dev",
                method="POST",
                path="/stripe?live=1",
                target_port=upstream_port,
                status=200,
                duration_ms=3.0,
                req_headers=(
                    ("Host", "hooks.devdoor.dev"),
                    ("X-Sig", "abc"),
                    ("Content-Length", "999"),
                ),
                req_body_preview=b'{"event":"paid"}',
                req_body_truncated=False,
            )
            await store.save_exchange(original)

            child = await service.replay(original.id)
            assert child.id != original.id
            assert child.replayed_from_id == original.id
            assert child.status == 202
            assert b'"replayed_bytes": 16' in child.resp_body_preview
            assert received[0][0] == "POST"
            assert received[0][1] == "/stripe?live=1"
            assert received[0][3] == b'{"event":"paid"}'
            assert {k.lower(): v for k, v in received[0][2].items()}["x-sig"] == "abc"

            # Truncated body must refuse silent replay unless explicit body_override provided
            truncated_ex = bus.emit_exchange(
                source="local",
                host="app.test",
                method="POST",
                path="/big",
                target_port=upstream_port,
                status=200,
                duration_ms=4.0,
                req_body_preview=b"partial-data",
                req_body_truncated=True,
            )
            await store.save_exchange(truncated_ex)

            with pytest.raises(TruncatedBodyError):
                await service.replay(truncated_ex.id)

            override_child = await service.replay(
                truncated_ex.id,
                headers_override=(("X-Override", "yes"),),
                body_override=b"override-body",
            )
            assert override_child.replayed_from_id == truncated_ex.id
            assert received[1][3] == b"override-body"
            assert {k.lower(): v for k, v in received[1][2].items()}["x-override"] == "yes"
        finally:
            await forwarder.close()
