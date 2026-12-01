# ADR-001: Synced Stdlib protocol.py with 9-Byte Binary Multiplexed Frames

## Status
Accepted

## Date
2026-11-30

## Context
`DevDoor` communicates with hosted or self-hosted `devdoor-relay` endpoints over a single persistent WebSocket (`/ws/tunnel`). The client wire format must:
- Multiplex concurrent visitor HTTP requests, SSE/chunked streams, large payloads, and bidirectional WebSockets without buffering entire HTTP messages in RAM.
- Enforce per-stream sliding-window backpressure (`WINDOW_UPDATE`) so slow local upstreams cannot exhaust client memory.
- Stay strictly identical between `DevDoor` and the separate `devdoor-relay` repository without slowing pre-1.0 iteration.

## Decision
Maintain a zero-dependency Python standard-library `src/devdoor/core/protocol.py` module (`struct.Struct("!IBI")` 9-byte big-endian binary header + UTF-8 JSON `STREAM_OPEN` metadata + raw binary `DATA`/`WS_FRAME` chunks + `HEARTBEAT`/`HEARTBEAT_ACK` + terminal close codes `4000`–`4003`) synced byte-for-byte with `devdoor-relay` and verified against `tests/fixtures/protocol_vectors.json`.

## Alternatives Considered

### Buffered Whole-Message HTTP Dumps
- **Pros:** Simpler frame decoder; no stream state machine or window credits.
- **Cons:** Buffers full request/response bodies in memory, imposes hard payload caps, breaks SSE/LLM streaming, and cannot bridge long-lived WebSockets.
- **Rejected:** Violates V1 streaming HTTP and WebSocket requirements.

### MessagePack (`msgpack`) or Protobuf Across All Frames
- **Pros:** Single serialization dependency for structured metadata and raw byte payloads.
- **Cons:** Adds third-party binary dependency or `.proto` codegen overhead while JSON metadata runs only once per `STREAM_OPEN`.
- **Rejected:** `struct` + stdlib JSON keeps `protocol.py` dependency-free (`import-linter` enforced) with zero-copy slicing on `DATA` payloads.

### All-JSON Text Frames with Base64 Payloads
- **Pros:** Directly human-readable in WebSocket frame inspectors.
- **Cons:** Adds ~33% bandwidth overhead and Base64 encode/decode CPU cost on every response chunk or binary asset.
- **Rejected:** Unnecessary overhead on high-throughput tunnels.

### Separate Shared PyPI Package (`devdoor-proto`) in V1
- **Pros:** Single package-manager artifact.
- **Cons:** Slows protocol iteration when client and relay evolve across two repositories pre-1.0.
- **Rejected for V1:** Revisit extracting `devdoor-proto` once the wire protocol stabilizes post-V1.

## Consequences
- `src/devdoor/core/protocol.py` has zero third-party dependencies (enforced via `import-linter` and `AGENTS.md`).
- `DevDoor` CI verifies binary/JSON parity against `tests/fixtures/protocol_vectors.json` whenever `protocol.py` changes.
- Binary framing with `WINDOW_UPDATE` enables concurrent SSE, large transfers, and WebSockets over one outbound WebSocket connection.
