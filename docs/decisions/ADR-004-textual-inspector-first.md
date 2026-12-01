# ADR-004: Textual Terminal TUI First for Request Inspector and Replay

## Status
Accepted

## Date
2026-11-30

## Context
A core differentiator for DevDoor is live traffic inspection and deterministic local request replay (`devdoor inspect`, `devdoor share --tui`) without paywalls. We must decide whether V1 ships a browser SPA dashboard (`127.0.0.1:4040`) or a native Terminal UI, and how request bodies are persisted without stalling streaming HTTP/SSE payloads.

## Decision
Ship a pure-Python **`Textual` TUI** (`devdoor inspect`, `devdoor share --tui`) backed by **`aiosqlite`** in WAL mode (`~/.devdoor/inspector.db`, `1 MiB` max captured body preview per side, `MAX_STORED_EXCHANGES=1000`, secret header redaction by default) and expose `/_control/exchanges*` + `/_control/replay/{id}` on the local control plane so a browser dashboard can layer cleanly in V1.1.

## Alternatives Considered

### React/TypeScript Vite SPA Bundled into Python Wheel
- **Pros:** Rich browser UI with visual diffs out of the box.
- **Cons:** Introduces a Node/npm frontend build toolchain into a 100%-Python repository and slows V1 delivery before core tunneling is battle-tested.
- **Deferred to V1.1:** Control API endpoints already match what a future SPA needs.

### Zero-Build HTML/HTMX Static UI in V1
- **Pros:** Pure Python packaging without Node.
- **Cons:** Still splits developer attention across HTML/CSS/JS templates alongside terminal UX; most CLI tunnel users already live inside their terminal during debugging.
- **Deferred:** `Textual` delivers live filtering, JSON preview, `cURL` export, and one-key replay directly in the terminal where `devdoor share` runs.

## Consequences
- `DevDoor` remains a 100% Python package (`uv tool install devdoor`) with zero JS build tooling in V1.
- WAL-mode SQLite lets `local-https` background daemon and standalone `devdoor share` sessions share one unified inspection history safely.
- Replay explicitly blocks silent execution of truncated (`> 1 MiB`) request bodies unless overridden.

## Update (2026-12-01): Keep SQLite Persistence with Capture-Time Privacy and Batched Pruning
During a pre-release security and architecture review, we evaluated dropping `~/.devdoor/inspector.db` altogether to eliminate disk footprint, plaintext secret persistence risk, and per-request write overhead.

- **Decision:** Keep `InspectorStore` (`inspector.db`) and fix the underlying weight and privacy defects directly rather than removing inspection history or `devdoor inspect` / `devdoor logs` capability.
- **Mitigations Adopted:**
  1. **Capture-time secret redaction:** Sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`) are redacted before emission and SQLite persistence by default (`record_secrets=False`), requiring explicit opt-in via `--record-secrets` or `devdoor config set record-secrets true`.
  2. **`log_mode` suppression & lazy body taps:** `log_mode: minimal` strips headers and skips body allocation/capture; `log_mode: off` suppresses event emission and SQLite writes completely.
  3. **Batched pruning & serialized writes:** Row pruning (`inspector_max_exchanges`, default `1000`) runs every 25 committed writes (every write when configured `< 100`) and cleanly on `close()`, eliminating per-request `DELETE` write amplification while preserving bounded storage.
