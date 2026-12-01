# Architecture

DevDoor is an unprivileged Python 3.15+ local HTTPS proxy, streaming tunnel client, and Textual/SQLite traffic inspector designed to pair cleanly with [`devdoor-relay`](https://github.com/dipakrathod-tech/devdoor-relay).

## Module Layers and Strict Boundaries

Module dependencies flow downward in one direction and are enforced continuously in CI via `import-linter` (see [pyproject.toml](../pyproject.toml)):

| Layer | Package(s) | Responsibilities | Enforced Constraints |
| --- | --- | --- | --- |
| **Wire Protocol** | `devdoor.core.protocol` | 9-byte binary frame codec (`!IBI`), `STREAM_OPEN` JSON encoding, `WINDOW_UPDATE`, heartbeats, close codes | 100% Python stdlib; zero third-party deps; synced byte-for-byte with `devdoor-relay` |
| **Proxy Core** | `devdoor.core`, `devdoor.proxy.forwarder` | Config validation (`Pydantic`), longest-prefix `Router`, `DevDoorEngine` loopback control plane, `BodyTapBuffer`, streaming HTTP/WS `Forwarder` | Forbidden from importing `tunnel`, `platform`, `tui`, `inspector`, or `cli` |
| **Local TLS Server** | `devdoor.proxy.certs`, `devdoor.proxy.https_server` | ECDSA P-256 Root CA + dynamic `sni_callback` 1-year SAN leaf certs; local HTTP->HTTPS redirector + HTTPS server | Shares `Forwarder` and `TrafficEventBus` with `devdoor share` |
| **Platform Adapters** | `devdoor.platform` | Targeted OS integration (`darwin`, `linux`, `windows`): `# devdoor` hosts lines, OS CA stores, port redirection (`80/443 -> http_port/https_port`) | Never runs the Python proxy daemon as `root` |
| **Tunnel Client** | `devdoor.tunnel` | `AuthClient` (OAuth device-poll / static tokens), `RelayApiClient`, `TunnelClient` heartbeat watchdog, `StreamMux` backpressure | Consumer-driven `WINDOW_UPDATE` credits + bounded queues |
| **Inspector & TUI** | `devdoor.inspector`, `devdoor.tui` | WAL SQLite `InspectorStore`, safe `ReplayService`, `cURL` builder, `/_control/exchanges*` hooks, Textual `InspectorApp` | `InspectorStore` + `ReplayService` run seamlessly for both daemon & standalone `share` |
| **CLI Layer** | `devdoor.cli` | Typer entrypoints bridging `core`, `platform`, `tunnel`, and `inspector` | Validates arguments and exits non-zero cleanly |

---

## Runtime Architecture

### 1. Local HTTPS Daemon (`devdoor start` / `devdoor up`)

```mermaid
flowchart LR
    Browser["Browser / Local Client"] -->|"HTTPS 443 -> 10443 (PF / NAT / netsh)"| HttpsProxy["LocalProxyServer (aiohttp + SNI)"]
    HttpsProxy -->|"Longest-prefix match"| Router["Core Router"]
    Router --> Forwarder["Streaming HTTP / WS Forwarder"]
    Forwarder -->|"http://127.0.0.1:port"| App["Local Dev Server"]
    Forwarder -->|"Bounded 1 MiB BodyTap + redaction"| Bus["TrafficEventBus"]
    Bus --> Store["SQLite WAL (inspector.db)"]
    Control["/_control/* (127.0.0.1 + Bearer token)"] <--> CLI["devdoor inspect / logs / stop"]
```

- **Zero-root proxy daemon:** `DevDoorEngine` spawns detached (`start_new_session=True` on POSIX; `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` on Windows) and writes `daemon.json` (`0600`) with a fresh random bearer token and an ephemeral or configured `control_port` bound strictly to `127.0.0.1`.
- **On-demand SNI certificates:** `LocalProxyServer` mints per-domain leaf certificates signed by `~/.devdoor/ca/rootCA.pem` and installs them via `ssl.SSLContext.sni_callback`.

### 2. Streaming Public Tunnel (`devdoor share`)

```mermaid
flowchart LR
    Visitor["Internet Visitor / Webhook"] -->|"HTTPS / WSS"| Relay["External Relay Endpoint (e.g. devdoor-relay)"]
    Relay <-->|"Single WSS + 9-byte binary mux frames"| TunnelClient["TunnelClient (watchdog + jitter backoff)"]
    TunnelClient --> StreamMux["StreamMux (WINDOW_UPDATE + bounded queues)"]
    StreamMux -->|"Shares same Forwarder & Router"| LocalApp["Local Upstream App(s)"]
    StreamMux --> Bus["TrafficEventBus -> inspector.db / TUI"]
```

- **In-process execution:** `devdoor share` needs no background daemon, Root CA, `/etc/hosts` edit, or elevated privileges—it runs `Router`, `Forwarder`, `TrafficEventBus`, `StreamMux`, and optionally `InspectorApp` (`--tui`) inside a single async event loop.
- **Wire protocol & flow control:**
  - Every wire frame begins with `!IBI` (`stream_id`, `frame_type`, `payload_length`).
  - Data chunks are bounded to `MAX_FRAME_PAYLOAD = 65_536` (`64 KiB`), with WebSocket frames capped at `HEADER_SIZE + MAX_CONTROL_PAYLOAD` (`9 + 1,048,576` bytes).
  - Each stream tracks a `1 MiB` byte window (`INITIAL_STREAM_WINDOW`) replenished via `WINDOW_UPDATE` every `512 KiB` (`WINDOW_UPDATE_THRESHOLD`). `StreamMux` bounds inbound buffers (`4096` frames / `2 MiB` per stream, `128 MiB` total across `128` streams) and resets the largest stalled stream (`RST("flow_control_error")`) before memory grows unbounded.
  - Heartbeats run every `20s` with a `45s` watchdog timeout and `secrets`-jittered reconnect backoff; terminal relay close codes (`4000`–`4003`) exit immediately without infinite retries.

---

## Security & Privacy Design

1. **Relay Transport & Token Isolation:** Non-loopback relays enforce `https://` (`wss://`) unless opted in with `--allow-insecure-relay` / `DEVDOOR_ALLOW_INSECURE_RELAY=1`. Saved tokens in `auth.json` are strictly matched against the canonicalized `relay_url`.
2. **Capture-Time Redaction:** Sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`) are scrubbed to `[REDACTED]` before event dispatch or `inspector.db` persistence whenever `record_secrets` is `false` (default).
3. **Control Plane & Replay Guards:** `/_control/*` binds exclusively to `127.0.0.1` with a `2 MiB` JSON limit and constant-time bearer auth. `ReplayService` validates HTTP methods, headers, `1 MiB` non-truncated bodies, loopback ports, and refuses DevDoor's own control/proxy ports (`blocked_ports`).
4. **Scoped & Reversible OS State:** Hosts entries carry `# devdoor`, firewall redirects occupy named DevDoor anchors/chains/tables/validated portproxy entries, and `devdoor reset` cleans OS state safely without wiping credentials or logs.

---

## Architecture Decision Records (ADRs)

Client-side architectural decisions and rejected alternatives live in [docs/decisions/](decisions/) *(server-side relay ADRs live separately in [`devdoor-relay`](https://github.com/dipakrathod-tech/devdoor-relay))*:

- [ADR-001: Synced Stdlib protocol.py with 9-Byte Binary Multiplexed Frames](decisions/ADR-001-wire-protocol-framing.md)
- [ADR-002: aiohttp Engine for Local HTTPS Proxy, Control API, and Tunnel Client](decisions/ADR-002-aiohttp-local-proxy-engine.md)
- [ADR-003: Cross-Platform Unprivileged Control Plane and Windows .localhost Default](decisions/ADR-003-cross-platform-control-and-windows.md)
- [ADR-004: Textual Terminal TUI First for Request Inspector and Replay](decisions/ADR-004-textual-inspector-first.md)
- [ADR-005: Tagged OS Integration and Non-Destructive Two-Tier Reset](decisions/ADR-005-reversible-os-integration-and-reset.md)
- [ADR-006: Client Relay Configuration Precedence, Token Scoping, and StreamMux Backpressure](decisions/ADR-006-configurable-relay-scoping-and-backpressure.md)
