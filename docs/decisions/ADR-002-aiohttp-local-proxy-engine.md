# ADR-002: aiohttp Engine for Local HTTPS Proxy, Control API, and Tunnel Client

## Status
Accepted

## Date
2026-11-30

## Context
Inside `DevDoor`, one client binary serves four networking roles:
1. Local HTTP redirect listener (`:10080`) and SNI-aware TLS reverse proxy (`:10443`) using `ssl.SSLContext.sni_callback` to select per-domain `.test` / `.localhost` leaf certificates dynamically during `ClientHello`.
2. Unbuffered HTTP/1.1 + bidirectional WebSocket upstream forwarding to local dev servers (`Forwarder`).
3. Authenticated loopback HTTP + WebSocket control plane (`/_control/*`) on `127.0.0.1` for daemon reloads, `inspector.db` queries, replay dispatch, and live `devdoor logs -f`.
4. Outbound REST API client (`/api/*`) and persistent WebSocket mux client (`/ws/tunnel`).

## Decision
Standardize on **`aiohttp`** as the single HTTP/1.1 + WebSocket + SNI TLS networking stack throughout `DevDoor` in V1, deferring local HTTP/2 ALPN termination to V2 behind `LocalProxyServer`.

## Alternatives Considered

### Local HTTP/2 via `h2` + `h11` + `wsproto` or `hypercorn`
- **Pros:** Removes the browser 6-connection-per-domain cap on `HTTP/1.1` for local `.test` domains.
- **Cons:** Combines multiple low-level protocol libraries without `aiohttp`'s unified server/client WebSocket model and `ssl.SSLContext.sni_callback` integration, increasing maintenance complexity in V1.
- **Rejected for V1:** Local dev servers rarely saturate six concurrent `.test` SSE streams simultaneously.

### Mixing Separate HTTP Server and Client Libraries (`uvicorn`/`starlette` + `httpx`/`websockets`)
- **Pros:** Familiar FastAPI/Starlette abstractions for the control API.
- **Cons:** Doubles runtime dependencies for the CLI package and introduces impedance mismatches when piping streaming `aiohttp` upstream requests/WebSockets across local listeners and control endpoints.
- **Rejected:** A single `aiohttp` stack keeps `DevDoor` dependency-lean and lets `Forwarder` stream identically for both `LocalProxyServer` and `StreamMux`.

## Consequences
- `DevDoor` maintains one cohesive async networking stack (`aiohttp`) across `core/engine.py`, `proxy/forwarder.py`, `proxy/https_server.py`, `tunnel/auth_client.py`, `tunnel/relay_api.py`, and `tunnel/client.py`.
- Local HTTP/2 support remains cleanly isolatable behind `LocalProxyServer` in a future V2 release without breaking `Router` or `Forwarder`.
