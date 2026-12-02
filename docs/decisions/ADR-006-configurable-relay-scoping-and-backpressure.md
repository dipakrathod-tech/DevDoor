# ADR-006: Client Relay Configuration Precedence, Token Scoping, and StreamMux Backpressure

## Status
Accepted

## Date
2026-12-01

## Context
`DevDoor` connects to hosted or self-hosted relay servers, supports diverse local upstream topologies (IPv4 `127.0.0.1`, IPv6 `::1`, custom proxy/control ports, custom TLDs), and multiplexes high-throughput streaming traffic inside `devdoor share`. Two client-side risks emerged during V0.2 hardening:
1. Hardcoded endpoint assumptions (`https://`, `127.0.0.1`, fixed defaults) or unscoped `auth.json` bearer tokens risk leaking stored credentials from one relay URL to another `--relay` target, misreporting `X-Forwarded-Proto` when talking to local HTTP dev relays, or failing to propagate global defaults (`log_mode`, `cors`, `upstream_host`, `default_tld`, `cors_allowed_origins`) into `devdoor up` and `devdoor share`.
2. Unbounded inbound buffering in `StreamMux` allows slow local upstreams or large bursts from the WebSocket tunnel reader to exhaust client memory or violate wire frame caps.

## Decision
1. **Client Relay Resolution Precedence & Per-Relay Credential Scoping:**
   - Resolve the target relay URL in strict precedence order: `--relay` CLI flag > `DEVDOOR_RELAY_URL` environment variable > `relay_url` in `~/.devdoor/config.yaml` > `relay_url` in `~/.devdoor/auth.json` > default (`https://relay.dipakrathod.me`), canonicalizing out trailing slashes and default `:443`/`:80` ports.
   - Require `https://` (`wss://`) on all non-loopback relay hosts unless `--allow-insecure-relay` or `DEVDOOR_ALLOW_INSECURE_RELAY=1` is passed, and derive `X-Forwarded-Proto` (`http`/`https`) plus custom-domain display URLs dynamically from the resolved relay scheme.
   - Scope `auth.json` credentials strictly per canonical `relay_url` (`DEVDOOR_TOKEN` > matching `auth.json` token).
2. **Global Config Inheritance & Port/Origin Validation:**
   - Expose all client operational settings (`relay-url`, `default-tld`, `log-mode`, `cors`, `cors-origins`, `record-secrets`, `http-port`, `https-port`, `control-port`, `upstream-host`, `connect-timeout-seconds`, `inspector-max-exchanges`) via `devdoor config set|unset|show`.
   - Reject colliding `http_port`, `https_port`, and non-zero `control_port` values during `GlobalConfig` validation, safely bracket IPv6 upstream literals (`[::1]:port`), and inherit omitted global defaults into `devdoor up` and `devdoor share`.
3. **Client-Side StreamMux Flow Control & Bounded Queues:**
   - Maintain per-stream sliding send credits (`INITIAL_STREAM_WINDOW = 1 MiB`) replenished via consumer `WINDOW_UPDATE` frames (`WINDOW_UPDATE_THRESHOLD = 512 KiB`).
   - Bound `StreamMux` inbound queues (`DEFAULT_MAX_INBOUND_QUEUE_FRAMES = 4096`, `DEFAULT_MAX_INBOUND_QUEUE_BYTES = 2 MiB` per stream, `DEFAULT_MAX_CONCURRENT_STREAMS = 128`, `DEFAULT_MAX_TOTAL_INBOUND_BYTES = 128 MiB`), evicting the largest stalled stream with `RST("flow_control_error")` before exceeding global limits.
   - Chunk streamed payloads to `MAX_FRAME_PAYLOAD = 65_536` (`64 KiB`), enforce WebSocket wire message caps (`MAX_TUNNEL_WS_MSG_BYTES = HEADER_SIZE + MAX_CONTROL_PAYLOAD`), emit `RST("upstream_error")` only once headers have already flushed upstream, and run `TunnelClient` with `20.0s` heartbeats, `45.0s` watchdog timeout, and `secrets`-jittered exponential reconnect backoff.

## Alternatives Considered

### Shared Bearer Token Across All Relay Endpoints
- **Pros:** Convenience across multiple host aliases.
- **Cons:** Passing `--relay https://other.example` silently transmits the developer's primary hosted bearer token to an unintended host.
- **Rejected:** Canonical URL matching ensures saved credentials only authenticate against their issuing relay (`DEVDOOR_TOKEN` remains available for explicit CI injection).

### Unbounded Async Queues with Socket-Level Backpressure
- **Pros:** Simpler reader loop without credit accounting or slow-stream eviction.
- **Cons:** Pausing reads on the single shared WebSocket stalls every healthy stream behind one stalled local upstream, while unbounded queues risk OOM crashes.
- **Rejected:** Per-stream `WINDOW_UPDATE` credits + bounded queue caps isolate slow streams cleanly.

## Consequences
- Developers can switch between hosted and self-hosted relays (`--relay`, `DEVDOOR_RELAY_URL`, `devdoor config set relay`) without leaking tokens or hardcoding `https://`.
- Slow local upstreams trigger bounded eviction (`flow_control_error`) instead of unbounded RAM growth or head-of-line blocking across concurrent tunnel requests.
- Disallowed `OPTIONS` CORS preflights forward upstream naturally when an explicit `cors_allowed_origins` allowlist does not match.
