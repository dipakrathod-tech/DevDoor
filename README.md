# DevDoor
#### Video Demo:  https://youtu.be/91iUA0T3BPQ
#### Description:

**DevDoor** is an open-source, cross-platform Python (3.15+) developer CLI, local HTTPS domain reverse proxy, streaming public tunnel client, and interactive terminal request inspector/replay workbench. It solves two everyday local development bottlenecks without requiring closed-source binaries or paywalled features:

1. **Zero-friction trusted local HTTPS domains:** Instead of juggling raw `localhost:3000` / `localhost:8080` ports or manually minting certificates and editing `/etc/hosts`, `devdoor start myapp --port 3000` (or `devdoor up` with a `devdoor.yaml` manifest) maps local services to trusted HTTPS URLs such as `https://myapp.test` on macOS and Linux, or zero-admin `https://myapp.localhost:10443` on Windows. Requests can be routed by longest URL path prefix (for example `/api` to `:8080` and `/` to `:3000`) with live WebSocket support and optional CORS header injection.
2. **One-command streaming public sharing & request replay:** `devdoor share --port 3000` (or `devdoor share myapp` for a multi-route project) opens an outbound multiplexed WebSocket tunnel to an open-source [`devdoor-relay`](https://github.com/dipakrathod-tech/devdoor-relay) server (hosted by default at `https://relay.dipakrathod.me`, or any self-hosted relay via `--relay`, `DEVDOOR_RELAY_URL`, or `devdoor config set relay`). Rather than buffering entire HTTP messages into memory, DevDoor streams request/response bodies, Server-Sent Events (SSE), and WebSockets chunk-by-chunk with per-stream flow control. Traffic from both local HTTPS domains and public tunnels is recorded in a bounded WAL-mode SQLite database (`~/.devdoor/inspector.db`) with sensitive headers redacted by default, so developers can inspect headers and bodies, export `cURL` snippets, or deterministically replay webhooks locally via the `Textual` TUI (`devdoor inspect` / `devdoor share --tui`) and `devdoor logs`.

## Quick Start & Testing

DevDoor requires **Python 3.15+** and [`uv`](https://docs.astral.sh/uv/) (or `pipx`). From a source checkout:

```bash
uv sync
uv run devdoor --help
```

Common workflows:

```bash
# Local trusted HTTPS domain with path routing
devdoor start myapp --port 3000 --route /api=8080

# Multi-service project manifest (devdoor.yaml)
devdoor up
devdoor list
devdoor down

# Public streaming tunnel + interactive Textual inspector
devdoor login
devdoor share --port 3000 --tui

# Inspect and replay captured requests later
devdoor inspect
devdoor logs --follow

# Health check and clean OS teardown
devdoor doctor
devdoor reset --dry-run
devdoor reset
```

Verification suite (type checking, linting, architectural import boundaries, floor checks, unit/integration tests with coverage, and security static analysis):

```bash
./scripts/check.sh fast   # pyright strict, ruff check/format, import-linter, floor_guard
./scripts/check.sh task   # fast checks + pytest --cov + >= 80% changed-line guard + bandit
```

## Architecture Overview

DevDoor enforces strict one-way module dependencies checked continuously via `import-linter` (configured in `pyproject.toml`):

```text
devdoor.cli  ──▶  devdoor.tunnel / devdoor.platform / devdoor.inspector / devdoor.tui
                         │                │                  │
                         ▼                ▼                  ▼
                  devdoor.proxy.certs & https_server   devdoor.core + devdoor.proxy.forwarder
                                                              │
                                                              ▼
                                                  devdoor.core.protocol (100% stdlib)
```

`devdoor.core.protocol` has zero third-party dependencies so the wire framing codec stays cleanly decoupled and interoperable with `devdoor-relay`. Likewise, `devdoor.core` and `devdoor.proxy.forwarder` cannot import higher-level CLI, TUI, tunnel, or platform packages, allowing `devdoor share` to execute routing, streaming forwarding, and traffic capture in-process without needing elevated privileges or a background daemon.

## Design Choices & Trade-Offs

### 1. 9-Byte Binary Multiplexed Framing (`protocol.py`) vs. Buffered JSON/Base64 or Protobuf
To carry concurrent HTTP requests, SSE/LLM streams, large payloads, and WebSocket frames over a single persistent outbound WebSocket (`/ws/tunnel`), DevDoor uses a compact 9-byte big-endian `!IBI` header (`stream_id`, `frame_type`, `payload_length`) paired with UTF-8 JSON metadata only on `STREAM_OPEN`, raw binary chunks on `DATA`/`WS_FRAME`, and per-stream `WINDOW_UPDATE` flow control. Buffering whole HTTP bodies in JSON/Base64 was rejected because it adds ~33% bandwidth overhead, spikes memory on large downloads, and breaks SSE streaming. Protobuf/MessagePack was rejected to keep `src/devdoor/core/protocol.py` 100% Python standard library (`struct` + `json`), verified with cross-repo contract fixtures (`tests/fixtures/protocol_vectors.json`).

### 2. Unified `aiohttp` Networking Stack vs. Separate HTTP Server/Client Libraries
DevDoor uses `aiohttp` across four roles: the local HTTP redirector and SNI TLS proxy (`LocalProxyServer`), the streaming HTTP/WS upstream forwarder (`Forwarder`), the loopback HTTP/WS control API (`DevDoorEngine`), and the outbound REST/WebSocket tunnel client (`AuthClient`, `RelayApiClient`, `TunnelClient`). Mixing frameworks such as `uvicorn`/`starlette` plus `httpx` would double runtime dependencies and complicate streaming handoffs between `LocalProxyServer`, `StreamMux`, and `Forwarder`. Local HTTP/2 ALPN termination was deferred so `aiohttp` could handle HTTP/1.1, WebSockets, and `ssl.SSLContext.sni_callback` in a single cohesive stack.

### 3. Cross-Platform Loopback Control Plane & Windows `.localhost` Default
Traditional Unix reverse-proxy daemons rely on `os.fork()`, Unix domain sockets (`AF_UNIX`), and mandatory root port forwarding—none of which translate smoothly to Windows or user-space `uv`/`pipx` installations. Instead, `DevDoorEngine` spawns detached background processes via cross-platform `subprocess.Popen` flags (`start_new_session=True` on POSIX; `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` on Windows) and serves a bearer-authenticated HTTP/WebSocket control API strictly on `127.0.0.1` (`~/.devdoor/daemon.json` with `0600` permissions). Elevated `sudo` commands on macOS/Linux run *only* for targeted OS adapter operations (CA trust, `# devdoor` hosts entries, and `pfctl`/`iptables`/`nft`), while Windows defaults to zero-admin `*.localhost:10443` with optional opt-in `.test` elevation.

### 4. Pure-Python `Textual` TUI & WAL SQLite Store vs. Bundled Web SPA
Rather than bundling a Node/TypeScript browser dashboard into a Python CLI wheel, DevDoor ships a pure-Python `Textual` terminal UI (`InspectorApp`) backed by `aiosqlite` in WAL mode (`~/.devdoor/inspector.db`), while exposing `/_control/exchanges*` and `/_control/replay/{id}` endpoints so a browser UI can be layered cleanly later. During security and performance review, dropping `inspector.db` altogether was considered and rejected in favor of keeping capture history with three safeguards: capture-time redaction of sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`) when `record_secrets=False`, `log_mode` suppression (`minimal` skips body taps/headers; `off` disables emission and SQLite writes), and batched pruning (every 25 committed writes, capped at `inspector_max_exchanges`, default `1000`, and `1 MiB` body preview per side).

### 5. Tagged OS Modifications & Safe Two-Tier Reset
Because local `.test` domains modify host trust stores, hosts files, and firewall NAT rules, DevDoor tags every managed `/etc/hosts` line with `# devdoor`, isolates macOS PF rules inside `/etc/pf.anchors/com.devdoor` (validating `/etc/pf.conf` via `pfctl -vnf` before reload), isolates Linux NAT rules in dedicated `DEVDOOR` `iptables`/`nft` chains/tables, and checks target ports before removing Windows `netsh` rules. Cleanup is separated into `devdoor reset` (probes OS state, tears down daemon/hosts/firewall/CA while preserving `auth.json`, preferences in `config.yaml`, and `inspector.db`) and `devdoor reset --all` / `devdoor uninstall` (removes allowlisted `~/.devdoor` artifacts only after path-safety validation rejecting symlinks, `$HOME`, and system roots).

### 6. Per-Relay Credential Scoping & Bounded `StreamMux` Backpressure
Stored credentials in `~/.devdoor/auth.json` are bound to their canonicalized `relay_url` so passing `--relay` to a self-hosted endpoint never leaks a primary token. Relay precedence follows `--relay > DEVDOOR_RELAY_URL > config.yaml > auth.json > default`, requiring `https://` (`wss://`) for non-loopback relays unless explicitly overridden (`--allow-insecure-relay`). Inside `StreamMux`, inbound per-stream queues are bounded (`4096` frames / `2 MiB` per stream, `128` streams / `128 MiB` total), replenishing `1 MiB` windows via `WINDOW_UPDATE` every `512 KiB` and evicting the largest stalled stream with `RST("flow_control_error")` rather than stalling healthy streams or exhausting memory.

## File-by-File Project Walkthrough

### Package Entrypoints & Core Engine (`src/devdoor/` & `src/devdoor/core/`)
- `src/devdoor/__init__.py`: Resolves the installed `devdoor` package version (`0.2.1` fallback) and exports `__version__`.
- `src/devdoor/__main__.py`: Enables running the CLI directly via `python -m devdoor`.
- `src/devdoor/core/__init__.py`: Package marker for core runtime modules.
- `src/devdoor/core/protocol.py`: 100% Python stdlib wire protocol module shared with `devdoor-relay`. Defines `FrameType`, `WsOpcode`, `ProtocolError`, `RegistrationRequest`, `RegistrationResponse`, `BinaryFrame`, `StreamOpenRequest`, `StreamOpenResponse`, `WsOpenOk`, `!IBI` 9-byte binary frame packing/unpacking (`encode_frame`/`decode_frame`), and validation for `STREAM_OPEN`, `DATA`, `END`, `RST`, `WS_FRAME`, `WINDOW_UPDATE`, and `HEARTBEAT` frames.
- `src/devdoor/core/config.py`: Implements `GlobalConfig`, `ProjectConfig`, `ServiceConfig`, `RegisteredService`, `RouteConfig`, `DevDoorPaths`, `resolve_paths` (`DEVDOOR_HOME` support), upward `devdoor.yaml`/`.devdoor.yaml` discovery (`discover_project_config`, `load_project_config`), cross-process `config.lock` file locking (`with_config_lock`), atomic file writes (`atomic_write_text`), domain/TLD/port/IPv6/URL/CORS validation, and duration parsing (`parse_duration_seconds`).
- `src/devdoor/core/router.py`: Host normalization (`normalize_host`) and longest-prefix, segment-boundary-safe request routing (`Router`, `RouteMatch`) supporting `strip_prefix` while preserving query strings and hot-reloading compiled routing tables atomically.
- `src/devdoor/core/events.py`: Non-blocking `TrafficEventBus` with `BodyTapBuffer` (capped at `1 MiB` per request/response), capture-time sensitive header redaction (`redact_headers`), `CapturedExchange` Pydantic schema, `log_mode` filtering, and formatted access log lines (`format_access_log`).
- `src/devdoor/core/engine.py`: Cross-platform detached process spawning (`launch_detached_process`, `build_detached_popen_kwargs`), `psutil`-based liveness/ownership checks, `daemon.json` persistence, and `DevDoorEngine` serving the loopback `127.0.0.1` bearer-authenticated HTTP/WebSocket control plane (`/_control/status`, `/_control/reload`, `/_control/shutdown`, `/_control/events`).

### Proxy & TLS Termination (`src/devdoor/proxy/`)
- `src/devdoor/proxy/__init__.py`: Exports `Forwarder` and `wait_for_upstream`.
- `src/devdoor/proxy/certs.py`: `CertManager` and `CertMetadata` built on `cryptography`. Mints a 10-year ECDSA P-256 Root CA (`rootCA.pem`/`rootCA-key.pem` with `0600` key permissions), issues 1-year SAN leaf certificates per domain with 30-day renewal checks, and installs `ssl.SSLContext.sni_callback` for dynamic SNI selection.
- `src/devdoor/proxy/forwarder.py`: Streaming HTTP/1.1 and bidirectional WebSocket `Forwarder` shared by both the local HTTPS proxy and `StreamMux`. Handles hop-by-hop header stripping, `X-Forwarded-*` injection, `OPTIONS` CORS preflight interception and origin allowlist validation (`is_local_dev_origin`), unbuffered chunk/SSE streaming (`auto_decompress=False`), `502` HTML/JSON upstream-down responses, and `wait_for_upstream` TCP readiness polling.
- `src/devdoor/proxy/https_server.py`: `LocalProxyServer` running the local HTTP-to-HTTPS redirect listener (`:10080`) and SNI-aware HTTPS reverse proxy (`:10443`) using `CertManager`, `Router`, and `Forwarder`.

### Cross-Platform OS Adapters (`src/devdoor/platform/`)
- `src/devdoor/platform/__init__.py`: `get_platform_adapter` factory selecting the macOS, Linux, or Windows adapter based on runtime OS and elevation configuration.
- `src/devdoor/platform/base.py`: Defines `OSPlatformAdapter` protocol, `PlatformAdapterError`, `PosixHostsMixin`, `# devdoor` tagged hosts-file line parsing/rendering (`list_managed_hosts`, `render_hosts_with_added`, `render_hosts_without_all_devdoor`), port pair validation, and injected `CommandRunner` helpers (`run_checked`, `write_system_text`, `remove_system_file`, `mutate_hosts_file`).
- `src/devdoor/platform/darwin.py`: `DarwinAdapter` managing macOS System Keychain Root CA trust (`security`), `/etc/hosts`, and `/etc/pf.anchors/com.devdoor` + `/etc/pf.conf` port forwarding (`80/443 -> http_port/https_port`) with `pf-token` tracking and `pfctl -vnf` validation.
- `src/devdoor/platform/linux.py`: `LinuxAdapter` supporting Debian/Ubuntu, RHEL/Fedora, and Arch Linux CA anchor directories (`update-ca-certificates`, `update-ca-trust`, `trust`), `/etc/hosts`, and `DEVDOOR` NAT redirect rules via `iptables` or `nft`.
- `src/devdoor/platform/windows.py`: `WindowsAdapter` defaulting to zero-admin `*.localhost` HTTPS while providing optional elevated `.test` support via `certutil` (CurrentUser Root store), Windows `hosts`, and `netsh interface portproxy`.

### Streaming Tunnel Client (`src/devdoor/tunnel/`)
- `src/devdoor/tunnel/__init__.py`: Package marker for tunnel client modules.
- `src/devdoor/tunnel/httperr.py`: `RelayRequestError`, `ManagedHttpClient` (shared `aiohttp.ClientSession` lifecycle), JSON error decoding, and actionable network/TLS error formatting.
- `src/devdoor/tunnel/auth_client.py`: Relay URL normalization (`normalize_relay_url`), precedence resolution (`resolve_relay_with_source`), per-relay credential persistence (`auth.json`), `DEVDOOR_TOKEN` support, and `AuthClient` implementing static token verification and browser OAuth device-poll login (`webbrowser`).
- `src/devdoor/tunnel/relay_api.py`: `SubdomainValidationError`, `validate_subdomain` (DNS label format + reserved/protected brand checks), typed Pydantic records (`DomainRecord`, `SubdomainRecord`, `ActiveTunnelRecord`), and `RelayApiClient` for custom domain verification, vanity subdomain management, and active tunnel inspection.
- `src/devdoor/tunnel/mux.py`: `StreamMux`, `StreamWindow`, and `StreamContext` managing concurrent multiplexed HTTP and WebSocket streams over binary frames, per-stream `WINDOW_UPDATE` credit accounting, bounded inbound queues, slow-stream eviction, upstream HTTP/WS forwarding, and `TrafficEventBus` emission.
- `src/devdoor/tunnel/client.py`: `TunnelClient` and `TunnelConfig` managing `/ws/tunnel` WebSocket registration handshakes, `20s` heartbeat pings with `45s` watchdog timeout, terminal close-code handling (`4000`–`4003`), and `secrets`-jittered exponential reconnect backoff (`compute_backoff_delay`).

### Request Inspector, Replay & Textual TUI (`src/devdoor/inspector/` & `src/devdoor/tui/`)
- `src/devdoor/inspector/__init__.py`: Exports `InspectorStore`, `ReplayService`, `MAX_STORED_EXCHANGES`, `ExchangeNotFoundError`, and `TruncatedBodyError`.
- `src/devdoor/inspector/store.py`: `InspectorStore` managing async WAL-mode SQLite persistence (`~/.devdoor/inspector.db`) via `aiosqlite`, indexing captured exchanges, filtering by domain/method/status/search text, subscribing to `TrafficEventBus`, and performing batched row pruning (`inspector_max_exchanges`).
- `src/devdoor/inspector/replay.py`: `ReplayService` validating target ports (blocking DevDoor's own control/proxy ports), HTTP methods, and headers (`validate_replay_target`, `validate_header_pairs`), guarding against silent replay of truncated `> 1 MiB` bodies, and dispatching replayed requests through `Forwarder`.
- `src/devdoor/inspector/curl.py`: Generates safe POSIX (`shlex.quote`) and PowerShell single-quoted `cURL` commands (`build_curl_command`) with sensitive headers redacted unless explicitly revealed.
- `src/devdoor/inspector/daemon_hook.py`: `create_inspector_control_extender` and `attach_inspector_to_engine` adding `/_control/exchanges`, `/_control/exchanges/{id}`, `DELETE /_control/exchanges`, and `POST /_control/replay/{id}` endpoints to `DevDoorEngine`.
- `src/devdoor/tui/__init__.py`: Exports `InspectorApp`, `ShareTunnelStatus`, `run_inspect_tui`, and `run_share_tui`.
- `src/devdoor/tui/inspector_app.py`: Full `Textual` application (`InspectorApp`, `EditReplayModal`, `ConfirmClearModal`) supporting live filtering, status/method/duration tables, request/response header and JSON/text body inspection, clipboard/`cURL` export, interactive header/body edit-and-replay, clear history confirmation, and live tunnel status bar during `devdoor share --tui`.

### CLI Layer (`src/devdoor/cli/`)
- `src/devdoor/cli/__init__.py`: Package marker for Typer CLI modules.
- `src/devdoor/cli/app.py`: Root Typer app (`devdoor`) registering all commands (`start`, `stop`, `up`, `down`, `list`/`ls`, `doctor`, `reset`, `uninstall`, `login`, `logout`, `share`, `inspect`, `logs`, `config`, `domain`, `subdomain`, `version`, `upgrade`/`update`, plus hidden `_daemon`), `-h/--help`, and `-v/-V/--version`.
- `src/devdoor/cli/validators.py`: Shared Typer parameter validators (`parse_cli_log_mode`, `parse_cli_port`, `resolve_wait_timeout`, `CLI_CONTEXT_SETTINGS`).
- `src/devdoor/cli/auth.py`: Implements `devdoor login`, `devdoor logout`, and `devdoor config set|unset|show` with atomic config mutation and validation.
- `src/devdoor/cli/domains.py`: Implements `devdoor domain add|list|verify|remove` and `devdoor subdomain list|release`.
- `src/devdoor/cli/local.py`: Implements the local HTTPS daemon lifecycle (`start`, `stop`, `up`, `down`, `list`, `doctor`, `reset`, `uninstall`, and `_daemon`), rollback on partial registration failure, dry-run reset planning, and `$DEVDOOR_HOME` path-deletion safety guards (`_ensure_safe_devdoor_home`).
- `src/devdoor/cli/share.py`: Implements `devdoor share` (`--port` or `devdoor.yaml` service target resolution, password stdin/env resolution, CORS options, TTL parsing, live stdout access logs, or `--tui` mode).
- `src/devdoor/cli/inspector.py`: Implements `devdoor inspect` and `devdoor logs` (historical reads, `--follow` WebSocket/DB tailing, `--flush`, and `--json`).

### Test Suite, Guard Scripts, Configuration & Documentation
- `tests/fixtures/protocol_vectors.json`: Deterministic wire-protocol binary/JSON parity test vectors.
- `tests/test_protocol.py`: Verifies `protocol.py` stdlib-only AST imports, constant invariants, frame round-trips, and fixture vector parity.
- `tests/test_proxy_core_config.py`, `tests/test_proxy_core_router.py`, `tests/test_proxy_core_forwarder.py`, `tests/test_proxy_core_engine.py`: Unit and live loopback integration tests for `devdoor.yaml` discovery, locking, longest-prefix routing, SSE/WebSocket streaming, CORS, `502` fallback, bearer-authenticated `/_control/*` endpoints, and detached process helpers.
- `tests/test_configurable_settings_core.py` & `tests/test_configurable_settings_cli.py`: Verifies global config inheritance, port collision checks, IPv6 upstreams, `cors_origins`, and CLI `config set|unset|show` behavior.
- `tests/test_tunnel_client_auth.py`, `tests/test_tunnel_client_domains.py`, `tests/test_tunnel_client_mux.py`, `tests/test_tunnel_client_reconnect.py`, `tests/test_tunnel_client_share.py`: Verifies relay precedence, OAuth/token flows, custom domain & subdomain commands, `StreamMux` window backpressure & slow-stream eviction, jittered reconnect backoff, terminal close codes, and end-to-end `devdoor share` against mock WS relays.
- `tests/test_local_https_proxy.py`, `tests/test_local_https_posix.py`, `tests/test_local_https_windows.py`, `tests/test_local_https_cli.py`: Verifies Root CA + dynamic SNI leaf cert minting/TLS handshakes, mocked macOS/Linux/Windows adapter commands, `start`/`up`/`stop`/`down`/`list`/`doctor`, and `reset --dry-run` / `uninstall` safety guards.
- `tests/test_inspector_store_replay.py`, `tests/test_inspector_control_logs.py`, `tests/test_inspector_tui_app.py`: Verifies SQLite WAL capture/redaction/pruning, replay validation, `cURL` quoting, `/_control/exchanges*` & `logs` CLI, and headless `Textual` pilot UI interactions.
- `tests/test_smoke.py`: Verifies package version parity and `devdoor --help` / `python -m devdoor version` CLI smoke execution.
- `scripts/check.sh`, `scripts/coverage_guard.py`, `scripts/floor_guard.py`: Local/CI quality gate runner (`fast`, `task`, `full`), diff-scoped `coverage.xml` checker (`>= 80%`), and `CONSTRAINTS.md` floor/suppression/stub/brand guard.
- `pyproject.toml`, `uv.lock`, `.python-version`, `CONSTRAINTS.md`, `.gitignore`, `LICENSE`, `CHANGELOG.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `SUPPORT.md`: Package metadata, locked dependency graph, Python 3.15 pin, quality contract, and community governance files.
- `docs/README.md`, `docs/architecture.md`, `docs/configuration-and-cli.md`, `docs/guides.md`, `docs/troubleshooting.md`, `docs/decisions/ADR-001`–`ADR-006`: Client user documentation, reference tables, operational recovery runbooks, and Architecture Decision Records.
- `.github/`: GitHub Actions CI (`ci.yml` across Ubuntu, macOS, Windows on Python 3.15), release workflow (`publish.yml`), and issue/PR templates.

## Disclosure of AI Assistance & External Services

In accordance with CS50x's Final Project academic honesty guidelines:
- **AI Tools Cited:** **Gemini (via Antigravity)** was used as an AI development assistant during drafting, refactoring, test generation, and documentation authoring, and is cited in the source file comments across `src/devdoor/`, `tests/`, and `scripts/`. All architectural decisions, product scope, requirements, and engineering direction remain the author's own work.
- **Third-Party Libraries & Companion Server:** Built on open-source Python packages declared in `pyproject.toml` (`aiohttp`, `aiosqlite`, `cryptography`, `psutil`, `pydantic`, `pyyaml`, `rich`, `textual`, `typer`). Outbound `devdoor share` tunnels connect to the open-source companion relay server [`devdoor-relay`](https://github.com/dipakrathod-tech/devdoor-relay).
