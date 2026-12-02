# Changelog

All notable changes to DevDoor are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-02

### Added
- Standard `-h` / `--help` short option across all DevDoor commands and subcommands, plus root `-v` / `-V` / `--version` options matching `devdoor version`.
- Client Tier 2 documentation under `docs/` (`README.md`, `configuration-and-cli.md`, `guides.md`, `architecture.md`, `troubleshooting.md`) and strictly client-scoped Architecture Decision Records (`ADR-001`–`ADR-006`), separating server-side relay docs/ADRs into `devdoor-relay` and keeping `docs/ideas/` ignored.
- Community `SUPPORT.md` guide for diagnostics, bug reports, and private security escalation.

### Changed
- Updated `DEFAULT_RELAY_URL` to the official hosted relay endpoint (`https://relay.dipakrathod.me`) and updated README/docs examples to `*.relay.dipakrathod.me` alongside self-hosting override notes.
- Updated `README.md` installation commands for PyPI (`uv tool install devdoor` / `pipx install devdoor`), linked client `docs/` resources, and updated `SECURITY.md` supported versions to `0.2.x`.

## [0.2.0] - 2026-12-01

### Added
- Safe OS cleanup command `devdoor reset [--dry-run] [--yes] [--all]` to revert DevDoor Root CA trust, `# devdoor` hosts entries, and port-forwarding rules while keeping `auth.json`, global config preferences, and `inspector.db` unless `--all` is passed.
- Configurable global settings in `devdoor config set/unset/show`: `upstream-host`, `control-port`, `connect-timeout-seconds` (`timeout`, `connect-timeout`), `inspector-max-exchanges` (`max-exchanges`), `cors-origins`, and `default-tld`.
- Per-service and per-route `host` overrides in `devdoor.yaml`, `--host` and `--cors/--no-cors` options on `devdoor start` and `devdoor share`, and `--relay` / `--allow-insecure-relay` options on `devdoor list`.
- Consumer-driven `WINDOW_UPDATE` stream flow control, bounded per-stream and global inbound queues with slow-stream eviction, WebSocket 64 KiB frame cap enforcement, and per-relay auth token scoping.

### Changed
- Derived `X-Forwarded-Proto` (`http`/`https`) and custom-domain tunnel URLs dynamically from the resolved relay endpoint instead of hardcoding `https://`.
- Updated `devdoor up` and `devdoor share` to inherit global `log_mode`, `cors`, `upstream_host`, `default_tld`, and `cors_allowed_origins` when omitted from `devdoor.yaml`.
- Normalized default `:443`/`:80` ports out of relay URLs, enforced `http_port`/`https_port`/`control_port` collision checks, and formatted IPv6 upstream targets safely with brackets (`[::1]:port`).
- Retained non-443 `.localhost` ports in cURL exports and TUI detail views, tracked `Forwarder.record_secrets` dynamically across reloads in `ReplayService`, and added binary `body_b64` replay encoding in `InspectorApp`.
- Switched `InspectorStore` WAL writes to batched periodic pruning governed by `GlobalConfig.inspector_max_exchanges`.

### Fixed
- Prevented stored credentials from one relay URL from being sent to a different `--relay` target.
- Fixed HTTP/WebSocket post-header and post-upgrade failure handling (`RST("upstream_error")` without duplicate `STREAM_OPEN`, `except*` safety) and fast `TunnelClient` heartbeat watchdog timeout diagnostics.
- Forwarded disallowed `OPTIONS` preflight requests to upstream instead of returning synthetic `204` responses when an explicit CORS allowlist is configured.
- Fixed explicit non-`.localhost` domains bypassing port-forwarding checks under `default_tld=".localhost"`, hardened macOS/Linux/Windows/hosts cleanup guards, blocked symlinked default `~/.devdoor` removal, and forwarded configured ports to `WindowsAdapter`.

### Security
- Hardened relay API path segment encoding, client-side domain brand screening, replay target/header/port validation, default header secret redaction (`record_secrets: false`), and manual OS undo instructions in `SECURITY.md`.

## [0.1.0] - 2026-11-30

### Added
- Initial DevDoor release featuring the local HTTPS proxy (`start`/`stop`/`up`/`down`/`list`/`doctor`/`uninstall`), local Root CA & SNI leaf certificates, macOS/Linux/Windows adapters, authenticated `devdoor share` streaming tunnel client, and Textual/SQLite WAL request inspector (`inspect`/`logs`).
