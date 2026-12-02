# Configuration and CLI Reference

This reference documents every environment variable, configuration schema, runtime state file, CLI subcommand, and TUI keybinding implemented in DevDoor.

> Looking for workflow examples instead? See [How-To Guides](guides.md). For OS diagnostics and undo steps, see [Troubleshooting](troubleshooting.md).

## Environment Variables

| Variable | Purpose | Precedence / Notes |
| --- | --- | --- |
| `DEVDOOR_HOME` | Override runtime directory (default: `~/.devdoor`) | Applied across daemon, CLI, config, certs, auth, and `inspector.db`. Symlinks and unsafe system roots are rejected by `reset` / `uninstall`. |
| `DEVDOOR_RELAY_URL` | Override relay server base URL | Precedence: `--relay` > `DEVDOOR_RELAY_URL` > `config.yaml` (`relay_url`) > `auth.json` (`relay_url`) > `https://relay.dipakrathod.me` (official default). |
| `DEVDOOR_TOKEN` | Static or CI relay bearer token | Precedence: `DEVDOOR_TOKEN` > `auth.json` token matching the active relay URL. |
| `DEVDOOR_SHARE_PASSWORD` | HTTP Basic Auth password for `devdoor share` | Used if `--password` / `--password-stdin` is omitted. Must not be empty or whitespace-only when set. |
| `DEVDOOR_ALLOW_INSECURE_RELAY` | Allow plaintext `http://` / `ws://` on non-loopback relays | Truthy values (`1`, `true`, `yes`, `on`); equivalent to `--allow-insecure-relay`. Loopback relays (`localhost`, `*.localhost`, `127.0.0.1`, `::1`) always permit `http://`. |
| `DEVDOOR_WINDOWS_ELEVATED` | Enable elevated `.test` + `hosts` + `netsh` mode on Windows | Truthy values (`1`, `true`, `yes`); also enabled automatically when `default-tld` is set to something other than `localhost` (for example `test`). |

---

## Runtime Directory Layout (`~/.devdoor` / `$DEVDOOR_HOME`)

DevDoor creates runtime directories with `0700` permissions and sensitive files with `0600` permissions on POSIX systems:

| Path | Purpose | Retained by `devdoor reset` |
| --- | --- | --- |
| `config.yaml` | Global preferences (`GlobalConfig`) and registered `domains` | Yes (`domains` cleared; global settings preserved) |
| `config.lock` | Cross-process lock (`fcntl.flock` on POSIX, `msvcrt.locking` on Windows) | Removed |
| `auth.json` | Relay credentials (`token`, `name`, `email`, `relay_url`) | Yes (removed only by `devdoor logout`, `reset --all`, or `uninstall`) |
| `daemon.json` | Running daemon PID, `127.0.0.1` control URL, and per-run bearer token | Removed |
| `inspector.db` (+ `-wal`, `-shm`) | SQLite WAL capture history (`inspector.db`) | Yes (removed only by `logs --flush`, `reset --all`, or `uninstall`) |
| `ca/rootCA.pem`, `ca/rootCA-key.pem` | Local 10-year ECDSA P-256 Root CA certificate & private key | Removed after OS cleanup succeeds |
| `ca/leaves/<host>.pem`, `<host>-key.pem` | 1-year SAN leaf certificates signed on demand by DevDoor Root CA | Removed after OS cleanup succeeds |
| `logs/daemon.log` | Detached local proxy daemon stdout/stderr log | Retained unless `reset --all` / `uninstall` |
| `pf-token` | macOS `pfctl -E` reference token (POSIX `0600`) | Removed on cleanup |

---

## Global Configuration (`devdoor config`)

Global settings live in `~/.devdoor/config.yaml` and are managed atomically under `config.lock`.

```bash
devdoor config show [--json]
devdoor config set <key> <value> [--allow-insecure-relay]
devdoor config unset <key>
```

| Canonical Key | CLI Aliases | Default | Bounds / Accepted Values | Unsettable |
| --- | --- | --- | --- | --- |
| `relay-url` | `relay` | `https://relay.dipakrathod.me` (official default; overridable) | Valid `https://` or loopback `http://` URL (or non-loopback `http://` with `--allow-insecure-relay`) | Yes (`unset` or `none`/`null`/`default`/`""`) |
| `default-tld` | `tld` | Platform default (`.test` on macOS/Linux; `.localhost` on un-elevated Windows) | Single DNS label (`test`, `.localhost`, `dev`, etc.; normalized with leading `.`) | Yes (`unset` or clear token) |
| `log-mode` | — | `full` | `full`, `minimal`, `off` | No |
| `cors` | — | `false` | Boolean (`true`/`1`/`yes`/`on` or `false`/`0`/`no`/`off`) | No |
| `cors-origins` | — | `[]` | Comma-separated `http(s)://host[:port]` browser origins | Yes (`unset` or clear token) |
| `record-secrets` | — | `false` | Boolean (when `false`, redacts `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`) | No |
| `http-port` | — | `10080` | Integer `1..65535`; must differ from `https-port` and non-zero `control-port` | No |
| `https-port` | — | `10443` | Integer `1..65535`; must differ from `http-port` and non-zero `control-port` | No |
| `control-port` | — | `0` (`auto`) | `0`/`auto`/`default` (ephemeral loopback port) or `1..65535` distinct from HTTP/HTTPS ports | No |
| `upstream-host` | — | `127.0.0.1` | Hostname, IPv4, or IPv6 literal (`::1` or `[::1]`) | No |
| `connect-timeout-seconds` | `timeout`, `connect-timeout` | `5.0` | Float `(0, 300]` seconds for local upstream connects | No |
| `inspector-max-exchanges` | `max-exchanges` | `1000` | Integer `1..100000` retained rows in `inspector.db` | No |

> Changing `http-port`, `https-port`, `control-port`, `upstream-host`, `connect-timeout-seconds`, `cors-origins`, or `record-secrets` on an already running local proxy requires restarting the daemon (`devdoor stop && devdoor up`) if listeners or forwarding rules need rebinding.

---

## Project Configuration (`devdoor.yaml` / `.devdoor.yaml`)

When `--config` is omitted, `devdoor up`, `devdoor down`, and `devdoor share` search upward from the current directory for `devdoor.yaml` or `.devdoor.yaml`. Unknown YAML keys are rejected (`extra="forbid"`).

```yaml
# Optional project defaults (inherit global config if omitted)
log_mode: full         # full | minimal | off
cors: false            # true | false

services:
  - name: web          # optional selector for `devdoor share <name>`
    domain: myapp      # bare label uses default_tld (e.g. myapp.test)
    port: 3000         # required, 1..65535
    host: 127.0.0.1    # optional; supports IPv6 e.g. "::1"
    cors: false        # optional per-service override
    log_mode: full     # optional per-service override
    routes:            # optional longest-prefix segment-safe routes
      - path: /api
        port: 8080
        host: 127.0.0.1    # optional route upstream override
        strip_prefix: true # true strips /api -> /...; false preserves /api/...
```

### Route Matching Semantics

- Routes match the **longest path prefix** on path segment boundaries: `/api` matches `/api` and `/api/users`, but does **not** match `/apiv2`.
- With `strip_prefix: true` (default), `/api/users?page=2` is forwarded upstream as `/users?page=2`. With `strip_prefix: false`, it is forwarded unchanged as `/api/users?page=2`.
- In `devdoor.yaml`, global config defaults (`log_mode`, `cors`, `upstream_host`, `default_tld`) are inherited whenever the field is omitted.

---

## CLI Command Reference

### Local HTTPS Domains

- `devdoor start <name> --port <port> [OPTIONS]`
  - Expose a local port on a trusted local domain. Bare labels append `default_tld`.
  - `--port`, `-p <int>` (required): Local upstream TCP port (`1..65535`).
  - `--host <str>`: Upstream hostname or IP (defaults to global `upstream-host`).
  - `--route`, `-r <str>` (repeatable): Additional path route `'/prefix=port'` (for example `-r '/api=8080'`).
  - `--cors / --no-cors`: Override development CORS headers.
  - `--log-mode <full|minimal|off>`: Capture verbosity for this domain.
  - `--wait`, `-w`: Wait for configured upstream ports before returning (default `30s`).
  - `--timeout <duration>`: Upstream wait timeout (requires `--wait`, e.g. `15s`, `1m`, `1h30m`).
- `devdoor stop [name]`
  - Unregister one domain (`devdoor stop myapp`), or omit `name` to stop all domains and shut down the background proxy daemon.
- `devdoor up [--config/-c <path>] [--wait/-w] [--timeout <duration>]`
  - Register and start all services from `devdoor.yaml` / `.devdoor.yaml`.
- `devdoor down [--config/-c <path>]`
  - Unregister only the domains declared in the project's `devdoor.yaml` / `.devdoor.yaml` (stops daemon automatically if none remain).
- `devdoor list [--json] [--relay <url>] [--allow-insecure-relay]` (alias: `devdoor ls`)
  - Show registered local domains, live health status, and active public tunnels on the resolved relay.
- `devdoor doctor [--json]`
  - Verify `root-ca`, `ca-trust`, `port-forwarding` + TCP ingress, `hosts` entries, background `daemon` liveness, and `leaf:<domain>` certificates. Returns non-zero if any check fails.
- `devdoor reset [--all] [--dry-run] [--yes/-y]`
  - Revert DevDoor OS changes (stop daemon, remove port forwarding, remove `# devdoor` hosts entries, untrust Root CA, remove CA/leaf certs, clear registered domains). Keeps `auth.json`, global config preferences, and `inspector.db` unless `--all` is passed.
- `devdoor uninstall [--dry-run] [--yes/-y]`
  - Equivalent to `devdoor reset --all`: removes OS modifications and deletes DevDoor runtime files under `$DEVDOOR_HOME`.

### Public Tunnels, Relay Auth & Domains

- `devdoor login [--token <tok> | --token-stdin] [--provider <name>] [--relay <url>] [--allow-insecure-relay]`
  - Browser device-poll OAuth (`--provider github` / `oidc`) or non-interactive static token login. Stores credentials in `~/.devdoor/auth.json` scoped to the canonical relay URL.
- `devdoor logout`
  - Delete `~/.devdoor/auth.json`.
- `devdoor share [service] [OPTIONS]`
  - Run an interactive streaming public tunnel over WebSocket (`WSS`) backed by the in-process router and forwarder (no local daemon or admin privileges required).
  - `[service]`: Service name, short label, or domain from `devdoor.yaml` (auto-selected if the project defines only one service). Cannot be combined with `--port`.
  - `--port`, `-p <int>`: Expose a single local port directly without `devdoor.yaml`.
  - `--host <str>`: Upstream hostname or IP override.
  - `--config`, `-c <path>`: Explicit path to `devdoor.yaml` / `.devdoor.yaml`.
  - `--subdomain`, `-s <name>`: Request a reserved vanity subdomain.
  - `--domain`, `-d <fqdn>`: Expose via a verified custom domain (cannot be combined with `--subdomain`).
  - `--password <str>` / `--password-stdin`: Protect the public URL with HTTP Basic Auth (or set `DEVDOOR_SHARE_PASSWORD`).
  - `--ttl <duration>`: Tunnel lifetime (e.g. `30m`, `2h`, `1d`).
  - `--relay <url>` / `--allow-insecure-relay`: Target a specific relay URL.
  - `--preserve-host`: Forward incoming public `Host` header to upstream instead of rewriting to the target domain.
  - `--cors / --no-cors`: Inject or suppress public development CORS headers.
  - `--cors-origin <origin>` (repeatable): Explicit browser `Origin` allowed for credentialed public CORS.
  - `--record-secrets / --no-record-secrets`: Override global `record-secrets` setting during the tunnel session.
  - `--tui`: Launch the interactive split-pane Textual Inspector alongside the active tunnel.
- `devdoor domain add <fqdn> [--relay <url>] [--allow-insecure-relay] [--json]`
  - Claim a custom domain and print DNS `TXT` + `CNAME` / `A` verification records.
- `devdoor domain verify <fqdn> [--relay <url>] [--allow-insecure-relay] [--json]`
  - Trigger DNS verification on the relay.
- `devdoor domain list [--relay <url>] [--allow-insecure-relay] [--json]`
  - List custom domains attached to your relay account.
- `devdoor domain remove <fqdn> [--force/-f] [--yes/-y] [--relay <url>] [--allow-insecure-relay]`
  - Delete a custom domain (`--force` disconnects active tunnels).
- `devdoor subdomain list [--relay <url>] [--allow-insecure-relay] [--json]`
  - List reserved vanity subdomains on your account.
- `devdoor subdomain release <name> [--relay <url>] [--allow-insecure-relay]`
  - Release a reserved vanity subdomain back to the pool.

### Inspector, Logs & Maintenance

- Global CLI options: `-h` / `--help` on any command or subcommand group; `-v`, `-V`, or `--version` at root (`devdoor -v`).
- `devdoor inspect [--domain/-d <host>] [--limit/-n <int>]`
  - Launch the Textual split-pane traffic inspector and local request replay UI (default `--limit 200`).
- `devdoor logs [domain] [--follow/-f] [--flush] [--yes/-y] [--limit/-n <int>]`
  - Print recent captured exchanges (default `--limit 50`), tail live traffic (`-f`) via daemon WebSocket or WAL polling, or truncate `inspector.db` (`--flush`).
- `devdoor version` (or `devdoor -v` / `-V` / `--version`)
  - Print installed DevDoor and Python versions.
- `devdoor upgrade [--check]` (alias: `devdoor update`)
  - Upgrade via `uv tool upgrade devdoor`, `pipx upgrade devdoor`, or `pip install -U devdoor` (`--check` prints the command only).

### Inspector TUI Keybindings

| Key | Action |
| --- | --- |
| `/` | Focus filter bar (filter by path, method, host, or status) |
| `Esc` | Return focus to exchange table |
| `r` | Replay selected request against local upstream |
| `e` | Open Edit & Replay modal (modify headers and request body) |
| `c` | Copy equivalent `cURL` command |
| `s` | Toggle redacted secret header visibility in detail view |
| `x` | Clear `inspector.db` capture history (with confirmation modal) |
| `q` | Quit Inspector UI |
