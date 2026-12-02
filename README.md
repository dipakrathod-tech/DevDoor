<h1 align="center">DevDoor</h1>

<p align="center">
  Local HTTPS domains, streaming tunnels, and built-in TUI request replay—100% open-source in Python.
</p>

<p align="center">
  <a href="https://github.com/dipakrathod-tech/DevDoor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/dipakrathod-tech/DevDoor/ci.yml?branch=main&style=flat-square&label=CI" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.15%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.15+">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-111827?style=flat-square" alt="Platform">
  <a href="https://github.com/dipakrathod-tech/devdoor-relay"><img src="https://img.shields.io/badge/relay-open%20source-16a34a?style=flat-square" alt="Open Source Relay"></a>
</p>

```text
myapp.test        → localhost:3000
myapp.test/api    → localhost:8080
dashboard.test    → localhost:5173
share --port 3000 → https://brisk-otter.relay.dipakrathod.me  (streaming SSE + WebSockets + replay)
```

## Why DevDoor?

- **Both sides open-source:** Pair the CLI with the self-hostable [`devdoor-relay`](https://github.com/dipakrathod-tech/devdoor-relay) server—no closed relay or paywalled vanity subdomains, custom domains, passwords, or TTLs.
- **True streaming & WebSockets:** Multiplexes HTTP body chunks, SSE/LLM streams, and WebSockets (Vite/Next.js HMR) over a single backpressure-controlled connection instead of buffering entire payloads in memory.
- **Built-in TUI Inspector & Replay:** Inspect live headers and bodies, copy as `cURL`, and replay captured webhooks locally even after closing a tunnel (`devdoor inspect`).
- **Cross-platform:** Trusted local `.test` HTTPS on macOS and Linux, plus zero-admin `*.localhost` mode (and optional elevated `.test`) on Windows.

## Installation

Requires **Python 3.15+** and [`uv`](https://docs.astral.sh/uv/) (or `pipx`):

```bash
uv tool install devdoor
# or: pipx install devdoor
```

Or run from a source checkout:

```bash
git clone https://github.com/dipakrathod-tech/DevDoor.git
cd DevDoor
uv sync
uv run devdoor --help
```

## Quick Start

Map a local app to a trusted HTTPS domain:

```bash
devdoor start myapp --port 3000
# https://myapp.test → localhost:3000
```

Expose a local server (or multi-route project) to the internet:

```bash
devdoor share --port 3000
# https://brisk-otter.relay.dipakrathod.me → localhost:3000
```

## Local HTTPS Domains

Start and stop local domains with automatic Root CA trust and per-domain SNI TLS certificates:

```bash
devdoor start myapp --port 3000
devdoor start api --port 8080
devdoor start myapp --port 3000 --wait --timeout 15s   # wait until upstream listens
devdoor stop myapp                                      # stop one domain
devdoor stop                                            # stop all domains
```

Bare names default to `.test` on macOS/Linux (or `.localhost` in zero-admin Windows mode; override globally with `devdoor config set default-tld ...`). You can specify any custom TLD or upstream host explicitly:

```bash
devdoor start app.loc --port 3000                 # https://app.loc -> 127.0.0.1:3000
devdoor start my.demo --port 4000 --host ::1      # https://my.demo -> [::1]:4000
```

> **Note:** Avoid `.local`—it is reserved for mDNS and can cause slow DNS lookups on macOS and Linux.

Route multiple URL paths under one domain:

```bash
devdoor start myapp --port 3000 --route /api=8080 --route /ws=9000 --cors
devdoor start myapp --port 3000 --no-cors
```

Or declare services in `devdoor.yaml` (or `.devdoor.yaml`) at your project root:

```yaml
services:
  - domain: myapp
    port: 3000
    routes:
      - path: /api
        port: 8080
  - domain: dashboard
    port: 5173
log_mode: full   # full | minimal | off
cors: true       # inject dev CORS headers on proxied responses
```

```bash
devdoor up                             # start all project services
devdoor up --config /path/to/devdoor.yaml
devdoor down                           # stop project services only
```

## Internet Sharing & Self-Hosting

By default, DevDoor connects to the official hosted relay at `https://relay.dipakrathod.me`—override it anytime with `--relay`, `DEVDOOR_RELAY_URL`, or `devdoor config set relay` to point at your own self-hosted `devdoor-relay` server.

Authenticate via browser OAuth (`GitHub` / `OIDC`) or an API token, then share a local port or a `devdoor.yaml` multi-route service:

```bash
devdoor login                                         # browser OAuth device flow
devdoor login --token dd_your_api_token               # headless / CI / self-hosted token
printf '%s\n' "$DEVDOOR_TOKEN" | devdoor login --token-stdin  # read token without shell history
devdoor logout                                        # clear stored local credentials
devdoor config set relay https://tunnel.example.com   # point to your own devdoor-relay
devdoor config set upstream-host ::1                  # default upstream host (default: 127.0.0.1)
devdoor config set control-port 19500                 # fixed loopback control port (0 = ephemeral)
devdoor config set connect-timeout 5.0                # upstream TCP connect timeout (seconds)
devdoor config set max-exchanges 1000                 # bounded inspector.db history size
devdoor config set cors-origins https://app.example.com  # default public CORS allowlist
devdoor config unset cors-origins                     # clear optional setting back to default
devdoor config set record-secrets false               # default: redact Cookie/Authorization at capture
devdoor config show                                   # inspect current config & relay source

devdoor share --port 3000                             # random subdomain
devdoor share myapp                                   # share multi-route devdoor.yaml service
devdoor share --port 3000 --host ::1                  # forward tunnel traffic to non-IPv4 loopback
devdoor share --port 3000 --subdomain demo            # reserved vanity subdomain
devdoor share --port 3000 --password-stdin            # read Basic Auth passphrase from stdin (or DEVDOOR_SHARE_PASSWORD)
devdoor share --port 3000 --ttl 30m                   # auto-expire after 30 minutes
devdoor share --port 3000 --domain api.example.com    # verified custom domain
devdoor share --port 3000 --preserve-host             # preserve incoming public Host header
devdoor share --port 3000 --cors                      # non-credentialed wildcard CORS (*)
devdoor share --port 3000 --cors-origin https://app.example.com  # credentialed CORS allowlist
devdoor share --port 3000 --tui                       # live Textual inspector during share
devdoor list --relay https://tunnel.example.com       # inspect local domains + relay tunnels
```

Non-loopback relay endpoints require `https://` (`wss://` for `/ws/tunnel`) by default; pass `--allow-insecure-relay` (or set `DEVDOOR_ALLOW_INSECURE_RELAY=1`) only on trusted private networks. Captured traffic in `inspector.db` respects `log_mode` (`full` / `minimal` / `off`) and redacts `Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, and `X-Api-Key` headers at capture time unless `--record-secrets` or `devdoor config set record-secrets true` is enabled.

Manage verified custom domains and reserved vanity subdomains:

```bash
devdoor domain add api.example.com
devdoor domain verify api.example.com
devdoor domain list
devdoor domain remove api.example.com

devdoor subdomain list
devdoor subdomain release demo
```

### Browser Warning Gate

Random-subdomain tunnels display a one-time interstitial notice on browser page loads to protect shared relay domains. It is skipped automatically for vanity subdomains, custom domains, password-protected tunnels, and programmatic HTTP clients (`curl`, webhooks, `fetch`/XHR, CORS preflights, WebSockets). Browser-like scripts can also bypass it explicitly:

```bash
curl -H "DevDoor-Skip-Browser-Warning: 1" https://brisk-otter.relay.dipakrathod.me/
```

## Request Inspector, Logs & Diagnostics

```bash
devdoor inspect                        # launch Textual TUI inspector & local replay
devdoor inspect --domain myapp.test    # filter exchanges to one domain
devdoor list                           # list local domains + active tunnels (alias: ls)
devdoor list --json

devdoor logs                           # view captured access logs
devdoor logs --follow myapp            # tail logs for one domain (-f)
devdoor logs --flush                   # clear stored logs from inspector.db

devdoor doctor                         # verify CA, trust store, port forwarding, hosts, certs
devdoor reset --dry-run                # preview OS cleanup without modifying files
devdoor reset                          # safely undo OS changes & domains (keeps login & inspector.db)
devdoor reset --all                    # also remove auth.json, config.yaml, and inspector.db
devdoor upgrade                        # upgrade devdoor via uv/pipx/pip (alias: update)
devdoor version                        # print version and Python runtime (or -v / --version)
devdoor uninstall                      # full OS undo + remove DevDoor files under ~/.devdoor
```

### Safely Undoing System Changes (`reset` / Manual Fallback)

Always run `devdoor reset` (or `devdoor uninstall`) **before** removing the package with `uv tool uninstall devdoor` or `pip uninstall devdoor`. `devdoor reset` probes each subsystem first, validates `/etc/pf.conf` before reloading on macOS, only deletes `# devdoor` entries in `/etc/hosts` and DevDoor-owned port-forwarding rules, and preserves `~/.devdoor/ca/` if an OS step fails so you can retry cleanly.

If you already removed the CLI binary before resetting:

- **macOS:** Remove `# devdoor` lines from `/etc/hosts`, remove `com.devdoor` anchor lines from `/etc/pf.conf`, delete `/etc/pf.anchors/com.devdoor`, run `sudo pfctl -a com.devdoor -F all && sudo pfctl -vnf /etc/pf.conf && sudo pfctl -f /etc/pf.conf`, and run `sudo security delete-certificate -t -c "DevDoor Root CA" /Library/Keychains/System.keychain`.
- **Linux:** Remove `# devdoor` lines from `/etc/hosts`, delete `/usr/local/share/ca-certificates/devdoor.crt` (or `/etc/pki/ca-trust/source/anchors/devdoor.crt`) and refresh trust (`sudo update-ca-certificates --fresh` or `sudo update-ca-trust extract`), and delete only the `DEVDOOR` `iptables -t nat` chain or `ip devdoor` `nft` table.
- **Windows:** Run `certutil -user -delstore Root "DevDoor Root CA"`, remove `# devdoor` lines from `%SystemRoot%\System32\drivers\etc\hosts`, and delete DevDoor `netsh interface portproxy` rules (`connectport=10080` / `10443`) if elevated `.test` mode was used.

## Documentation

Browse the full client documentation index in [docs/README.md](docs/README.md):

- [Configuration & CLI Reference](docs/configuration-and-cli.md) — Environment variables, `~/.devdoor` state layout, `devdoor config` keys, `devdoor.yaml` schema, CLI flags, and TUI keybindings
- [How-To Guides](docs/guides.md) — Multi-service setups, CORS recipes, password-protected webhooks, targeting custom relays, and request replay workflows
- [Architecture](docs/architecture.md) — Client module boundaries, daemon/tunnel traffic flows, wire framing, and privacy design
- [Troubleshooting & Recovery](docs/troubleshooting.md) — `devdoor doctor` diagnostics, browser/OS trust notes, firewall/port conflicts, and safe reset / manual cleanup
- [Architecture Decision Records (ADRs)](docs/decisions/) — Client design decisions (`ADR-001`–`ADR-006`)

## Contributing

Contributions are welcome! Please read the [Contributing Guide](CONTRIBUTING.md), follow the [Code of Conduct](CODE_OF_CONDUCT.md), and adhere to [CONSTRAINTS.md](CONSTRAINTS.md).

```bash
git clone https://github.com/dipakrathod-tech/DevDoor.git
cd DevDoor
uv sync

./scripts/check.sh fast        # pyright strict, ruff, import-linter, floor guard
./scripts/check.sh task        # fast checks + pytest coverage (>= 80% changed lines) + bandit
./scripts/check.sh full        # task checks + pip-audit (+ gitleaks if installed)
```

## Security

Please report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md) rather than opening a public issue.

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Dipak Rathod.
