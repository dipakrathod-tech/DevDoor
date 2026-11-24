<h1 align="center">DevDoor</h1>

<p align="center">
  Local HTTPS domains, streaming tunnels, and built-in TUI request replay—100% open-source in Python.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.15%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.15+">
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-111827?style=flat-square" alt="Platform">
  <img src="https://img.shields.io/badge/relay-open%20source-16a34a?style=flat-square" alt="Open Source Relay">
</p>

```text
myapp.test        → localhost:3000
myapp.test/api    → localhost:8080
dashboard.test    → localhost:5173
share --port 3000 → https://brisk-otter.devdoor.dev  (streaming SSE + WebSockets + replay)
```

## Why DevDoor?
- **Both sides open-source:** Run the client with the self-hostable [`devdoor-relay`](https://github.com/dipakrathod-tech/devdoor-relay) behind Caddy + PostgreSQL—no closed server or paywalled subdomains, custom domains, passwords, or TTLs.
- **True streaming & WebSockets:** Multiplexes HTTP body chunks, SSE/LLM streams, and WebSockets (Vite/Next.js HMR) over one connection with backpressure instead of buffering entire requests in memory.
- **Built-in TUI Inspector & Replay:** Inspect live headers and payloads, export `cURL`, and replay webhooks locally even after closing a tunnel (`devdoor inspect`).
- **Cross-platform:** Full local `.test` HTTPS on macOS and Linux, plus zero-admin `*.localhost` mode (and optional `.test`) on Windows.

## Install

> **Note:** Not yet published on PyPI — install from source until the first PyPI release.

Requires **Python 3.15+** and [`uv`](https://docs.astral.sh/uv/) (or `pipx`):

```bash
uv tool install devdoor
```

Or install from source:

```bash
git clone https://github.com/dipakrathod-tech/DevDoor.git
cd DevDoor
uv sync
```

## Quick Start

Map a local project to a trusted HTTPS domain:

```bash
devdoor start myapp --port 3000
# https://myapp.test → localhost:3000
```

Expose a local server (or multi-route project) to the internet:

```bash
devdoor share --port 3000
# https://brisk-otter.devdoor.dev → localhost:3000
```

## Local HTTPS Domains

Start or stop local domains with automatic Root CA trust and per-domain TLS certificates:

```bash
devdoor start myapp --port 3000
devdoor start api --port 8080
devdoor start myapp --port 3000 --wait --timeout 15s   # wait until upstream listens
devdoor stop myapp                                      # stop one domain
devdoor stop                                            # stop all domains
```

Bare names default to `.test` on macOS/Linux (or `.localhost` in zero-admin Windows mode). Specify any TLD explicitly:

```bash
devdoor start app.loc --port 3000     # https://app.loc → localhost:3000
devdoor start my.demo --port 4000     # https://my.demo → localhost:4000
```

> **Note:** Avoid `.local` — it is reserved for mDNS and can cause slow DNS lookups on macOS/Linux.

Route multiple URL paths on one domain:

```bash
devdoor start myapp --port 3000 --route /api=8080 --route /ws=9000 --cors
```

Or define all services in `devdoor.yaml` at your project root:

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

Authenticate via browser OAuth (`GitHub` / `OIDC`) or an API token, then share a single port or an entire `devdoor.yaml` multi-route service:

```bash
devdoor login                                         # browser OAuth device flow
devdoor login --token dd_your_api_token               # headless / CI / self-hosted token
devdoor config set relay https://tunnel.example.com   # point to your own devdoor-relay

devdoor share --port 3000                             # random subdomain
devdoor share myapp                                   # share multi-route devdoor.yaml service
devdoor share --port 3000 --subdomain demo            # reserved vanity subdomain
devdoor share --port 3000 --password secret           # Argon2-protected tunnel
devdoor share --port 3000 --ttl 30m                   # auto-expire after 30 minutes
devdoor share --port 3000 --domain api.example.com    # verified custom domain
devdoor share --port 3000 --tui                       # live Textual inspector during share
```

Manage custom domains and reserved vanity subdomains:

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
curl -H "DevDoor-Skip-Browser-Warning: 1" https://brisk-otter.devdoor.dev/
```

## Request Inspector, Logs & Diagnostics

```bash
devdoor inspect                # launch Textual TUI inspector & local replay
devdoor list                   # list local domains + active tunnels (alias: ls)
devdoor list --json

devdoor logs                   # view captured access logs
devdoor logs --follow myapp    # tail logs for one domain (-f)
devdoor logs --flush           # clear stored logs

devdoor doctor                 # verify CA, trust store, port forwarding, hosts, certs
devdoor upgrade                # upgrade devdoor to latest release (alias: update)
devdoor version                # print installed version
devdoor uninstall              # remove CA, trust, hosts entries, firewall rules, ~/.devdoor
```

## Contributing & Development

```bash
git clone https://github.com/dipakrathod-tech/DevDoor.git
cd DevDoor
uv sync

./scripts/check.sh fast        # pyright, ruff, import boundaries, floor guard
./scripts/check.sh task        # fast checks + pytest + >=80% changed-line coverage + bandit
```
