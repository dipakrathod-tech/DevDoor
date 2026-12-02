# How-To Guides

Practical workflows for multi-service local HTTPS, CORS, webhook sharing, self-hosted relays, and request replay. See the [Configuration and CLI Reference](configuration-and-cli.md) for full schemas and flags.

## 1. Multi-Service Project with `devdoor.yaml`

Run a frontend app, backend API, and admin dashboard behind clean HTTPS domains with path-prefix routing:

```yaml
# devdoor.yaml
services:
  - name: app
    domain: myapp            # resolves to https://myapp.test (or myapp.localhost:10443 on Windows)
    port: 5173
    routes:
      - path: /api           # /api/users -> 127.0.0.1:8080/users (strip_prefix: true by default)
        port: 8080
      - path: /graphql       # keep /graphql intact upstream
        port: 8080
        strip_prefix: false

  - name: admin
    domain: admin
    port: 3001
    host: "::1"              # upstream listening exclusively on IPv6 loopback
```

Start all services in one command (optionally waiting up to `45s` for app servers to bind their ports):

```bash
devdoor up --wait --timeout 45s
```

Share just one service (including all of its path `routes`) publicly:

```bash
devdoor share app --subdomain myapp-demo --tui
```

Tear down only this project's domains when switching repositories:

```bash
devdoor down
```

---

## 2. Configuring CORS Safely

DevDoor separates **local development CORS** from **public tunnel CORS**:

- **Simple dev CORS (`--cors` / `cors: true`):**
  - On **local domains**, DevDoor reflects trusted local development origins (`http://localhost:*`, `*.localhost`, `*.test`, `*.local`, and your configured `default_tld`) with `Access-Control-Allow-Credentials: true`. Non-local third-party origins fall back to wildcard `Access-Control-Allow-Origin: *` without credentials.
  - On **public `devdoor share` tunnels**, `--cors` defaults to `Access-Control-Allow-Origin: *` **without** `Access-Control-Allow-Credentials` so cookies are never reflected blindly to untrusted sites.

- **Credentialed browser SPAs across origins (`--cors-origin`):**
  When a browser frontend (for example `https://app.example.com`) must send `Cookie` or `Authorization` headers to a shared tunnel with `credentials: "include"`, supply explicit allowlisted origins:

```bash
devdoor share --port 8080 \
  --cors-origin https://app.example.com \
  --cors-origin http://localhost:5173
```

To persist allowlisted origins globally across sessions:

```bash
devdoor config set cors-origins https://app.example.com,http://localhost:5173
```

> Disallowed `OPTIONS` preflight requests are forwarded cleanly to your upstream app rather than returning synthetic `204` responses, so your framework can still apply its own origin checks if desired.

---

## 3. Password-Protected Webhooks & Custom Domains

### Temporary Password-Protected Demo URLs

Avoid leaking passwords in shell history or `ps` output by passing the password via stdin or `DEVDOOR_SHARE_PASSWORD`:

```bash
printf '%s\n' 's3cr3t-demo' | devdoor share --port 3000 --password-stdin --ttl 2h
# or:
DEVDOOR_SHARE_PASSWORD='s3cr3t-demo' devdoor share --port 3000 --ttl 2h
```

Any random-subdomain tunnel (without password auth or a custom domain) displays a one-time interstitial on browser visits, while programmatic clients (`curl`, `fetch`/XHR, CORS preflights, WebSockets) skip it automatically. Tools or custom HTTP clients triggering the browser interstitial can also bypass it explicitly with:

```bash
curl -H "DevDoor-Skip-Browser-Warning: 1" https://brisk-otter.relay.dipakrathod.me/webhooks/stripe
```

### Verified Custom Domains

```bash
devdoor domain add hooks.example.com    # outputs TXT + CNAME/A DNS records
# ...create DNS records at your DNS provider...
devdoor domain verify hooks.example.com
devdoor share --port 8080 --domain hooks.example.com
```

---

## 4. Using Self-Hosted Relays (`devdoor-relay`) & Switching Relays

DevDoor supports both hosted relays and self-hosted [`devdoor-relay`](https://github.com/dipakrathod-tech/devdoor-relay) instances. Auth tokens in `~/.devdoor/auth.json` are strictly **scoped per canonical relay URL** so logging into one relay will never leak your token when passing `--relay <other-url>`.

### Switch Permanently via Global Config

```bash
devdoor config set relay https://relay.internal.example.com
devdoor login
devdoor share --port 3000
```

Reset back to the default relay at any time:

```bash
devdoor config unset relay
```

### One-Off Override or Local Development Relay

For non-loopback HTTP relays during controlled private testing, opt in explicitly:

```bash
devdoor login --relay http://10.0.0.5:8080 --allow-insecure-relay --token-stdin < token.txt
DEVDOOR_RELAY_URL=http://10.0.0.5:8080 DEVDOOR_ALLOW_INSECURE_RELAY=1 devdoor share --port 3000
```

Loopback relay URLs (`http://127.0.0.1:8080`, `http://localhost:8080`) work without `--allow-insecure-relay`.

### Headless CI Tunnels

Supply both `DEVDOOR_RELAY_URL` and `DEVDOOR_TOKEN` in CI without writing `~/.devdoor/auth.json`:

```bash
DEVDOOR_RELAY_URL=https://relay.internal.example.com \
DEVDOOR_TOKEN="$CI_RELAY_TOKEN" \
devdoor share --port 3000 --subdomain ci-preview-$PR_NUMBER --ttl 1h
```

---

## 5. Debugging Traffic, Privacy Modes & Local Replay

### Capture Verbosity & Secret Redaction

By default, `record_secrets` is `false`: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, and `X-Api-Key` are replaced with `[REDACTED]` before hitting disk in `~/.devdoor/inspector.db`.

- Opt in temporarily when debugging auth headers:
  ```bash
  devdoor share --port 8080 --record-secrets --tui
  ```
- Reduce capture footprint in high-volume endpoints:
  - `log_mode: minimal` — logs request method/path/status timing without headers or body previews (`devdoor start api -p 8080 --log-mode minimal`).
  - `log_mode: off` — skips event emission and `inspector.db` writes entirely.

### Inspecting, Exporting cURL & Replaying Webhooks

Because DevDoor stores up to `inspector_max_exchanges` (`1000` by default; body previews capped at `1 MiB`) in WAL-mode SQLite:

1. Live tail logs from a second terminal:
   ```bash
   devdoor logs --follow myapp
   ```
2. Open the interactive inspector even **after** closing `devdoor share`:
   ```bash
   devdoor inspect --domain myapp.test
   ```
3. Press `r` to replay a webhook payload against your restarted local server, `e` to edit headers/body before replaying, or `c` to copy the equivalent `cURL` command.
4. Clear captured history whenever needed:
   ```bash
   devdoor logs --flush
   ```
