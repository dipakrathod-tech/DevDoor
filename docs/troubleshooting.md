# Troubleshooting and Recovery

Start every diagnosis with DevDoor's built-in health checker:

```bash
devdoor doctor
# or machine-readable:
devdoor doctor --json
```

`devdoor doctor` probes six areas: `root-ca`, `ca-trust`, `port-forwarding`, `hosts`, `daemon`, and every configured `leaf:<domain>` certificate.

---

## 1. Browser & TLS Certificate Issues

### Firefox shows `SEC_ERROR_UNKNOWN_ISSUER` / Untrusted CA on macOS or Windows

Chromium browsers and Safari trust the OS Root store (`System.keychain` on macOS, User/Machine Root store on Windows), whereas Firefox uses its own NSS store unless configured to read OS enterprise roots:

1. Open `about:config` in Firefox.
2. Search for `security.enterprise_roots.enabled` and set it to `true`.
3. Restart Firefox and reload `https://myapp.test/`.

### Linux `curl` or Browsers Do Not Trust DevDoor CA

DevDoor installs `~/.devdoor/ca/rootCA.pem` as `devdoor.crt` into the first detected system trust directory:

| Distro Family | Anchor Directory | Refresh Command Run by DevDoor |
| --- | --- | --- |
| Debian / Ubuntu | `/usr/local/share/ca-certificates/devdoor.crt` | `sudo update-ca-certificates` |
| RHEL / Fedora | `/etc/pki/ca-trust/source/anchors/devdoor.crt` | `sudo update-ca-trust extract` |
| Arch Linux | `/etc/ca-certificates/trust-source/anchors/devdoor.crt` | `sudo trust extract-compat` |

- Note that Chrome/Chromium on Linux uses its own user NSS database (`~/.pki/nssdb`) and often ignores system anchor files. Import `~/.devdoor/ca/rootCA.pem` into Chrome (`Settings -> Privacy and security -> Security -> Manage certificates -> Authorities`) or with `certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "DevDoor Root CA" -i ~/.devdoor/ca/rootCA.pem`.

### Root CA Expired or Missing (`root-ca: fail` in `devdoor doctor`)

Run `devdoor reset` (preserves your login and inspector history), then re-run `devdoor start` or `devdoor up` so DevDoor mints and trusts a fresh 10-year ECDSA P-256 Root CA.

---

## 2. Port Forwarding, Firewall & Port Collisions

DevDoor listens unprivileged on `http-port` (`10080`) and `https-port` (`10443`) by default and redirects loopback `80/443` traffic there.

### Ports `10080`, `10443`, or `control_port` Already in Use

Check what holds the port, or relocate DevDoor's internal listener ports before starting:

```bash
devdoor stop
devdoor config set http-port 18080
devdoor config set https-port 18443
# Optionally pin a fixed control-port (default is auto / 0):
devdoor config set control-port 19000
devdoor up
```

Note that `http-port`, `https-port`, and non-zero `control-port` must all be distinct (`GlobalConfig` validates this automatically).

### macOS `pfctl` Conflict or Stale PF State

macOS Packet Filter rules live exclusively inside `/etc/pf.anchors/com.devdoor`, referenced from `/etc/pf.conf`, with a reference counter stored in `~/.devdoor/pf-token`:

- Inspect active rules:
  ```bash
  sudo pfctl -a com.devdoor -s nat
  sudo pfctl -s References
  ```
- VPN clients or macOS upgrades can overwrite `/etc/pf.conf` or disable PF. Re-apply cleanly with `devdoor up`, or inspect logs in `~/.devdoor/logs/daemon.log`.

### Linux Docker / VPN / `iptables` vs `nftables`

DevDoor prefers `iptables` (`-t nat` chain `DEVDOOR` jumped from `OUTPUT -o lo -d 127.0.0.1/32`) and falls back to `nft` (`table ip devdoor`).

- If `devdoor doctor` reports `port-forwarding: fail`, check active NAT rules:
  ```bash
  sudo iptables -t nat -L DEVDOOR -n -v   # iptables systems
  sudo nft list table ip devdoor          # nftables systems
  ```
- Ensure no earlier rule in `OUTPUT` intercepts `127.0.0.1:80/443` before DevDoor's jump rule.

### Windows `.localhost:10443` vs Elevated `.test`

- **Default (Zero-Admin):** Windows DevDoor defaults to `.localhost` (`https://myapp.localhost:10443`), which resolves to loopback via RFC 6761 without administrator rights and trusts the CA in the current user store (`certutil -user`).
- **Elevated `.test` Mode (Port 443 + `hosts`):** Requires an elevated Administrator terminal with either:
  ```powershell
  $env:DEVDOOR_WINDOWS_ELEVATED = "1"
  devdoor up
  ```
  or setting `devdoor config set tld test`. When configuring a non-`.localhost` domain under `default_tld=.localhost`, run `devdoor` in an elevated terminal so DevDoor can update `%SystemRoot%\System32\drivers\etc\hosts`, the LocalMachine Root CA store, and `netsh interface portproxy` (`80 -> http_port`, `443 -> https_port`).

### Upstream Runs Only on IPv6 (`[::1]`) or IPv4 (`127.0.0.1`)

Modern Node/Vite/Next.js builds sometimes bind exclusively to `::1` or `127.0.0.1`. If DevDoor returns `502 Bad Gateway` / `upstream unreachable` while your dev server is running:

```bash
devdoor start myapp --port 5173 --host ::1
# or set globally:
devdoor config set upstream-host ::1
```

---

## 3. Public Tunnel (`devdoor share`) & Relay Issues

### "No authentication credentials found" Even Though Already Logged In

Credentials in `~/.devdoor/auth.json` are **scoped to a single canonical relay URL**. If you pass `--relay https://other.example` or set `DEVDOOR_RELAY_URL`, DevDoor intentionally withholds credentials saved for another relay. Run `devdoor login --relay https://other.example` or export `DEVDOOR_TOKEN`.

### "Refusing insecure http:// relay URL"

Non-loopback relays must use `https://` (`wss://`). For isolated private HTTP relays, opt in explicitly:

```bash
devdoor share --port 3000 --relay http://10.0.0.5:8080 --allow-insecure-relay
# or DEVDOOR_ALLOW_INSECURE_RELAY=1
```

### Terminal Tunnel Close Codes

When `devdoor-relay` closes a tunnel permanently instead of triggering DevDoor's auto-reconnect loop, DevDoor exits with the close code:

- `4000` (`CLOSE_TTL_EXPIRED`): `--ttl` lifetime elapsed.
- `4001` (`CLOSE_TUNNEL_DROPPED`): Tunnel disconnected or force-removed remotely (e.g., via `devdoor domain remove --force`).
- `4002` (`CLOSE_AUTH_REVOKED`): Bearer token expired or revoked; re-run `devdoor login`.
- `4003` (`CLOSE_PROTOCOL_ERROR`): Wire protocol version (`PROTOCOL_VERSION = 1`), handshake, or frame size violation (exceeding `64 KiB` WebSocket/data chunk limits or `1 MiB` control payload limits).

### Replaying Large Requests (`> 1 MiB`) Fails in Inspector

`InspectorStore` caps captured request/response body previews at `1 MiB` (`1,048,576` bytes) to keep SQLite responsive and avoid stalling streaming responses. Replaying a truncated request requires supplying a replacement body via the **Edit & Replay** modal (`e` in `devdoor inspect`).

---

## 4. Safely Undoing All System Changes (`reset` & Manual Fallback)

Always revert OS changes **before** uninstalling the `devdoor` CLI package:

```bash
devdoor reset --dry-run   # preview exact changes without touching OS or files
devdoor reset             # remove OS CA trust, # devdoor hosts, firewall rules, and local CA/domains
                          # (keeps auth.json, global config.yaml preferences, and inspector.db)
devdoor reset --all       # same as `devdoor uninstall`: also removes ~/.devdoor runtime files
```

If an OS step fails (e.g., cancelled `sudo` prompt), `devdoor reset` keeps `~/.devdoor/ca/` intact so retrying `devdoor reset` always works. It also refuses symlinked `DEVDOOR_HOME`, `$HOME`, system directories, and `tempdir`.

### Manual Cleanup (If CLI Binary Was Already Removed)

- **macOS:**
  ```bash
  # Remove only '# devdoor' lines from /etc/hosts
  sudo sed -i '' '/# devdoor$/d' /etc/hosts
  # Remove com.devdoor anchor lines from /etc/pf.conf, then validate and reload
  sudo sed -i '' '/com\.devdoor/d' /etc/pf.conf
  sudo rm -f /etc/pf.anchors/com.devdoor
  sudo pfctl -a com.devdoor -F all
  sudo pfctl -vnf /etc/pf.conf && sudo pfctl -f /etc/pf.conf
  sudo security delete-certificate -t -c "DevDoor Root CA" /Library/Keychains/System.keychain
  ```
- **Linux:**
  ```bash
  sudo sed -i '/# devdoor$/d' /etc/hosts
  # Debian/Ubuntu:
  sudo rm -f /usr/local/share/ca-certificates/devdoor.crt && sudo update-ca-certificates --fresh
  # RHEL/Fedora: sudo rm -f /etc/pki/ca-trust/source/anchors/devdoor.crt && sudo update-ca-trust extract
  # Arch: sudo rm -f /etc/ca-certificates/trust-source/anchors/devdoor.crt && sudo trust extract-compat
  # Firewall cleanup (run whichever applies):
  sudo iptables -t nat -D OUTPUT -o lo -d 127.0.0.1/32 -j DEVDOOR 2>/dev/null || true
  sudo iptables -t nat -F DEVDOOR 2>/dev/null || true
  sudo iptables -t nat -X DEVDOOR 2>/dev/null || true
  sudo nft delete table ip devdoor 2>/dev/null || true
  ```
- **Windows (PowerShell):**
  ```powershell
  # Standard .localhost mode:
  certutil -user -delstore Root "DevDoor Root CA"
  # Elevated .test mode (Administrator PowerShell):
  certutil -delstore Root "DevDoor Root CA"
  # Remove only '# devdoor' loopback lines from hosts:
  $hosts = "$env:SystemRoot\System32\drivers\etc\hosts"
  (Get-Content $hosts) | Where-Object { $_ -notmatch '^(127\.0\.0\.1|::1)\s+\S+\s+#\s*devdoor\s*$' } | Set-Content $hosts
  netsh interface portproxy delete v4tov4 listenaddress=127.0.0.1 listenport=80
  netsh interface portproxy delete v4tov4 listenaddress=127.0.0.1 listenport=443
  ```
- Finally, delete `~/.devdoor` (or `$DEVDOOR_HOME`) once OS cleanup succeeds.
