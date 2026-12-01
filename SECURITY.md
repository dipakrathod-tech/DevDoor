# Security Policy

DevDoor manages local TLS Root CAs, hosts entries, OS firewall port-forwarding rules, OAuth/API credentials, and outbound public tunnels. We take security reports seriously and appreciate responsible disclosure.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | Yes       |
| < 0.2   | No        |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Instead, please report them using one of the following private channels:

1. **GitHub Private Security Advisories (Preferred):**  
   Open an advisory at https://github.com/dipakrathod-tech/DevDoor/security/advisories/new
2. **Direct Email:**  
   Send details to `dipakrathod.tech@gmail.com` with the subject `[SECURITY] DevDoor: <short summary>`

### What to Include

- DevDoor version (`devdoor version`) and operating system / Python version
- Component affected (local HTTPS proxy, Root CA/trust store, platform firewall rules, tunnel client, inspector/replay, or CLI auth)
- Clear step-by-step reproduction instructions or proof-of-concept
- Potential impact (e.g., privilege escalation, credential disclosure, SSRF, cross-visitor cookie/header leak)

## Response & Disclosure Process

- We aim to acknowledge receipt of your report within **72 hours**.
- After triage, we will keep you updated as we verify the root cause, develop a fix, and prepare an advisory.
- Please allow reasonable time for a patched release before publishing details publicly. We are happy to credit reporters in release notes and the security advisory unless you prefer to remain anonymous.

## Security Architecture & Defaults

DevDoor applies defense-in-depth defaults across both local HTTPS proxying and public tunnel sharing:

- **TLS Enforcement on Remote Relays:** All non-loopback `--relay` / `DEVDOOR_RELAY_URL` / config relay endpoints must use `https://` (`wss://` for `/ws/tunnel`), and OAuth browser `auth_url` responses are strictly validated before opening a browser. Plaintext `http://` on non-loopback hosts is rejected unless explicitly opted in via `--allow-insecure-relay` or `DEVDOOR_ALLOW_INSECURE_RELAY=1`.
- **Safe Public Tunnel Defaults (`devdoor share`):**
  - Sensitive credentials can be supplied via `--token-stdin`, `--password-stdin`, or `DEVDOOR_SHARE_PASSWORD` to avoid leaking secrets in process arguments or shell history.
  - Public tunnel CORS disables credentialed arbitrary-origin reflection by default (`Access-Control-Allow-Origin: *` without `Allow-Credentials`); credentialed cross-origin requests require explicit `--cors-origin <origin>` entries.
  - Multiplexed streams enforce consumer-driven flow-control windows (`WINDOW_UPDATE`), bounded per-stream and global inbound queues, `max_concurrent_streams` caps, WebSocket message size limits (`64 KiB`), and `secrets`-backed jittered reconnect backoff.
- **Privacy-by-Default Traffic Capture (`inspector.db`):**
  - Sensitive headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`) are redacted to `[REDACTED]` at capture time by default (`record_secrets: false`, overridable via `--record-secrets` / `--no-record-secrets` or `devdoor config set record-secrets`).
  - `log_mode: minimal` strips request/response headers and body previews from persisted exchanges and `devdoor inspect`/`logs`; `log_mode: off` suppresses emission and persistence completely.
- **Control Plane & Replay Hardening:** `/_control/*` binds strictly to `127.0.0.1` with a `0600` per-run bearer token and a `2 MiB` JSON body cap. Local replay validates HTTP methods, header names/values, `1 MiB` body caps, safe loopback target paths, and blocks DevDoor's own internal control and proxy ports (`blocked_ports`).
- **OS Privilege, Containment & Safe Reset:** DevDoor never runs as root; elevation applies only to targeted OS calls (`hosts`, CA trust store, validated port-forwarding pairs). Sensitive state files (`auth.json`, `daemon.json`, `pf-token`, Root CA key, `inspector.db`) use `0600` permissions on POSIX. `devdoor reset` (and `devdoor uninstall`) supports `--dry-run`, skips untouched subsystems, matches only exact DevDoor-tagged `# devdoor` loopback lines and DevDoor-owned firewall rules (`com.devdoor` validated via `pfctl -vnf`, `DEVDOOR` `iptables`/`nft`, target-port-checked `netsh` rules), preserves local `~/.devdoor/ca/` files if any OS undo step fails so retry remains safe, and refuses symlinks, `$HOME`/ancestors, and system paths while removing only DevDoor-managed files inside custom `DEVDOOR_HOME` directories.
