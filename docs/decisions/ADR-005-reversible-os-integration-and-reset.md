# ADR-005: Tagged OS Integration and Non-Destructive Two-Tier Reset

## Status
Accepted

## Date
2026-12-01

## Context
DevDoor modifies shared OS networking and certificate trust state when running local `.test` HTTPS domains:
- Installing and trusting the local `DevDoor Root CA` in macOS `/Library/Keychains/System.keychain`, Linux distro CA anchor directories (`/usr/local/share/ca-certificates`, `/etc/pki/ca-trust/source/anchors`, `/etc/ca-certificates/trust-source/anchors`), or Windows certificate stores.
- Managing loopback hostname mappings in `/etc/hosts` or `%SystemRoot%\System32\drivers\etc\hosts`.
- Redirecting privileged ports `80/443` to DevDoor's unprivileged HTTP/HTTPS proxy ports (`10080/10443` by default) via `pfctl` anchors/tokens on macOS, `iptables`/`nft` NAT rules on Linux, or `netsh interface portproxy` on Windows when elevated `.test` mode is enabled.

Early V0.1 exposed only `devdoor uninstall`, which had two problems: users wanting to revert OS modifications temporarily lost their `~/.devdoor/auth.json` relay credentials, global configuration, and `~/.devdoor/inspector.db` capture history; and cleanup operations needed strict ownership checks and failure guards so DevDoor never corrupts system files or deletes unsafe paths.

## Decision
1. **Strict Ownership Isolation on OS Edits:**
   - Tag every hosts line managed by DevDoor with `# devdoor` and remove/list only loopback `127.0.0.1` / `::1` lines carrying that exact comment marker.
   - On macOS, isolate Packet Filter rules inside `/etc/pf.anchors/com.devdoor` referenced by `com.devdoor` anchor lines in `/etc/pf.conf`, track `pfctl -E` activation via a `0600` token at `~/.devdoor/pf-token`, and run `pfctl -vnf /etc/pf.conf` syntax validation before reloading `/etc/pf.conf` during undo.
   - On Linux, isolate NAT redirects in the dedicated `DEVDOOR` `iptables -t nat` chain or `table ip devdoor` in `nft`.
   - On Windows, verify each `netsh interface portproxy` `127.0.0.1:80` / `127.0.0.1:443` mapping points to DevDoor's configured `http_port` / `https_port` before removing it.
2. **Two-Tier Undo (`reset` vs `reset --all` / `uninstall`) with `--dry-run`:**
   - Probe active daemon state, managed hosts entries, firewall artifacts (`has_port_forwarding_config`), and CA trust first so `devdoor reset --dry-run` shows an accurate preview and live runs skip untouched subsystems without spurious `sudo` prompts.
   - `devdoor reset` shuts down any running daemon, removes DevDoor port-forwarding rules, `# devdoor` hosts entries, Root CA trust, leaf/CA files, and active registered `domains`, while **preserving** `auth.json`, global preferences in `config.yaml`, and `inspector.db` capture history.
   - If any OS cleanup step fails, abort before deleting `~/.devdoor/ca/` so the user still has `rootCA.pem` and can safely retry `devdoor reset` after fixing permissions.
   - `devdoor reset --all` (and its alias `devdoor uninstall`) removes only explicitly allowlisted DevDoor artifacts inside `DEVDOOR_HOME` after rejecting symlinks, non-directories, `$HOME` or ancestors, `tempdir`, and OS system roots.

## Alternatives Considered

### Whole-File Backup and Restore of `/etc/hosts` and `/etc/pf.conf`
- **Pros:** Simpler undo logic if files never change externally.
- **Cons:** Overwrites edits made by the user, VPN clients, Docker, or other local dev tools between `devdoor start` and `devdoor reset`, and risks reintroducing stale rules.
- **Rejected:** Line-level `# devdoor` markers and anchor-scoped PF/NAT rules compose cleanly alongside unrelated user rules.

### Single Destructive `uninstall` Command Only
- **Pros:** Fewer CLI commands.
- **Cons:** Forces developers troubleshooting OS trust or moving machines to wipe relay login credentials (`auth.json`), saved relay/TLD/port config, and SQLite replay history.
- **Rejected:** Separating `reset` from `reset --all` / `uninstall` makes reverting OS changes safe and routine.

### Recursive `shutil.rmtree(DEVDOOR_HOME)` Without Path Guards
- **Pros:** Short implementation.
- **Cons:** If a user sets `DEVDOOR_HOME=$HOME`, `DEVDOOR_HOME=/`, or points a symlink at a project directory, recursive deletion causes catastrophic data loss.
- **Rejected:** Guarded per-artifact cleanup + `rmdir()` only when empty + explicit path/symlink validation eliminates blast radius.

## Consequences
- Users can preview (`devdoor reset --dry-run`) and cleanly revert OS modifications at any time without losing login state or replay history.
- `SECURITY.md` and troubleshooting docs can provide short, deterministic manual fallback commands if a user deletes the `devdoor` binary first.
- All three OS platform adapters maintain parity in ownership tagging and probe-first cleanup semantics.
