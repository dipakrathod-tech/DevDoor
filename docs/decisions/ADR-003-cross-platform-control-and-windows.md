# ADR-003: Cross-Platform Unprivileged Control Plane and Windows .localhost Default

## Status
Accepted

## Date
2026-11-30

## Context
DevDoor targets Linux, macOS, and Windows across `requires-python >= 3.15`. Traditional Unix daemon designs rely on `os.fork()`, Unix domain sockets (`AF_UNIX`), and mandatory root port-forwarding (`pfctl`/`iptables`). Windows lacks `os.fork()`, has fragile `netsh`/UAC/antivirus interactions for port `80/443` and `drivers\etc\hosts`, and user-space `uv`/`pipx` CLI installs break if users run the whole CLI via `sudo`.

## Decision
1. Separate `proxy-core` from `local-https` so `devdoor share` runs routing/forwarding **in-process** with zero daemon or root privileges.
2. Launch detached local proxies cross-platform via `subprocess.Popen` (`start_new_session=True` on POSIX; `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` on Windows) and communicate over a bearer-authenticated **`127.0.0.1` HTTP/WS control API** stored in `~/.devdoor/` (overridable via `DEVDOOR_HOME`).
3. Invoke targeted `sudo` subprocesses on macOS/Linux **only** for CA trust, `/etc/hosts`, and `pfctl`/`iptables` setup. On **Windows**, default local routing to zero-admin **`*.localhost:10443`** (RFC 6761) and isolate optional elevated `.test` (`certutil`/`hosts`/`netsh`) behind an explicit adapter.

## Alternatives Considered

### Unix `fork()` + Unix Domain Socket Daemon + Mandatory Windows Port-443 Elevation
- **Pros:** Mirrors traditional Unix proxy daemons.
- **Cons:** Does not work on Windows without completely separate Service/NamedPipe code; mandatory Windows UAC/firewall edits block non-admin corporate laptops and delay V1 delivery.
- **Rejected:** `127.0.0.1` HTTP/WS control API works uniformly on all three OSes and directly powers the Inspector/TUI and future V1.1 web dashboard.

### Requiring `sudo devdoor start`
- **Pros:** Proxy can bind ports `80` and `443` directly without `pfctl`/`iptables`.
- **Cons:** Breaks user-installed `uv`/`pipx` `$PATH` lookup under `sudo`, creates root-owned config files in `$HOME`, and leaves long-running Python proxy code running as `root`.
- **Rejected:** Keeping the proxy unprivileged on `10080`/`10443` matches least-privilege best practices.

## Consequences
- `devdoor share` (both `--port` and multi-route `devdoor.yaml`) works identically on Linux, macOS, Windows, and CI with zero privileges.
- Windows developers get instant zero-admin `https://myapp.localhost:10443` out of the box, with explicit `.test` elevation opt-in (`DEVDOOR_WINDOWS_ELEVATED=1` or `devdoor config set tld test`).
- All runtime files reside in one predictable `~/.devdoor/` (or `$DEVDOOR_HOME`) directory without OS-specific spaces in macOS paths.
