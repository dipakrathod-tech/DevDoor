# DevDoor Documentation

Welcome to the documentation for the **DevDoor** CLI client, local HTTPS domain proxy, streaming tunnel client, and Textual request inspector.

> Looking for server deployment or relay internals? See the companion [`devdoor-relay`](https://github.com/dipakrathod-tech/devdoor-relay) repository.

## Quick Navigation

| Document | Best For |
| --- | --- |
| [Quick Start](../README.md#quick-start) | First-time installation and 60-second local HTTPS / `share` tour |
| [How-To Guides](guides.md) | Multi-service `devdoor.yaml`, CORS recipes, password-protected webhooks, targeting custom relays, and request replay |
| [Configuration & CLI Reference](configuration-and-cli.md) | Environment variables, `~/.devdoor` layout, `devdoor config` keys, YAML schema, all CLI flags, and TUI shortcuts |
| [Architecture](architecture.md) | Client module boundaries (`import-linter`), daemon/tunnel traffic flows, wire framing/backpressure, and privacy design |
| [Troubleshooting & Recovery](troubleshooting.md) | `devdoor doctor` checks, Firefox/Linux/Windows TLS trust, firewall/port conflicts, and safe `reset` steps |
| [Architecture Decision Records](decisions/) | Client design decisions and trade-offs (`ADR-001`–`ADR-006`) |
| [Support](../SUPPORT.md) & [Security](../SECURITY.md) | Diagnostics checklist, issue reporting, and private vulnerability disclosure |
