# Support

Need help running DevDoor locally or connecting to a relay server?

## Before Opening an Issue

1. Check the built-in health diagnostics:
   ```bash
   devdoor doctor
   ```
2. Search the in-repo documentation:
   - [Troubleshooting & Recovery](docs/troubleshooting.md) — browser certificate trust (including Firefox), OS firewall/hosts conflicts, `.localhost` vs `.test` on Windows, and safe `reset` steps
   - [Configuration & CLI Reference](docs/configuration-and-cli.md) — `devdoor config` keys, `devdoor.yaml` schema, environment variables, and all CLI flags
   - [How-To Guides](docs/guides.md) — multi-service routing, CORS configuration, targeting custom relays, and request replay

## Reporting Bugs or Feature Requests

Open an issue in the issue tracker using the provided templates:

- https://github.com/dipakrathod-tech/DevDoor/issues/new/choose

For bug reports, please include the output of `devdoor version`, `devdoor doctor --json` (redacting anything sensitive), your operating system, and minimal reproduction steps.

## Security Issues

**Do not open a public issue or pull request for security vulnerabilities.** Follow the private reporting instructions in [SECURITY.md](SECURITY.md).
