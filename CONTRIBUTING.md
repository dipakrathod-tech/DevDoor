# Contributing to DevDoor

Thank you for your interest in contributing to DevDoor! Contributions of all kinds—bug fixes, tests, platform improvements, documentation updates, and feature proposals—are welcome.

All participants in this project are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Prerequisites

- **Python 3.15+**
- **[`uv`](https://docs.astral.sh/uv/)** for environment management and builds
- **Git**

## Local Development Setup

```bash
git clone https://github.com/dipakrathod-tech/DevDoor.git
cd DevDoor
uv sync
```

Verify your setup runs cleanly:

```bash
uv run devdoor --help
./scripts/check.sh fast
```

## Quality Gates & Checks

DevDoor enforces strict static analysis, architecture boundaries, and test coverage rules defined in [CONSTRAINTS.md](CONSTRAINTS.md):

```bash
./scripts/check.sh fast   # Pyright (strict), Ruff lint & format, import-linter, floor guard
./scripts/check.sh task   # All fast checks + pytest coverage + >= 80% diff coverage + Bandit
./scripts/check.sh full   # All task checks + pip-audit (+ gitleaks if installed)
```

Before opening a pull request, `./scripts/check.sh task` must pass with zero warnings or errors.

## Architecture & Coding Standards

- **Target Python 3.15+:** Use modern type annotations (`from __future__ import annotations`, built-in generics, union syntax `X | Y`).
- **Keep wire protocol stdlib-only:** `src/devdoor/core/protocol.py` must have zero third-party imports and stay byte-for-byte compatible with [devdoor-relay](https://github.com/dipakrathod-tech/devdoor-relay).
- **Respect layer boundaries:** `devdoor.core` and `devdoor.proxy.forwarder` must not import from higher layers (`tunnel`, `platform`, `tui`, `inspector`, `cli`). Automated contracts in `pyproject.toml` enforce this via `lint-imports`.
- **No quality suppressions:** Do not add `# noqa`, `# type: ignore`, `# pyright: ignore`, `# nosec`, `# pragma: no cover`, unimplemented stubs, or skipped tests.
- **Test coverage:** Every bug fix or feature must include tests in `tests/`. Changed or added executable lines in `src/devdoor/` must meet at least 80% coverage.

## Pull Request Workflow

1. Fork the repository and create a descriptive branch from `main` (e.g., `fix/darwin-pfctl-token` or `feat/share-header-flag`).
2. Keep pull requests focused on a single concern so they are easy to review.
3. Use [Conventional Commits](https://www.conventionalcommits.org/) style for commit messages (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`).
4. Update `README.md` or CLI help text if your change adds or modifies commands, flags, or configuration options.
5. Run `./scripts/check.sh task` locally before pushing and complete the pull request checklist.

## Reporting Bugs & Security Issues

- Use GitHub Issues for bug reports and feature requests.
- **Do not** report security vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md) to report them privately.
