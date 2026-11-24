# Constraints

Last reviewed: 2026-11-25 by @user

## Floor (always enforced, no setup required)

- No new suppression comments: `# noqa`, `# type: ignore`, `# pyright: ignore`, `# nosec`, `# pragma: no cover`
- No unimplemented stubs: `raise NotImplementedError`, empty `except: pass`, `TODO`, `pass # stub`
- No skipped or deleted tests: `@pytest.mark.skip`, deleted test files, assertions stripped from kept tests
- No secrets in source
- No prohibited legacy reference name outside `reference_data/` and `.agents/`
- This file does not get weakened to make a change pass

## Enforced with numbers

All enforced checks **block** task completion on failure.

| Dimension | Rule | Checked by | Runs at |
|-----------|------|-----------|---------|
| Types | Zero type errors (`pyright` strict) | `uv run pyright` | every edit |
| Lint & Format | Zero lint or format errors | `uv run ruff check . && uv run ruff format --check .` | every edit |
| Floor & Brand Guard | Zero floor violations on diff | `uv run python scripts/floor_guard.py` | every edit |
| Architecture Boundaries | Zero cross-layer import violations | `uv run lint-imports` | every edit |
| Tests & Changed Coverage | All tests pass; changed lines >= 80% covered | `uv run pytest --cov=src/devdoor --cov-report=term-missing --cov-report=xml && uv run python scripts/coverage_guard.py --min 80` | task end (`<= 90s`), CI |
| Security: Code | Zero high-severity or high-confidence findings | `uv run bandit -r src/devdoor -ll -ii` | task end (`<= 90s`), CI |
| Security: Dependencies | Zero high or critical known CVEs | `uv run pip-audit` | CI (`check:full`) |
| Security: Secrets | Zero leaked secrets in repo | `gitleaks dir . --redact --no-banner` | CI (`check:full`) |

### Rationale for Thresholds
- **Changed lines >= 80% covered:** High enough to require real tests on new logic while allowing thin CLI/entrypoint glue.
- **Zero `high` Bandit / `pip-audit` findings:** DevDoor invokes elevated OS helpers, mints TLS Root CAs, and handles OAuth tokens; high-severity issues cannot ship.
- **Fast edit loop (`<= 5s`) vs task end (`<= 90s`):** Keeps type/lint/boundary/floor checks instant on every edit while reserving full `pytest --cov` and `bandit` for task completion and network-bound audits for CI.

## Measured, not yet enforced

| Metric | Today | Direction |
|--------|-------|-----------|
| Project line coverage | 100.0% (2-line template baseline) | must not fall below 80.0% once Wave 1 lands |

## Exceptions

| ID | Rule | Path | Reason | Owner | Expires |
|----|------|------|--------|-------|---------|
