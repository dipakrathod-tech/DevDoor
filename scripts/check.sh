#!/usr/bin/env bash
set -euo pipefail

STAGE="${1:-task}"

run_fast() {
  uv run pyright
  uv run ruff check .
  uv run ruff format --check .
  uv run lint-imports
  uv run python scripts/floor_guard.py
}

run_task() {
  run_fast
  uv run pytest --cov=src/devdoor --cov-report=term-missing --cov-report=xml
  uv run python scripts/coverage_guard.py --min 80
  uv run bandit -r src/devdoor -ll -ii
}

run_full() {
  run_task
  uv run pip-audit
  if command -v gitleaks >/dev/null 2>&1; then
    gitleaks dir . --redact --no-banner
  fi
}

case "$STAGE" in
  fast) run_fast ;;
  task) run_task ;;
  full) run_full ;;
  *)
    echo "Usage: $0 [fast|task|full]" >&2
    exit 2
    ;;
esac
