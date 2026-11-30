## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issue

<!-- Closes #... -->

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Refactor / cleanup
- [ ] Documentation update
- [ ] Tests / build tooling

## Verification Checklist

- [ ] Added or updated tests under `tests/` covering the change
- [ ] `./scripts/check.sh task` passes locally (Pyright, Ruff, `import-linter`, `floor_guard`, Pytest coverage >= 80%, Bandit)
- [ ] Updated `README.md` or CLI help if user-facing behavior or flags changed
- [ ] Reviewed against [CONSTRAINTS.md](CONSTRAINTS.md) (no suppressions, stubs, skipped tests, or leaked secrets)
