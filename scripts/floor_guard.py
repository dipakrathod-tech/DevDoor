#!/usr/bin/env python3
"""Diff-scoped enforcement of the CONSTRAINTS.md floor and project brand guard."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

SUPPRESSIONS_RE = re.compile(
    r"@ts-ignore|@ts-nocheck|eslint-disable|biome-ignore"
    r"|#\s*noqa\b|#\s*type:\s*ignore\b|#\s*pyright:\s*ignore\b"
    r"|#\s*nosec\b|#\s*pragma:\s*no\s*cover\b"
)
STUBS_RE = re.compile(
    r"raise\s+NotImplementedError\b|except[^:\n]*:\s*pass\b"
    r"|\bTODO\b|\bpass\s*#\s*stub\b"
)
SKIPS_RE = re.compile(r"@pytest\.mark\.skip(?:if)?\b|pytest\.skip\(")
LEGACY_BRAND_RE = re.compile(r"(?<![a-z0-9])sl" + r"im(?![a-z0-9])", re.IGNORECASE)

TEST_PATH_RE = re.compile(r"(^|/)(tests?/|_?test_[^/]+\.py$|[^/]+_test\.py$)")
ASSERTION_RE = re.compile(r"\b(assert|pytest\.raises)\b")
EXCEPTION_ROW_RE = re.compile(r"^\|\s*(W|E)\d+\s*\|")
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)")
MIN_BEFORE_RE = re.compile(r"(>=|>|≥|at least|minimum|\bmin\b|no less than|not fall|not drop)\s*$")
MAX_BEFORE_RE = re.compile(
    r"(<=|<|≤|at most|maximum|\bmax\b|no more than|under|below|not grow|not exceed)\s*$"
)
MIN_AFTER_RE = re.compile(r"^\s*\S*\s*(?:\|\s*)?(or more|or higher|must not fall|must not drop)")
MAX_AFTER_RE = re.compile(r"^\s*\S*\s*(?:\|\s*)?(or less|or lower|must not grow|must not exceed)")

EXCLUDED_PREFIXES = ("reference_data/", ".agents/", ".git/", ".venv/")


@dataclass(frozen=True, slots=True)
class DiffLine:
    file: str
    old_path: str
    line: int
    text: str


def run_git(args: list[str], *, allow_diff_exit: bool = False) -> str | None:
    proc = subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return proc.stdout
    if allow_diff_exit and proc.returncode == 1:
        return proc.stdout
    return None


def bail(message: str) -> NoReturn:
    print(f"floor-guard: {message}", file=sys.stderr)
    raise SystemExit(2)


def is_excluded(path: str) -> bool:
    return path.startswith(EXCLUDED_PREFIXES)


def is_constraints(path: str) -> bool:
    return path == "CONSTRAINTS.md" or path.endswith("/CONSTRAINTS.md")


def is_test(path: str) -> bool:
    return bool(TEST_PATH_RE.search(path))


def resolve_base(explicit_base: str | None) -> str | None:
    if explicit_base:
        base = run_git(["merge-base", explicit_base, "HEAD"])
        if base is None:
            bail(f"no merge base against {explicit_base}")
        return base.strip()
    for candidate in ("origin/main", "origin/master", "main", "master", "HEAD"):
        exists = run_git(["rev-parse", "--verify", "--quiet", candidate])
        if exists is not None:
            base = run_git(["merge-base", candidate, "HEAD"])
            if base is not None:
                return base.strip()
    return None


def collect_diff(explicit_base: str | None) -> str:
    merge_base = resolve_base(explicit_base)
    chunks: list[str] = []
    if merge_base is not None:
        tracked = run_git(["diff", "--unified=0", merge_base, "--"])
        if tracked is None:
            bail(f"could not diff against {merge_base}")
        chunks.append(tracked)
    else:
        # Unborn HEAD (no commits yet): inspect staged + untracked files as new additions.
        staged = run_git(["diff", "--cached", "--unified=0"])
        if staged is None:
            bail("could not inspect staged files on unborn branch")
        chunks.append(staged)

    untracked_raw = run_git(["ls-files", "--others", "--exclude-standard"])
    if untracked_raw is None:
        bail("could not list untracked files")
    for rel_path in filter(None, untracked_raw.splitlines()):
        if is_excluded(rel_path):
            continue
        file_diff = run_git(
            ["diff", "--no-index", "--unified=0", "/dev/null", rel_path],
            allow_diff_exit=True,
        )
        if file_diff is None:
            bail(f"could not diff untracked file {rel_path}")
        chunks.append(file_diff)
    return "\n".join(chunks)


def parse_diff(diff_text: str) -> tuple[list[DiffLine], list[DiffLine], set[str]]:
    added: list[DiffLine] = []
    removed: list[DiffLine] = []
    deleted: set[str] = set()
    cur_file = ""
    old_file = ""
    in_header = False
    old_line = 0
    new_line = 0

    def clean_path(raw: str) -> str:
        text = raw.rstrip("\t")
        if text.startswith(("a/", "b/")):
            return text[2:]
        return text

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff "):
            in_header = True
        elif raw_line.startswith("@@"):
            in_header = False
            match = HUNK_RE.match(raw_line)
            if match:
                old_line = int(match.group(1))
                new_line = int(match.group(2))
        elif in_header:
            if raw_line.startswith("--- "):
                old_file = clean_path(raw_line[4:])
            elif raw_line.startswith("+++ "):
                new_file = clean_path(raw_line[4:])
                if new_file == "/dev/null":
                    cur_file = old_file
                    deleted.add(old_file)
                else:
                    cur_file = new_file
        elif raw_line.startswith("+"):
            added.append(DiffLine(cur_file, old_file, new_line, raw_line[1:]))
            new_line += 1
        elif raw_line.startswith("-"):
            removed.append(DiffLine(cur_file, old_file, old_line, raw_line[1:]))
            old_line += 1
        elif raw_line.startswith(" "):
            old_line += 1
            new_line += 1
    return added, removed, deleted


def rule_key(text: str) -> str | None:
    stripped = text.strip()
    if stripped.startswith("|"):
        cells = [c.strip() for c in stripped.split("|") if c.strip()]
        return cells[0] if cells else ""
    if stripped.startswith(("- ", "* ")):
        return stripped[2:].split(":", 1)[0].strip()
    return None


def extract_thresholds(text: str) -> list[tuple[float, str | None]]:
    out: list[tuple[float, str | None]] = []
    for match in re.finditer(r"\d+(?:\.\d+)?", text):
        before = text[max(0, match.start() - 24) : match.start()].lower()
        after = text[match.end() : match.end() + 40].lower()
        if MIN_BEFORE_RE.search(before) or MIN_AFTER_RE.search(after):
            direction: str | None = "min"
        elif MAX_BEFORE_RE.search(before) or MAX_AFTER_RE.search(after):
            direction = "max"
        else:
            direction = None
        out.append((float(match.group(0)), direction))
    return out


def check_constraints_loosened(
    added: list[DiffLine], removed: list[DiffLine]
) -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = []
    removed_rules = [
        line for line in removed if is_constraints(line.file) and rule_key(line.text) is not None
    ]
    added_rules = [
        line for line in added if is_constraints(line.file) and rule_key(line.text) is not None
    ]
    for rem in removed_rules:
        key = rule_key(rem.text)
        match = next((add for add in added_rules if rule_key(add.text) == key), None)
        if match is None:
            if not EXCEPTION_ROW_RE.match(rem.text.strip()):
                findings.append(("rule-removed", f"{rem.old_path}:{rem.line} (removed)"))
            continue
        before = extract_thresholds(rem.text)
        after = extract_thresholds(match.text)
        verdict: str | None = None
        for direction in ("min", "max", None):
            was = [n for n, d in before if d == direction]
            now = [n for n, d in after if d == direction]
            for idx, b_val in enumerate(was):
                if verdict is not None:
                    break
                if idx >= len(now):
                    verdict = "threshold-removed"
                elif now[idx] != b_val:
                    if (direction == "min" and now[idx] < b_val) or (
                        direction == "max" and now[idx] > b_val
                    ):
                        verdict = "threshold-loosened"
                    elif direction is None:
                        verdict = "threshold-changed"
        if verdict is not None:
            findings.append(
                (verdict, f"{rem.old_path}:{rem.line} (removed) -> {match.file}:{match.line}")
            )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Enforce CONSTRAINTS.md floor on git diff.")
    parser.add_argument("--base", default=None, help="Git base ref (auto-detected if omitted)")
    args = parser.parse_args()

    top = run_git(["rev-parse", "--show-toplevel"])
    if top is None:
        bail("not inside a git work tree")
    repo_root = Path(top.strip())
    if Path.cwd().resolve() != repo_root.resolve():
        import os

        os.chdir(repo_root)

    diff_text = collect_diff(args.base)
    added, removed, deleted = parse_diff(diff_text)

    findings: list[tuple[str, str]] = []
    for item in added:
        if is_excluded(item.file) or item.file == "scripts/floor_guard.py":
            continue
        where = f"{item.file}:{item.line}"
        if item.file.endswith(".py"):
            if SUPPRESSIONS_RE.search(item.text):
                findings.append(("silenced-checker", where))
            if STUBS_RE.search(item.text):
                findings.append(("unfinished-work", where))
            if SKIPS_RE.search(item.text):
                findings.append(("test-made-easier", where))
        if LEGACY_BRAND_RE.search(item.text):
            findings.append(("legacy-brand-mention", where))
        if is_constraints(item.file) and EXCEPTION_ROW_RE.match(item.text.strip()):
            findings.append(("new-exception", where))

    for deleted_file in sorted(deleted):
        if not is_excluded(deleted_file) and is_test(deleted_file):
            findings.append(("test-deleted", f"{deleted_file} (file deleted)"))

    for item in removed:
        if (
            not is_excluded(item.file)
            and is_test(item.file)
            and item.file not in deleted
            and ASSERTION_RE.search(item.text)
        ):
            findings.append(("assertion-removed", f"{item.old_path}:{item.line} (removed)"))

    findings.extend(check_constraints_loosened(added, removed))

    if not findings:
        print("floor-guard: clean")
        return 0

    print(f"floor-guard: {len(findings)} floor violation(s):", file=sys.stderr)
    for rule, where in findings:
        print(f"  [{rule}] {where}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
