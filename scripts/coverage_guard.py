#!/usr/bin/env python3
"""Verify changed/added executable lines in src/devdoor meet >= 80% coverage from coverage.xml."""

# AI Citation (CS50x): Gemini (via Antigravity) assisted with drafting, refactoring,
# documentation, and test generation; overall design and core work remain the author's own.

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))?")


def run_git(args: list[str], *, allow_diff_exit: bool = False) -> str | None:
    proc = subprocess.run(["git", *args], capture_output=True, text=True, check=False)
    if proc.returncode == 0:
        return proc.stdout
    if allow_diff_exit and proc.returncode == 1:
        return proc.stdout
    return None


def resolve_base() -> str | None:
    for candidate in ("origin/main", "origin/master", "main", "master", "HEAD"):
        if run_git(["rev-parse", "--verify", "--quiet", candidate]) is not None:
            base = run_git(["merge-base", candidate, "HEAD"])
            if base is not None:
                return base.strip()
    return None


def changed_lines_by_file() -> dict[str, set[int]]:
    merge_base = resolve_base()
    chunks: list[str] = []
    if merge_base is not None:
        tracked = run_git(["diff", "--unified=0", merge_base, "--", "src/devdoor"])
        if tracked is None:
            raise RuntimeError("git diff failed")
        chunks.append(tracked)
    else:
        staged = run_git(["diff", "--cached", "--unified=0", "--", "src/devdoor"])
        if staged is None:
            raise RuntimeError("git diff --cached failed")
        chunks.append(staged)

    untracked = run_git(["ls-files", "--others", "--exclude-standard", "--", "src/devdoor"])
    if untracked is None:
        raise RuntimeError("git ls-files failed")
    for rel in filter(None, untracked.splitlines()):
        d = run_git(["diff", "--no-index", "--unified=0", "/dev/null", rel], allow_diff_exit=True)
        if d is None:
            raise RuntimeError(f"git diff --no-index failed for {rel}")
        chunks.append(d)

    result: dict[str, set[int]] = {}
    cur_file = ""
    in_header = False
    new_line = 0
    for line in "\n".join(chunks).splitlines():
        if line.startswith("diff "):
            in_header = True
        elif line.startswith("@@"):
            in_header = False
            m = HUNK_RE.match(line)
            if m:
                new_line = int(m.group(1))
        elif in_header and line.startswith("+++ "):
            raw = line[4:].rstrip("\t")
            cur_file = raw[2:] if raw.startswith("b/") else raw
        elif line.startswith("+") and cur_file.endswith(".py"):
            result.setdefault(cur_file, set()).add(new_line)
            new_line += 1
        elif line.startswith(" "):
            new_line += 1
    return result


def parse_coverage_xml(xml_path: Path) -> dict[str, dict[int, int]]:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    covered: dict[str, dict[int, int]] = {}
    for cls in root.findall(".//class"):
        filename = cls.attrib.get("filename", "")
        norm = filename if filename.startswith("src/") else f"src/devdoor/{filename}"
        lines_map = covered.setdefault(norm, {})
        for line_el in cls.findall("./lines/line"):
            num = int(line_el.attrib["number"])
            hits = int(line_el.attrib["hits"])
            lines_map[num] = max(lines_map.get(num, 0), hits)
    return covered


def main() -> int:
    parser = argparse.ArgumentParser(description="Enforce changed-line coverage threshold.")
    parser.add_argument("--min", type=float, default=80.0, dest="min_pct")
    parser.add_argument("--xml", type=Path, default=Path("coverage.xml"))
    args = parser.parse_args()

    if not args.xml.exists():
        print(f"coverage-guard: missing {args.xml}", file=sys.stderr)
        return 2

    cov_map = parse_coverage_xml(args.xml)
    changed = changed_lines_by_file()

    total_exec = 0
    covered_exec = 0
    uncovered_locs: list[str] = []
    for rel_path, line_nums in sorted(changed.items()):
        file_hits = cov_map.get(rel_path, {})
        for ln in sorted(line_nums):
            if ln not in file_hits:
                continue
            total_exec += 1
            if file_hits[ln] > 0:
                covered_exec += 1
            else:
                uncovered_locs.append(f"{rel_path}:{ln}")

    if total_exec == 0:
        print("coverage-guard: no changed executable lines in src/devdoor (100.0%)")
        return 0

    pct = (covered_exec / total_exec) * 100.0
    print(f"coverage-guard: {covered_exec}/{total_exec} changed lines covered ({pct:.1f}%)")
    if pct < args.min_pct:
        print(
            f"coverage-guard: {pct:.1f}% is below required {args.min_pct:.1f}% "
            f"(uncovered: {', '.join(uncovered_locs[:10])})",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
