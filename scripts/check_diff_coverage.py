#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Enforce changed-line coverage for production Rust source."""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

TEST_PATH_PARTS = {"tests", "unit_tests", "integration_tests", "examples"}
INTEGRATION_ONLY_MARKER = "// coverage: integration-only"
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_lcov(path: pathlib.Path, root: pathlib.Path) -> dict[str, dict[int, int]]:
    coverage: dict[str, dict[int, int]] = {}
    current: str | None = None
    if not path.exists():
        raise SystemExit(f"coverage file not found: {path}")
    for raw in path.read_text().splitlines():
        if raw.startswith("SF:"):
            source = pathlib.Path(raw[3:])
            if source.is_absolute():
                try:
                    source = source.resolve().relative_to(root)
                except ValueError:
                    current = source.as_posix()
                else:
                    current = source.as_posix()
            else:
                current = source.as_posix()
            coverage.setdefault(current, {})
        elif raw.startswith("DA:"):
            if current is None:
                continue
            line, count, *_ = raw[3:].split(",")
            coverage[current][int(line)] = int(count)
        elif raw == "end_of_record":
            current = None
    return coverage


def changed_lines(root: pathlib.Path, base_ref: str) -> dict[str, set[int]]:
    command = [
        "git",
        "-C",
        str(root),
        "diff",
        "--unified=0",
        "--no-ext-diff",
        "--diff-filter=AM",
        f"{base_ref}...HEAD",
        "--",
        "*.rs",
    ]
    diff = subprocess.run(
        command, check=True, text=True, capture_output=True
    ).stdout
    changed: dict[str, set[int]] = {}
    current: str | None = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            target = line[4:]
            if target == "/dev/null":
                current = None
                continue
            current = target.removeprefix("b/")
            if set(pathlib.PurePosixPath(current).parts) & TEST_PATH_PARTS:
                current = None
            continue
        if current is None:
            continue
        match = HUNK_RE.match(line)
        if not match:
            continue
        start = int(match.group(1))
        count = int(match.group(2) or "1")
        if count:
            changed.setdefault(current, set()).update(
                range(start, start + count)
            )
    return changed


def split_integration_only(
    root: pathlib.Path, changed: dict[str, set[int]]
) -> tuple[dict[str, set[int]], list[str]]:
    hermetic: dict[str, set[int]] = {}
    excluded: list[str] = []
    for file_name, lines in changed.items():
        source = root / file_name
        try:
            head = "\n".join(
                source.read_text(errors="replace").splitlines()[:20]
            )
        except OSError:
            head = ""
        if INTEGRATION_ONLY_MARKER in head:
            excluded.append(file_name)
        else:
            hermetic[file_name] = lines
    return hermetic, excluded


def line_ranges(lines: list[int]) -> str:
    if not lines:
        return "-"
    ranges: list[str] = []
    start = previous = lines[0]
    for line in lines[1:]:
        if line == previous + 1:
            previous = line
            continue
        ranges.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = line
    ranges.append(str(start) if start == previous else f"{start}-{previous}")
    return ",".join(ranges)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lcov", required=True, type=pathlib.Path)
    parser.add_argument("--base-ref", required=True)
    parser.add_argument("--minimum", type=float, default=80.0)
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
    )
    parser.add_argument("--github-summary", type=pathlib.Path)
    args = parser.parse_args()

    root = args.repo_root.resolve()
    coverage = parse_lcov(args.lcov, root)
    changed = changed_lines(root, args.base_ref)
    changed, integration_only = split_integration_only(root, changed)

    total = covered = 0
    report = [
        "## Changed-line coverage",
        "",
    ]
    if integration_only:
        report.extend(
            [
                "Excluded integration-only files:",
                *[f"- `{file_name}`" for file_name in integration_only],
                "",
            ]
        )
    report.extend(
        [
            "| File | Covered | Total | Percent | Uncovered |",
            "|---|---:|---:|---:|---|",
        ]
    )
    for file_name in sorted(changed):
        lines = changed[file_name]
        file_coverage = coverage.get(file_name, {})
        # lcov only contains executable lines. Comments, blank lines,
        # attributes, and cfg-disabled declarations have no DA record
        # and must not be scored as uncovered.
        executable_lines = {line for line in lines if line in file_coverage}
        file_uncovered = sorted(
            line
            for line in executable_lines
            if file_coverage.get(line, 0) == 0
        )
        file_covered = len(executable_lines) - len(file_uncovered)
        total += len(executable_lines)
        covered += file_covered
        if not executable_lines:
            percent = 100.0
        else:
            percent = 100.0 * file_covered / len(executable_lines)
        report.append(
            f"| `{file_name}` | {file_covered} | {len(executable_lines)} | "
            f"{percent:.1f}% | {line_ranges(file_uncovered)} |"
        )

    if total == 0:
        report.extend(
            ["", "No changed production Rust lines; gate not applicable."]
        )
        print("\n".join(report))
        if args.github_summary:
            with args.github_summary.open("a") as stream:
                stream.write("\n".join(report) + "\n")
        return 0

    percent = 100.0 * covered / total
    report.extend(
        [
            "",
            f"Changed production Rust lines: {covered}/{total} "
            f"({percent:.1f}%), minimum {args.minimum:.1f}%.",
        ]
    )
    print("\n".join(report))
    if args.github_summary:
        with args.github_summary.open("a") as stream:
            stream.write("\n".join(report) + "\n")
    if percent + 1e-9 < args.minimum:
        print(
            f"changed-line coverage {percent:.1f}% is below "
            f"{args.minimum:.1f}%",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
