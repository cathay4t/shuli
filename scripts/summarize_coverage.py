#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Publish per-crate summaries and lcov slices from workspace coverage."""

from __future__ import annotations

import argparse
import json
import pathlib
from collections import defaultdict

TEST_PATH_PARTS = {"tests", "unit_tests", "integration_tests", "examples"}


def read_records(path: pathlib.Path) -> list[tuple[str, list[int], list[int]]]:
    records: list[tuple[str, list[int], list[int]]] = []
    source: str | None = None
    hits: list[int] = []
    misses: list[int] = []
    lines: list[str] = []
    for raw in path.read_text().splitlines():
        lines.append(raw)
        if raw.startswith("SF:"):
            source = raw[3:]
        elif raw.startswith("DA:"):
            line, count, *_ = raw[3:].split(",")
            if int(count) > 0:
                hits.append(int(line))
            else:
                misses.append(int(line))
        elif raw == "end_of_record":
            if source is not None:
                records.append((source, hits, misses))
            source = None
            hits = []
            misses = []
    return records


def normalize_source(source: str, root: pathlib.Path) -> str:
    path = pathlib.Path(source)
    if path.is_absolute():
        try:
            return path.resolve().relative_to(root).as_posix()
        except ValueError:
            return path.as_posix()
    return path.as_posix()


def crate_name(source: str) -> str:
    parts = pathlib.PurePosixPath(source).parts
    if len(parts) > 1 and parts[0] == "src":
        return parts[1]
    return "workspace-other"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lcov", required=True, type=pathlib.Path)
    parser.add_argument("--output-dir", required=True, type=pathlib.Path)
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
    )
    parser.add_argument("--github-summary", type=pathlib.Path)
    args = parser.parse_args()

    args.output_dir.mkdir(parents=True, exist_ok=True)
    root = args.repo_root.resolve()
    records = read_records(args.lcov)
    grouped: dict[str, list[tuple[str, list[int], list[int]]]] = defaultdict(list)
    for source, hits, misses in records:
        source = normalize_source(source, root)
        parts = pathlib.PurePosixPath(source).parts
        if set(parts) & TEST_PATH_PARTS:
            continue
        grouped[crate_name(source)].append((source, hits, misses))

    summaries: dict[str, dict[str, float | int]] = {}
    report = [
        "## Per-crate line coverage",
        "",
        "| Crate | Covered | Total | Percent |",
        "|---|---:|---:|---:|",
    ]
    for crate in sorted(grouped):
        crate_dir = args.output_dir / crate
        crate_dir.mkdir(parents=True, exist_ok=True)
        covered = sum(len(hits) for _, hits, _ in grouped[crate])
        total = covered + sum(len(misses) for _, _, misses in grouped[crate])
        percent = 100.0 * covered / total if total else 0.0
        summaries[crate] = {
            "covered": covered,
            "total": total,
            "percent": round(percent, 2),
        }
        report.append(
            f"| `{crate}` | {covered} | {total} | {percent:.1f}% |"
        )
        lines: list[str] = []
        for source, hits, misses in grouped[crate]:
            lines.append(f"SF:{source}")
            lines.extend(f"DA:{line},1" for line in sorted(hits))
            lines.extend(f"DA:{line},0" for line in sorted(misses))
            lines.append("end_of_record")
        (crate_dir / "lcov.info").write_text("\n".join(lines) + "\n")

    (args.output_dir / "per-crate.json").write_text(
        json.dumps(summaries, indent=2, sort_keys=True) + "\n"
    )
    report_text = "\n".join(report) + "\n"
    (args.output_dir / "per-crate.md").write_text(report_text)
    print(report_text, end="")
    if args.github_summary:
        with args.github_summary.open("a") as stream:
            stream.write(report_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
