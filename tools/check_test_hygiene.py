#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0

"""Reject test patterns that can silently pass in mandatory CI."""

from __future__ import annotations

import ast
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PYTEST_TESTS = (ROOT / "tests",)
RUST_INTEGRATION_TESTS = (ROOT / "src",)
CAPABILITIES = ROOT / "tests" / "testlib" / "capabilities.py"


def _is_pass_only(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    body = [
        item
        for item in node.body
        if not (
            isinstance(item, ast.Expr)
            and isinstance(item.value, ast.Constant)
            and isinstance(item.value.value, str)
        )
    ]
    return len(body) == 1 and isinstance(body[0], ast.Pass)


def check_python() -> list[str]:
    errors: list[str] = []
    for path in sorted(PYTEST_TESTS[0].rglob("*.py")):
        text = path.read_text()
        try:
            tree = ast.parse(text, filename=str(path))
        except SyntaxError as exc:
            errors.append(f"{path}:{exc.lineno}: syntax error: {exc.msg}")
            continue
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("test_") and _is_pass_only(node):
                    errors.append(
                        f"{path}:{node.lineno}: {node.name} has a pass body"
                    )
        if path != CAPABILITIES:
            if re.search(r"pytest\.skip(?:if)?\b", text):
                errors.append(
                    f"{path}: use tests.testlib.capabilities instead of "
                    "pytest.skip/skipif"
                )
    return errors


def check_rust() -> list[str]:
    errors: list[str] = []
    root = RUST_INTEGRATION_TESTS[0]
    silent_skip = re.compile(
        r"if\s+!is_root\(\)\s*\{\s*eprintln!\(", re.MULTILINE
    )
    for path in sorted(root.rglob("*.rs")):
        if "integration_tests" not in path.parts:
            continue
        text = path.read_text()
        match = silent_skip.search(text)
        if match:
            line = text.count("\n", 0, match.start()) + 1
            errors.append(
                f"{path}:{line}: privileged integration tests must fail when "
                "root is unavailable"
            )
        if "skipping " in text:
            line = text.count("\n", 0, text.index("skipping ")) + 1
            errors.append(
                f"{path}:{line}: remove skipped integration test paths"
            )
    return errors


def main() -> int:
    errors = check_python() + check_rust()
    if not errors:
        print("test hygiene check passed")
        return 0
    for error in errors:
        print(error, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
