# SPDX-License-Identifier: Apache-2.0

"""Regression tests for the parser fuzz smoke runner."""

from __future__ import annotations

import os
import pathlib
import shlex
import shutil
import subprocess
import tempfile
import unittest

PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[1]
FUZZ_SMOKE = PROJECT_ROOT / "scripts" / "run-fuzz-smoke.sh"
FUZZ_TARGETS = (
    "eap",
    "ap_frames",
    "wifi_ies",
    "sae_owe_ft",
    "mka",
    "ikev2",
    "route_attrs",
)
RUSTC_HOST = "x86_64-test-linux-gnu"


class FuzzSmokeTest(unittest.TestCase):
    def test_uses_rustc_host_target(self) -> None:
        """Avoid cargo-fuzz's compile-time target default.

        Prebuilt cargo-fuzz binaries may have been compiled for musl.  Its
        default target is the target it was compiled for, not necessarily the
        Rust host, and musl cannot build ASan fuzzers without extra flags.
        """
        with tempfile.TemporaryDirectory() as temp_dir:
            root = pathlib.Path(temp_dir)
            script_dir = root / "scripts"
            script_dir.mkdir()
            script = script_dir / FUZZ_SMOKE.name
            shutil.copy2(FUZZ_SMOKE, script)
            (root / "fuzz").mkdir()

            bin_dir = root / "bin"
            bin_dir.mkdir()
            calls = root / "cargo-calls"
            calls.touch()
            self._write_executable(
                bin_dir / "rustc",
                """#!/bin/sh
cat <<'OUT'
rustc 1.103.0-nightly
binary: rustc
commit-hash: 0000000000000000000000000000000000000000
commit-date: 2026-12-19
host: x86_64-test-linux-gnu
release: 1.103.0-nightly
LLVM version: 23.1.8
OUT
""",
            )
            self._write_executable(
                bin_dir / "cargo",
                """#!/bin/sh
set -eu
printf '%s\\n' "$*" >> "$CARGO_CALLS"
""",
            )

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env['PATH']}"
            env["CARGO_CALLS"] = str(calls)
            result = subprocess.run(
                [str(script), "1"],
                cwd=root,
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            invocations = calls.read_text().splitlines()
            self.assertEqual(len(invocations), len(FUZZ_TARGETS))
            for target, invocation in zip(FUZZ_TARGETS, invocations):
                args = shlex.split(invocation)
                self.assertEqual(args[:2], ["fuzz", "run"], invocation)
                self.assertIn("--target", args, invocation)
                target_index = args.index("--target")
                self.assertEqual(args[target_index + 1], RUSTC_HOST, invocation)
                self.assertEqual(args[target_index + 2], target, invocation)
                self.assertLess(target_index, args.index("--"), invocation)

    @staticmethod
    def _write_executable(path: pathlib.Path, content: str) -> None:
        path.write_text(content)
        path.chmod(0o755)


if __name__ == "__main__":
    unittest.main()
