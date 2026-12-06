#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Launch a daemon with redirected stdio and a PID file.

The process keeps the PID written by this helper because ``execvp`` replaces
the helper image without changing the PID.
"""

from __future__ import annotations

import argparse
import os
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid-file", required=True)
    parser.add_argument("--log-file", required=True)
    parser.add_argument("--cwd")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()

    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("missing command")

    if args.cwd:
        os.chdir(args.cwd)

    log_fd = os.open(
        args.log_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644
    )
    null_fd = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null_fd, 0)
    os.dup2(log_fd, 1)
    os.dup2(log_fd, 2)
    os.close(log_fd)
    os.close(null_fd)

    with open(args.pid_file, "w", encoding="utf-8") as pid_file:
        pid_file.write(f"{os.getpid()}\n")

    try:
        os.execvp(command[0], command)
    except OSError as error:
        print(f"exec {command[0]} failed: {error}", file=sys.stderr)
        return 127
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
