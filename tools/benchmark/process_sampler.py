#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Sample Linux process CPU, RSS, and thread usage.

The sampler prints ``READY`` and then waits for ``STOP`` on stdin.  Keeping
CPU accounting between the ready line and the stop line makes the measured
window line up with an externally driven benchmark phase.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import statistics
import sys
import time


def read_proc_stat(pid: int) -> tuple[int, int]:
    """Return ``(cpu_ticks, threads)`` from /proc/<pid>/stat."""
    text = open(f"/proc/{pid}/stat", encoding="utf-8").read()
    # comm may contain spaces and parentheses; split after the final ')'.
    fields = text[text.rfind(")") + 2 :].split()
    # Fields after comm start at proc stat field 3 (state).  utime is field
    # 14 and stime is field 15, so their zero-based indexes here are 11/12.
    utime = int(fields[11])
    stime = int(fields[12])
    threads = int(fields[17])
    return utime + stime, threads


def read_schedstat_ns(pid: int) -> int | None:
    """Sum per-thread schedstat runtime in nanoseconds.

    The nanosecond clock is much finer than the 10 ms jiffies used by
    /proc/<pid>/stat and lets an idle daemon report meaningful sub-0.1%
    CPU use over a short benchmark window.
    """
    task_dir = f"/proc/{pid}/task"
    try:
        task_ids = os.listdir(task_dir)
    except OSError:
        return None
    total = 0
    found = False
    for task_id in task_ids:
        try:
            first = (
                open(
                    f"{task_dir}/{task_id}/schedstat", encoding="utf-8"
                )
                .read()
                .split()[0]
            )
        except (OSError, IndexError, ValueError):
            continue
        total += int(first)
        found = True
    return total if found else None


def read_proc_status(pid: int) -> tuple[int | None, int | None]:
    """Return ``(VmRSS, VmHWM)`` in KiB from /proc/<pid>/status."""
    rss = None
    hwm = None
    with open(f"/proc/{pid}/status", encoding="utf-8") as status:
        for line in status:
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
            elif line.startswith("VmHWM:"):
                hwm = int(line.split()[1])
    return rss, hwm


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--interval", type=float, default=0.25)
    args = parser.parse_args()

    pid = args.pid
    if not os.path.exists(f"/proc/{pid}"):
        print(f"process {pid} does not exist", file=sys.stderr)
        return 2

    hz = os.sysconf("SC_CLK_TCK")
    start_ticks, start_threads = read_proc_stat(pid)
    start_cpu_ns = read_schedstat_ns(pid)
    start_rss, start_hwm = read_proc_status(pid)
    start_time = time.perf_counter()

    rss_samples: list[int] = []
    thread_samples: list[int] = []
    hwm_samples: list[int] = []
    if start_rss is not None:
        rss_samples.append(start_rss)
    if start_hwm is not None:
        hwm_samples.append(start_hwm)
    thread_samples.append(start_threads)

    print("READY", flush=True)
    while True:
        readable, _, _ = select.select(
            [sys.stdin], [], [], max(args.interval, 0.01)
        )
        if readable:
            line = sys.stdin.readline()
            if not line or line.strip().upper() == "STOP":
                break
        try:
            _, threads = read_proc_stat(pid)
            rss, hwm = read_proc_status(pid)
        except FileNotFoundError:
            print(f"process {pid} exited during sampling", file=sys.stderr)
            return 3
        thread_samples.append(threads)
        if rss is not None:
            rss_samples.append(rss)
        if hwm is not None:
            hwm_samples.append(hwm)

    end_time = time.perf_counter()
    end_ticks, end_threads = read_proc_stat(pid)
    end_cpu_ns = read_schedstat_ns(pid)
    elapsed = end_time - start_time
    if start_cpu_ns is not None and end_cpu_ns is not None:
        cpu_seconds = (end_cpu_ns - start_cpu_ns) / 1_000_000_000.0
        cpu_source = "schedstat"
    else:
        cpu_seconds = (end_ticks - start_ticks) / hz
        cpu_source = "jiffies"
    cpu_percent = 100.0 * cpu_seconds / elapsed if elapsed > 0 else 0.0
    result = {
        "pid": pid,
        "elapsed_seconds": elapsed,
        "cpu_seconds": cpu_seconds,
        "cpu_source": cpu_source,
        "cpu_percent_one_core": cpu_percent,
        "cpu_millicores": 1000.0 * cpu_seconds / elapsed if elapsed else 0.0,
        "rss_start_kib": start_rss,
        "rss_min_kib": min(rss_samples) if rss_samples else None,
        "rss_median_kib": (
            int(statistics.median(rss_samples)) if rss_samples else None
        ),
        "rss_max_kib": max(rss_samples) if rss_samples else None,
        "vm_hwm_kib": max(hwm_samples) if hwm_samples else None,
        "threads_start": start_threads,
        "threads_max": max(thread_samples) if thread_samples else None,
        "threads_end": end_threads,
        "samples": len(rss_samples),
    }
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
