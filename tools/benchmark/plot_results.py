#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Render benchmark results as CSV, Markdown, and a PNG chart."""

from __future__ import annotations

import argparse
import csv
import json
import statistics
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402


DAEMON_ORDER = ("hostapd", "shuli-apd", "wpa_supplicant", "shulid")
DAEMON_LABELS = {
    "hostapd": "hostapd",
    "shuli-apd": "shuli-apd",
    "wpa_supplicant": "wpa_supplicant",
    "shulid": "shulid",
}
ROLE_DAEMONS = {
    "ap": ("hostapd", "shuli-apd"),
    "sta": ("wpa_supplicant", "shulid"),
}
PAIR_ORDER = (
    "hostapd+wpa_supplicant",
    "hostapd+shulid",
    "shuli-apd+wpa_supplicant",
    "shuli-apd+shulid",
)


def median(values: list[float]) -> float:
    return float(statistics.median(values))


def mean(values: list[float]) -> float:
    return float(statistics.fmean(values))


def minmax_error(values: list[float]) -> tuple[float, float]:
    middle = median(values)
    return middle - min(values), max(values) - middle


def run_rows(runs: list[dict]) -> list[dict]:
    rows = []
    for run in runs:
        for role in ("ap", "sta"):
            metrics = run[role]
            daemon = metrics["process"]
            load = statistics.fmean(
                [
                    metrics["down"]["cpu_percent_one_core"],
                    metrics["up"]["cpu_percent_one_core"],
                ]
            )
            rss = statistics.fmean(
                [
                    metrics["down"]["rss_median_kib"],
                    metrics["up"]["rss_median_kib"],
                ]
            ) / 1024.0
            rss_peak = max(
                metrics["down"]["rss_max_kib"],
                metrics["up"]["rss_max_kib"],
            ) / 1024.0
            rows.append(
                {
                    "sequence": run["sequence"],
                    "pair": run["pair"],
                    "repeat": run["repeat"],
                    "role": role,
                    "daemon": daemon,
                    "idle_cpu_percent": metrics["idle"][
                        "cpu_percent_one_core"
                    ],
                    "load_cpu_percent": load,
                    "rss_median_mib": rss,
                    "rss_peak_mib": rss_peak,
                    "threads_max": max(
                        metrics["down"]["threads_max"],
                        metrics["up"]["threads_max"],
                    ),
                    "down_mbit": run["iperf"]["down"]["mbit_per_second"],
                    "up_mbit": run["iperf"]["up"]["mbit_per_second"],
                }
            )
    return rows


def aggregate_daemons(rows: list[dict]) -> dict[str, dict]:
    grouped: dict[str, dict[str, list[float]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for row in rows:
        values = grouped[row["daemon"]]
        for key in (
            "idle_cpu_percent",
            "load_cpu_percent",
            "rss_median_mib",
            "rss_peak_mib",
            "threads_max",
        ):
            values[key].append(float(row[key]))
    return {
        daemon: {key: values for key, values in grouped[daemon].items()}
        for daemon in grouped
    }


def aggregate_pairs(runs: list[dict]) -> dict[str, dict[str, list[float]]]:
    grouped: dict[str, dict[str, list[float]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for run in runs:
        values = grouped[run["pair"]]
        values["down_mbit"].append(
            float(run["iperf"]["down"]["mbit_per_second"])
        )
        values["up_mbit"].append(
            float(run["iperf"]["up"]["mbit_per_second"])
        )
    return {
        pair: {key: values for key, values in grouped[pair].items()}
        for pair in grouped
    }


def write_csv(rows: list[dict], path: Path) -> None:
    fields = [
        "sequence",
        "pair",
        "repeat",
        "role",
        "daemon",
        "idle_cpu_percent",
        "load_cpu_percent",
        "rss_median_mib",
        "rss_peak_mib",
        "threads_max",
        "down_mbit",
        "up_mbit",
    ]
    with open(path, "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    key: (
                        f"{value:.6f}"
                        if isinstance(value, float)
                        else value
                    )
                    for key, value in row.items()
                }
            )


def write_summary(
    data: dict,
    daemons: dict[str, dict[str, list[float]]],
    pairs: dict[str, dict[str, list[float]]],
    path: Path,
) -> None:
    metadata = data["metadata"]
    lines = [
        "# Benchmark summary",
        "",
        f"- Runs per pair: {metadata['repeats']}",
        f"- Idle window: {metadata['idle_seconds']} s",
        f"- Traffic window: {metadata['load_seconds']} s per direction",
        f"- AP node: {metadata['ap']['hostname']} "
        f"({metadata['ap']['host']}), {metadata['ap']['driver']}, "
        f"kernel {metadata['ap']['kernel']}",
        f"- STA node: {metadata['sta']['hostname']} "
        f"({metadata['sta']['host']}), {metadata['sta']['driver']}, "
        f"kernel {metadata['sta']['kernel']}",
        "",
        "## Daemon process usage",
        "",
        "| Daemon | Role | Idle CPU (% core) | Traffic CPU (% core) | "
        "Median RSS (MiB) | Peak sampled RSS (MiB) | Threads |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for daemon in DAEMON_ORDER:
        values = daemons.get(daemon)
        if not values:
            continue
        role = "AP" if daemon in ROLE_DAEMONS["ap"] else "STA"
        lines.append(
            f"| {DAEMON_LABELS[daemon]} | {role} | "
            f"{median(values['idle_cpu_percent']):.4f} | "
            f"{median(values['load_cpu_percent']):.4f} | "
            f"{median(values['rss_median_mib']):.2f} | "
            f"{median(values['rss_peak_mib']):.2f} | "
            f"{int(median(values['threads_max']))} |"
        )
    lines += [
        "",
        "## TCP throughput",
        "",
        "| Pair | AP to STA (Mbit/s) | STA to AP (Mbit/s) |",
        "| --- | ---: | ---: |",
    ]
    for pair in PAIR_ORDER:
        values = pairs.get(pair)
        if not values:
            continue
        lines.append(
            f"| {pair} | {median(values['down_mbit']):.2f} | "
            f"{median(values['up_mbit']):.2f} |"
        )
    lines += [
        "",
        "CPU is process user+system time divided by the elapsed window.  "
        "RSS is read from `/proc/<pid>/status`.  TCP throughput is the "
        "receiver summary reported by iperf3 with the first second omitted.  "
        "The WiFi data path is in the kernel; userspace daemon CPU is "
        "expected to stay low in both stacks.",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def plot(
    data: dict,
    daemons: dict[str, dict[str, list[float]]],
    pairs: dict[str, dict[str, list[float]]],
    path: Path,
) -> None:
    plt.rcParams.update(
        {
            "font.size": 9.5,
            "axes.titlesize": 11,
            "axes.labelsize": 10,
            "legend.fontsize": 8.5,
            "figure.titlesize": 14,
        }
    )
    figure, axes = plt.subplots(
        1,
        3,
        figsize=(16.0, 5.4),
        gridspec_kw={"width_ratios": [1.15, 1.15, 1.55]},
    )
    colors = {
        "idle": "#9aa6b2",
        "load": "#2f6f9f",
        "rss": "#3b8c6e",
        "peak": "#9cc9b5",
        "down": "#d9822b",
        "up": "#4d7ea8",
    }

    # CPU: two bars per daemon.
    ax = axes[0]
    available = [d for d in DAEMON_ORDER if d in daemons]
    x = list(range(len(available)))
    width = 0.36
    idle_values = [median(daemons[d]["idle_cpu_percent"]) for d in available]
    load_values = [median(daemons[d]["load_cpu_percent"]) for d in available]
    ax.bar(
        [value - width / 2 for value in x],
        idle_values,
        width,
        color=colors["idle"],
        label="idle median",
    )
    ax.bar(
        [value + width / 2 for value in x],
        load_values,
        width,
        color=colors["load"],
        label="TCP-load median",
    )
    for index, daemon in enumerate(available):
        idle_runs = daemons[daemon]["idle_cpu_percent"]
        load_runs = daemons[daemon]["load_cpu_percent"]
        ax.scatter(
            [index - width / 2] * len(idle_runs),
            idle_runs,
            s=14,
            color="#3d454d",
            edgecolors="white",
            linewidths=0.4,
            zorder=3,
        )
        ax.scatter(
            [index + width / 2] * len(load_runs),
            load_runs,
            s=14,
            color="#173b56",
            edgecolors="white",
            linewidths=0.4,
            zorder=3,
        )
        ax.text(
            index - width / 2,
            idle_values[index],
            f"{idle_values[index]:.3f}",
            ha="center",
            va="bottom",
            fontsize=7.2,
            rotation=90,
        )
        ax.text(
            index + width / 2,
            load_values[index],
            f"{load_values[index]:.3f}",
            ha="center",
            va="bottom",
            fontsize=7.2,
            rotation=90,
        )
    cpu_top = max(
        idle_values
        + load_values
        + [
            value
            for daemon in available
            for key in ("idle_cpu_percent", "load_cpu_percent")
            for value in daemons[daemon][key]
        ]
        or [1.0]
    )
    ax.set_ylim(0, max(cpu_top * 1.18, 0.001))
    ax.set_xticks(x)
    ax.set_xticklabels([DAEMON_LABELS[d] for d in available], rotation=15)
    ax.set_ylabel("CPU (% of one core)")
    ax.set_title("Daemon CPU usage")
    ax.grid(axis="y", alpha=0.25)
    ax.legend(loc="upper right")

    # Memory: median and peak sampled RSS.
    ax = axes[1]
    rss_values = [median(daemons[d]["rss_median_mib"]) for d in available]
    peak_values = [median(daemons[d]["rss_peak_mib"]) for d in available]
    rss_err = [minmax_error(daemons[d]["rss_median_mib"]) for d in available]
    peak_err = [minmax_error(daemons[d]["rss_peak_mib"]) for d in available]
    ax.bar(
        [value - width / 2 for value in x],
        rss_values,
        width,
        yerr=[[item[0] for item in rss_err], [item[1] for item in rss_err]],
        capsize=3,
        color=colors["rss"],
        label="median",
    )
    ax.bar(
        [value + width / 2 for value in x],
        peak_values,
        width,
        yerr=[[item[0] for item in peak_err], [item[1] for item in peak_err]],
        capsize=3,
        color=colors["peak"],
        label="peak",
    )
    for index, (rss, peak, rss_error, peak_error) in enumerate(
        zip(rss_values, peak_values, rss_err, peak_err)
    ):
        ax.text(
            index - width / 2,
            rss + rss_error[1],
            f"{rss:.1f}",
            ha="center",
            va="bottom",
            fontsize=7.4,
        )
        ax.text(
            index + width / 2,
            peak + peak_error[1],
            f"{peak:.1f}",
            ha="center",
            va="bottom",
            fontsize=7.4,
        )
    memory_top = max(
        [
            value + error[1]
            for value, error in zip(
                rss_values + peak_values, rss_err + peak_err
            )
        ]
        or [1.0]
    )
    ax.set_ylim(0, memory_top * 1.14)
    ax.set_xticks(x)
    ax.set_xticklabels([DAEMON_LABELS[d] for d in available], rotation=15)
    ax.set_ylabel("RSS (MiB)")
    ax.set_title("Daemon memory usage")
    ax.grid(axis="y", alpha=0.25)
    ax.legend(loc="upper right")

    # Throughput by pairing.
    ax = axes[2]
    pairs_available = [pair for pair in PAIR_ORDER if pair in pairs]
    positions = list(range(len(pairs_available)))
    down = [median(pairs[pair]["down_mbit"]) for pair in pairs_available]
    up = [median(pairs[pair]["up_mbit"]) for pair in pairs_available]
    down_err = [minmax_error(pairs[pair]["down_mbit"]) for pair in pairs_available]
    up_err = [minmax_error(pairs[pair]["up_mbit"]) for pair in pairs_available]
    ax.bar(
        [value - width / 2 for value in positions],
        down,
        width,
        yerr=[[item[0] for item in down_err], [item[1] for item in down_err]],
        capsize=3,
        color=colors["down"],
        label="AP to STA",
    )
    ax.bar(
        [value + width / 2 for value in positions],
        up,
        width,
        yerr=[[item[0] for item in up_err], [item[1] for item in up_err]],
        capsize=3,
        color=colors["up"],
        label="STA to AP",
    )
    for index, (down_value, up_value, down_error, up_error) in enumerate(
        zip(down, up, down_err, up_err)
    ):
        ax.text(
            index - width / 2,
            down_value + down_error[1],
            f"{down_value:.1f}",
            ha="center",
            va="bottom",
            fontsize=7.4,
        )
        ax.text(
            index + width / 2,
            up_value + up_error[1],
            f"{up_value:.1f}",
            ha="center",
            va="bottom",
            fontsize=7.4,
        )
    throughput_top = max(
        [
            value + error[1]
            for value, error in zip(down + up, down_err + up_err)
        ]
        or [1.0]
    )
    ax.set_ylim(0, throughput_top * 1.12)
    ax.set_xticks(positions)
    ax.set_xticklabels(pairs_available, rotation=18, ha="right")
    ax.set_ylabel("TCP throughput (Mbit/s)")
    ax.set_title("End-to-end TCP throughput (iperf3)")
    ax.grid(axis="y", alpha=0.25)
    ax.legend(loc="upper right")

    metadata = data["metadata"]
    figure.suptitle(
        "shuli daemon resources vs hostapd/wpa_supplicant on the physical "
        "MT7921U test bed",
        y=0.985,
    )
    figure.text(
        0.5,
        0.925,
        f"WPA2-PSK, 2.4 GHz HT20, {metadata['repeats']} runs per pairing; "
        "bars are medians, CPU dots are individual runs, whiskers are "
        "min/max. Data path is kernel CCMP; userspace CPU is not expected "
        "to scale with throughput.",
        ha="center",
        va="top",
        fontsize=8.5,
        color="#444444",
    )
    figure.tight_layout(rect=(0, 0, 1, 0.90))
    figure.savefig(path, dpi=170)
    figure.savefig(path.with_suffix(".svg"))
    plt.close(figure)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()

    input_path = Path(args.input)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    data = json.loads(input_path.read_text(encoding="utf-8"))
    runs = data.get("runs", [])
    if not runs:
        raise SystemExit("benchmark JSON contains no runs")
    rows = run_rows(runs)
    daemons = aggregate_daemons(rows)
    pairs = aggregate_pairs(runs)

    write_csv(rows, output_dir / "benchmark.csv")
    write_summary(data, daemons, pairs, output_dir / "summary.md")
    plot(data, daemons, pairs, output_dir / "benchmark.png")
    print(f"chart: {output_dir / 'benchmark.png'}")
    print(f"csv:   {output_dir / 'benchmark.csv'}")
    print(f"table: {output_dir / 'summary.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
