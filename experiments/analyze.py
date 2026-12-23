#!/usr/bin/env python3
"""Summarize and plot RAMPART benchmark results.

Reads newline-delimited JSON produced by `cargo bench --bench rampart`, writes
a Markdown summary, a CSV, and one PNG per benchmark family. Numbers are never
invented: missing benchmarks are simply absent from the output.
"""

from __future__ import annotations

import csv
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INPUT = ROOT / "experiments" / "results" / "raw.jsonl"
RESULTS = ROOT / "experiments" / "results"
PLOTS = RESULTS / "plots"


def load(path: Path) -> tuple[dict, list[dict]]:
    environment: dict = {}
    measurements: list[dict] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            if row.get("type") == "environment":
                environment = row
            elif row.get("type") == "measurement":
                measurements.append(row)
    return environment, measurements


def numeric_parameter(parameter: str) -> float | None:
    match = re.search(r"=(\d+)", parameter)
    return float(match.group(1)) if match else None


def human_ns(value: float) -> str:
    if value >= 1e9:
        return f"{value / 1e9:.3f} s"
    if value >= 1e6:
        return f"{value / 1e6:.3f} ms"
    if value >= 1e3:
        return f"{value / 1e3:.3f} µs"
    return f"{value:.1f} ns"


def summarize(environment: dict, measurements: list[dict]) -> str:
    lines: list[str] = []
    lines.append("# RAMPART benchmark summary\n")
    if environment:
        lines.append("## Environment\n")
        for key in (
            "timestamp_unix_ms",
            "os",
            "kernel",
            "architecture",
            "cpu",
            "logical_cpus",
            "rustc",
            "rampart_version",
            "profile",
            "git_revision",
        ):
            if key in environment:
                lines.append(f"- **{key}**: `{environment[key]}`")
        lines.append("")
    lines.append("## Measurements\n")
    lines.append("| Benchmark | Parameter | Iterations | ns/op | Derived |")
    lines.append("|---|---:|---:|---:|---:|")
    for row in measurements:
        derived = ""
        if "mib_per_second" in row:
            derived = f"{row['mib_per_second']:.1f} MiB/s"
        lines.append(
            "| {benchmark} | `{parameter}` | {iterations} | {ns} | {derived} |".format(
                benchmark=row["benchmark"],
                parameter=row["parameter"],
                iterations=row["iterations"],
                ns=human_ns(row["ns_per_op"]),
                derived=derived,
            )
        )
    lines.append("")
    lines.append(
        "Measurements are single-host, single-process medians of a calibration-based "
        "fixed-iteration run. They are performance observations, not security claims.\n"
    )
    return "\n".join(lines)


def write_csv(measurements: list[dict]) -> None:
    path = RESULTS / "summary.csv"
    fields = [
        "benchmark",
        "parameter",
        "iterations",
        "total_ns",
        "ns_per_op",
        "mib_per_second",
    ]
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in measurements:
            writer.writerow(row)


def plot(measurements: list[dict]) -> list[Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    PLOTS.mkdir(parents=True, exist_ok=True)
    groups: dict[str, list[dict]] = defaultdict(list)
    for row in measurements:
        groups[row["benchmark"]].append(row)
    written: list[Path] = []
    for benchmark, rows in sorted(groups.items()):
        points = []
        for row in rows:
            x = numeric_parameter(row["parameter"])
            if x is None:
                continue
            points.append((x, row))
        if len(points) < 2:
            continue
        points.sort(key=lambda item: item[0])
        xs = [point[0] for point in points]
        ys = [
            point[1].get("mib_per_second", point[1]["ns_per_op"]) for point in points
        ]
        ylabel = (
            "MiB/s"
            if any("mib_per_second" in point[1] for point in points)
            else "ns/op"
        )
        fig, ax = plt.subplots(figsize=(7, 4.2))
        ax.plot(xs, ys, marker="o")
        ax.set_xlabel("parameter value")
        ax.set_ylabel(ylabel)
        ax.set_title(f"RAMPART: {benchmark}")
        ax.grid(True, alpha=0.3)
        if max(xs) / max(min(xs), 1) >= 100:
            ax.set_xscale("log")
        fig.tight_layout()
        path = PLOTS / f"{benchmark}.png"
        fig.savefig(path, dpi=140)
        plt.close(fig)
        written.append(path)
    return written


def main() -> int:
    source = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_INPUT
    if not source.is_file():
        print(f"error: {source} does not exist; run scripts/bench.sh first", file=sys.stderr)
        return 1
    environment, measurements = load(source)
    if not measurements:
        print("error: no measurements found", file=sys.stderr)
        return 1
    RESULTS.mkdir(parents=True, exist_ok=True)
    summary = summarize(environment, measurements)
    (RESULTS / "summary.md").write_text(summary, encoding="utf-8")
    write_csv(measurements)
    plots = plot(measurements)
    print(summary)
    print(f"wrote {RESULTS / 'summary.md'}, {RESULTS / 'summary.csv'}, and {len(plots)} plots in {PLOTS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
