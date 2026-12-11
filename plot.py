#!/usr/bin/env python3
"""Summarize PULSE result logs and write the E1 tail-latency figure."""
import glob
import os
import re
import statistics
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(ROOT, "results")
POLICIES = ["normal", "simple", "fifo", "fixed", "edf", "slack"]
LOADS = ["0.50", "0.75", "0.90", "1.10"]


def parse_log(path):
    text = open(path, errors="replace").read()
    m = re.search(
        r"p50_us=(\d+) p99_us=(\d+) p999_us=(\d+)", text
    )
    d = re.search(r"completions=(\d+) drops=(\d+)", text)
    b = re.search(r"bg_iters=(\d+)", text)
    q = re.search(
        r"queue_p50_us=(\d+) queue_p99_us=(\d+) service_p50_us=(\d+) service_p99_us=(\d+)",
        text,
    )
    if not m:
        return None
    row = {
        "p50": int(m.group(1)),
        "p99": int(m.group(2)),
        "p999": int(m.group(3)),
        "drops": int(d.group(2)) if d else 0,
        "completions": int(d.group(1)) if d else 0,
        "bg": int(b.group(1)) if b else 0,
    }
    if q:
        row.update(
            queue_p50=int(q.group(1)),
            queue_p99=int(q.group(2)),
            service_p50=int(q.group(3)),
            service_p99=int(q.group(4)),
        )
    return row


def med(vals):
    return statistics.median(vals) if vals else 0


def main():
    e1 = os.path.join(RESULTS, "e1")
    summary = os.path.join(RESULTS, "e1_summary.csv")
    lines = ["policy,load,n,p50_us,p99_us,p999_us,drops"]
    series = {p: [] for p in POLICIES}
    for pol in POLICIES:
        for load in LOADS:
            rows = []
            for path in glob.glob(os.path.join(e1, f"{pol}_l{load}_t*.log")):
                row = parse_log(path)
                if row:
                    rows.append(row)
            if not rows:
                continue
            rec = (
                pol,
                load,
                len(rows),
                int(med([r["p50"] for r in rows])),
                int(med([r["p99"] for r in rows])),
                int(med([r["p999"] for r in rows])),
                int(med([r["drops"] for r in rows])),
            )
            lines.append(",".join(str(x) for x in rec))
            series[pol].append((float(load), rec[5] / 1000.0))
    os.makedirs(RESULTS, exist_ok=True)
    with open(summary, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"wrote {summary}")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib is not installed; summary csv only")
        return 0

    plt.figure(figsize=(7.2, 4.2))
    for pol in POLICIES:
        pts = sorted(series[pol])
        if not pts:
            continue
        plt.plot([p[0] for p in pts], [p[1] for p in pts], marker="o", label=pol)
    plt.xlabel("Offered load (fraction of measured capacity)")
    plt.ylabel("p99.9 latency (ms)")
    plt.title("E1: tail latency vs load")
    plt.legend(ncol=3, fontsize=8)
    plt.tight_layout()
    out = os.path.join(RESULTS, "e1_p999_vs_load.png")
    plt.savefig(out, dpi=150)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
