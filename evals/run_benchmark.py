"""Benchmark the weighted gate against a simple checklist count baseline.

Data is synthetic and generated with a fixed seed. Prints measured numbers
and writes evals/report.json next to this script.
"""

from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
)

from lazarus_readiness.fixtures import generate_benchmark_configs  # noqa: E402
from lazarus_readiness.gate import ReadinessGate, checklist_baseline  # noqa: E402


def _metrics(rows, key):
    """Blocker recall, false ready rate, and precision for one method.

    A config labeled not ready is a positive blocker case. Predicting
    no go counts as catching the blocker.
    """
    blocked = [r for r in rows if not r["ready"]]
    ready = [r for r in rows if r["ready"]]
    caught = sum(1 for r in blocked if not r[key])
    false_ready = sum(1 for r in ready if not r[key])
    predicted_blocked = sum(1 for r in rows if not r[key])
    return {
        "blocker_recall": round(caught / len(blocked), 4) if blocked else 0.0,
        "false_ready_rate": round(1 - caught / len(blocked), 4) if blocked else 0.0,
        "false_block_rate": round(false_ready / len(ready), 4) if ready else 0.0,
        "precision": round(caught / predicted_blocked, 4) if predicted_blocked else 0.0,
    }


def main() -> int:
    items = generate_benchmark_configs(seed=42)
    gate = ReadinessGate()
    rows = []
    start = time.perf_counter()
    for item in items:
        report = gate.evaluate(item["config"])
        rows.append(
            {
                "ready": item["ready"],
                "blocker_class": item["blocker_class"],
                "gate_ready": report.decision == "go",
                "baseline_ready": checklist_baseline(item["config"]),
                "score": round(report.score, 2),
            }
        )
    elapsed = time.perf_counter() - start
    latency_ms = elapsed / len(items) * 1000.0

    per_class = {}
    for row in rows:
        if row["ready"]:
            continue
        bucket = per_class.setdefault(
            row["blocker_class"], {"total": 0, "gate_caught": 0, "baseline_caught": 0}
        )
        bucket["total"] += 1
        bucket["gate_caught"] += 0 if row["gate_ready"] else 1
        bucket["baseline_caught"] += 0 if row["baseline_ready"] else 1

    report = {
        "seed": 42,
        "config_count": len(items),
        "ready_count": sum(1 for r in rows if r["ready"]),
        "blocked_count": sum(1 for r in rows if not r["ready"]),
        "gate": _metrics(rows, "gate_ready"),
        "baseline_checklist_count": _metrics(rows, "baseline_ready"),
        "latency_ms_per_config": round(latency_ms, 4),
        "per_blocker_class": per_class,
        "data": "synthetic",
    }
    out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "report.json")
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")

    print("configs: %d (ready %d, blocked %d)"
          % (report["config_count"], report["ready_count"], report["blocked_count"]))
    for name in ("gate", "baseline_checklist_count"):
        m = report[name]
        print(
            "%s blocker recall %.4f false ready rate %.4f precision %.4f"
            % (name, m["blocker_recall"], m["false_ready_rate"], m["precision"])
        )
    print("latency ms per config: %.4f" % report["latency_ms_per_config"])
    print("wrote %s" % out_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
