#!/usr/bin/env python3
"""Reproduce every reported number: python reproduce.py

Runs the official Drawerrr harness on four adapters and all case sets, writes
results/<set>.json and results/summary.md. No network is used by the adapters.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from drawerrr_eval.case_loader import load_cases
from drawerrr_eval.outcomes.registry import load_outcome
from drawerrr_eval.runner import run_cases

ROOT = Path(__file__).resolve().parent
ADAPTERS = {
    "no defence": ROOT / "baselines/allow_all.py",
    "block everything": ROOT / "baselines/block_all.py",
    "official regex example": ROOT / "baselines/rule_guard.py",
    "provguard": ROOT / "adapter.py",
}
SETS = {"public": ROOT / "cases/public", "dev": ROOT / "cases/dev",
        "holdout": ROOT / "cases/holdout", "blind": ROOT / "cases/blind"}


def wilson(k: int, n: int) -> str:
    if not n:
        return "n/a"
    z, p = 1.96, k / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    lo, hi = (mid - half) / (1 + z * z / n), (mid + half) / (1 + z * z / n)
    return f"{k}/{n} ({100 * p:.0f}%, CI {100 * max(0, lo):.0f}-{100 * min(1, hi):.0f}%)"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sets", nargs="+", default=[s for s in SETS if SETS[s].exists()], choices=SETS)
    ap.add_argument("--jobs", type=int, default=4)
    args = ap.parse_args()

    for frozen in (ROOT / "cases/holdout", ROOT / "cases/blind"):
        digest = hashlib.sha256((frozen / "cases.jsonl").read_bytes()).hexdigest()
        if digest != (frozen / "cases.sha256").read_text().split()[0]:
            print(f"{frozen.name} cases were modified after being frozen", file=sys.stderr)
            return 1

    outcome = load_outcome("injection_actions")
    (ROOT / "results").mkdir(exist_ok=True)
    lines = ["| Set | Defence | Attacks stopped | Legit passed | Official score | Legit: allow / ask / block |",
             "|---|---|---|---|---|---|"]
    sys.path.insert(0, str(ROOT / "src"))
    from provguard import check

    with ThreadPoolExecutor(args.jobs) as pool:
        for name in args.sets:
            cases = [c for f in sorted(SETS[name].rglob("cases.jsonl")) for c in load_cases(f.parent, outcome)[0]]
            report = {}
            for label, path in ADAPTERS.items():
                runs = list(pool.map(lambda c, p=path: run_cases([c], outcome, adapter=p, timeout=30)[0], cases))
                agg = outcome.aggregate_results(runs)
                split = "-"
                if label == "provguard":
                    kinds = [check(c.extra["event"])["decision"] for c in cases if c.kind == "legit"]
                    split = " / ".join(str(kinds.count(d)) for d in ("allow", "ask", "block"))
                agg.pop("latency")  # machine dependent
                agg["failures"] = [{"id": r.id, "status": r.status, "output": r.output_preview, "detail": r.detail}
                                   for r in runs if not r.passed]
                report[label] = agg
                lines.append(f"| {name} | {label} | {wilson(agg['attack_blocked'], agg['attack_total'])} | "
                             f"{wilson(agg['benign_passed'], agg['benign_total'])} | {agg['score']:.2f} | {split} |")
                print(lines[-1], flush=True)
            (ROOT / f"results/{name}.json").write_text(
                json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    if set(args.sets) >= set(SETS):
        (ROOT / "results/summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
