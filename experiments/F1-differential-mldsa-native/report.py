#!/usr/bin/env python3
"""Read the native-arm differential beside the Python arm and the ACVP series.

Joins `out/differential.jsonl` (this fill) with `results/differential.jsonl`
(the submitted Python and ML-KEM arms) and the non-voided rows of
`results/verdicts.jsonl`, using the same aggregation `bin/regen.py` uses for
its differential section, and prints the cross-arm comparison per clause and
parameter set. Reads only; writes `out/report.json`.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from _common import RESULTS, jsonl  # noqa: E402

OUT = HERE / "out"


def acvp_counts(rows):
    """mutation_id -> (killed, survived) over non-voided ACVP verdicts."""
    tally = defaultdict(lambda: [0, 0])
    for r in rows:
        if r.get("voided"):
            continue
        v = r.get("exercised", {}).get("verdict")
        if v == "KILLED":
            tally[r["mutation_id"]][0] += 1
        elif v == "SURVIVED":
            tally[r["mutation_id"]][1] += 1
    return tally


def main() -> int:
    native = list(jsonl.read(OUT / "differential.jsonl"))
    canon = list(jsonl.read(RESULTS / "differential.jsonl"))
    acvp = acvp_counts(jsonl.read(RESULTS / "verdicts.jsonl"))
    if not native:
        print("no native rows yet", file=sys.stderr)
        return 1

    print(f"{'mutation':58s} {'set':10s} {'ACVP':8s} {'community':10s} killers")
    for r in sorted(native, key=lambda r: (r["mutation_id"], r["param_set"])):
        k, s = acvp.get(r["mutation_id"], (0, 0))
        print(f"{r['mutation_id']:58s} {r['param_set']:10s} {k}K/{s}S{'':3s} "
              f"{r['verdict']:10s} {r['n_killing']}"
              + (f"  wrong-direction {r['n_wrong_direction']}" if r["n_wrong_direction"] else ""))

    # Cross-arm comparison: same clause and operator on both ML-DSA lineages.
    def key(r):
        _, clause, op = r["mutation_id"].split(":")
        return (clause, op, r["param_set"])
    py = {key(r): r for r in canon if r["mutation_id"].startswith("py-acvp-pqc:")}
    comparison = []
    print("\ncross-arm, same clause and operator, same parameter set")
    for r in sorted(native, key=key):
        p = py.get(key(r))
        if p is None:
            continue
        agree = p["verdict"] == r["verdict"]
        comparison.append({"clause_id": key(r)[0], "operator": key(r)[1],
                           "param_set": r["param_set"], "python": p["verdict"],
                           "native": r["verdict"], "agree": agree,
                           "python_killers": p["n_killing"], "native_killers": r["n_killing"],
                           "native_killing_cases": r["killing_cases"]})
        mark = "" if agree else "   <- DISAGREE"
        print(f"  {key(r)[0]:38s} {key(r)[1]:15s} {r['param_set']:10s} "
              f"py {p['verdict']:9s} ({p['n_killing']:3d})  native {r['verdict']:9s} "
              f"({r['n_killing']:3d}){mark}")

    undetectable = sorted({r["mutation_id"] for r in native
                           if acvp.get(r["mutation_id"], (0, 0))[0] == 0
                           and r["verdict"] == "KILLED"})
    malformed = [r for r in native if r["verdict"] == "MALFORMED_MUTANT"]
    sentinel = [r for r in native if "commitment-hash" in r["mutation_id"]]
    summary = {
        "rows": len(native),
        "killed": sum(r["verdict"] == "KILLED" for r in native),
        "survived": sum(r["verdict"] == "SURVIVED" for r in native),
        "malformed": len(malformed),
        "sentinel_killed_everywhere": all(r["verdict"] == "KILLED" for r in sentinel),
        "never_killed_by_acvp_killed_by_community": undetectable,
        "cross_arm_disagreements": [c for c in comparison if not c["agree"]],
    }
    print("\n" + json.dumps({k: v for k, v in summary.items() if k != "cross_arm_disagreements"}, indent=1))
    for c in summary["cross_arm_disagreements"]:
        print("disagreement:", json.dumps(c))
    (OUT / "report.json").write_text(json.dumps({"summary": summary, "comparison": comparison},
                                                indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
