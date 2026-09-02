#!/usr/bin/env python3
"""F2a: regenerate the recorded mldsa-native rows of witness/validated.jsonl.

`witness/validated.jsonl` is declared hand-recorded in `witness/PROVENANCE.toml`
and `cupel.analysis.validate` has never had an importer. This replays every
mldsa-native candidate from `witness/direct.jsonl` through `validate.run`
against the pristine ACVP binaries and writes the rows it would have produced,
then diffs them against the recorded ones on the recorded key set.

Writes out/validated.regenerated.jsonl and out/validated.diff.json. Takes the
mldsa-native lock; touches no canonical file.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from _common import WITNESS, jsonl, take_lock  # noqa: E402

from cupel.analysis import validate  # noqa: E402
from cupel.mutate import anchor as anchormod  # noqa: E402
from cupel.runner import percase  # noqa: E402
from cupel.targets import native  # noqa: E402

TARGET = "mldsa-native"
OUT = HERE / "out"
KEYS = ("algorithm", "clause_id", "derived_from", "field", "implemented",
        "isolates_clause", "method", "param_set", "schema", "state", "violates")


def sigver_argv(case: dict) -> list[str]:
    return ["sigVer", f"message={case.get('message', '')}",
            f"context={case.get('context', '')}",
            f"signature={case['signature']}", f"pk={case['pk']}"]


def main() -> int:
    lock = take_lock(TARGET)
    tree = native.tree(TARGET)
    drift = [m.mutation_id for m in anchormod.load_for(TARGET) if anchormod.check(m, tree)]
    if drift:
        sys.exit(f"anchors drifted, refusing: {drift}")
    native.build(TARGET)
    bins = {k: tree / v for k, v in percase.binaries(TARGET).items()}

    direct = [w for w in jsonl.read(WITNESS / "direct.jsonl") if w["algorithm"] == "ML-DSA"]
    recorded = {(w["clause_id"], w["param_set"], w["derived_from"]): w
                for w in jsonl.read(WITNESS / "validated.jsonl")
                if w["algorithm"] == "ML-DSA"}
    regenerated, rows = {}, []
    for w in direct:
        key = (w["clause_id"], w["param_set"], w["derived_from"])
        if key not in recorded:
            continue
        outcome = validate.run(bins[w["param_set"]], sigver_argv(w["case"]),
                               isolating=bool(w["isolates_clause"]))
        row = {
            "algorithm": w["algorithm"], "clause_id": w["clause_id"],
            "derived_from": w["derived_from"], "field": w["field"],
            "implemented": outcome.implemented, "isolates_clause": w["isolates_clause"],
            "method": w["method"], "param_set": w["param_set"], "schema": "witness/2",
            "state": outcome.state, "violates": w["violates"],
        }
        regenerated[key] = row
        rows.append({**row, "returncode": outcome.returncode,
                     "stderr_tail": outcome.stderr[-120:]})
    lock.close()

    diff = []
    for key, rec in recorded.items():
        gen = regenerated.get(key)
        if gen is None:
            diff.append({"key": key, "problem": "no candidate in direct.jsonl"})
            continue
        for k in KEYS:
            if rec.get(k) != gen.get(k):
                diff.append({"key": key, "field": k, "recorded": rec.get(k), "regenerated": gen.get(k)})
    OUT.mkdir(exist_ok=True)
    with open(OUT / "validated.regenerated.jsonl", "w", encoding="utf-8") as fh:
        for r in sorted(rows, key=lambda r: (r["clause_id"], r["param_set"], r["derived_from"])):
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    (OUT / "validated.diff.json").write_text(json.dumps(
        {"recorded_rows": len(recorded), "regenerated_rows": len(regenerated),
         "differences": diff}, indent=1) + "\n", encoding="utf-8")
    states = {}
    for r in rows:
        states[(r["clause_id"], r["state"])] = states.get((r["clause_id"], r["state"]), 0) + 1
    for k, v in sorted(states.items()):
        print(f"  {v:2d}  {k[0]:36s} {k[1]}")
    print(f"recorded {len(recorded)}, regenerated {len(regenerated)}, differences {len(diff)}")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
