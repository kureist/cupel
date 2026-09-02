#!/usr/bin/env python3
"""The Demo-issued sets against the published sample files at the newest pin.

The review asked whether the published sample files stand for what the server
issues. This puts the two side by side: group structure and per-group counts,
the battery's column statuses, and for ML-DSA the commitment-hash view from
F3's predicate. Reads the pulled sets and the pinned files; writes
out/compare.json.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from _common import jsonl  # noqa: E402

from cupel.analysis import violation_matrix as vm  # noqa: E402
from cupel.vectors import lock as lockmod  # noqa: E402

PIN = "r2026-07-31"
SETS = {
    "ML-DSA-sigVer-FIPS204": (HERE / "out" / "sessions" / "765285", "ML-DSA", "sigVer"),
    "ML-KEM-encapDecap-FIPS203": (HERE / "out" / "sessions" / "765275", "ML-KEM", "encapDecap"),
}


def demo_doc(session_dir: Path) -> dict:
    prompt = next(f for f in session_dir.glob("vs*.prompt.200.json"))
    expected = next(f for f in session_dir.glob("vs*.expected.200.json"))
    body = next(p for p in json.loads(prompt.read_text()) if isinstance(p, dict) and "testGroups" in p)
    ebody = next(p for p in json.loads(expected.read_text()) if isinstance(p, dict) and "testGroups" in p)
    exp = {(g["tgId"], t["tcId"]): t for g in ebody["testGroups"] for t in g["tests"]}
    for g in body["testGroups"]:
        for t in g["tests"]:
            t.update({k: v for k, v in exp.get((g["tgId"], t["tcId"]), {}).items() if k != "tcId"})
    return body


def shape(doc: dict) -> list[dict]:
    keys = ("parameterSet", "function", "signatureInterface", "preHash", "externalMu", "testType")
    # The published projection writes preHash "none" and externalMu false
    # explicitly; the Demo prompt omits absent fields. Same meaning.
    defaults = {"preHash": "none", "externalMu": False}
    return [{**{k: g.get(k, defaults.get(k)) for k in keys if k in g or (k in defaults and "signatureInterface" in g)},
             "n": len(g["tests"]),
             "n_negative": sum(1 for t in g["tests"] if t.get("testPassed") is False)}
            for g in doc["testGroups"]]


def columns(doc: dict, vdir: str, algorithm: str, mode: str) -> dict:
    rows = vm.build(doc, vdir, algorithm, mode)
    cols = vm.columns(rows, [p.clause_id for p in vm.BATTERIES[algorithm]])
    return {c.clause_id: {"status": c.status, "n_violating": c.n_violating, "n_isolated": c.n_isolated,
                          "n_applicable": c.n_applicable} for c in cols}


def main() -> int:
    entries = lockmod.load()
    out = {"pin": PIN, "sets": {}}
    for vdir, (session_dir, algorithm, mode) in SETS.items():
        demo = demo_doc(session_dir)
        pinned = json.loads(lockmod.ensure(PIN, f"gen-val/json-files/{vdir}/internalProjection.json", entries))
        d_shape, p_shape = shape(demo), shape(pinned)
        d_cols, p_cols = columns(demo, vdir, algorithm, mode), columns(pinned, vdir, algorithm, mode)
        same_shape = [{k: v for k, v in g.items() if k != "n_negative"} for g in d_shape] == \
                     [{k: v for k, v in g.items() if k != "n_negative"} for g in p_shape]
        entry = {
            "demo_groups": len(d_shape), "demo_cases": sum(g["n"] for g in d_shape),
            "pinned_groups": len(p_shape), "pinned_cases": sum(g["n"] for g in p_shape),
            "same_group_structure_and_counts": same_shape,
            "demo_negatives": sum(g["n_negative"] for g in d_shape),
            "pinned_negatives": sum(g["n_negative"] for g in p_shape),
            "demo_columns": d_cols, "pinned_columns": p_cols,
            "status_differences": {c: (p_cols[c]["status"], d_cols[c]["status"]) for c in d_cols if d_cols[c]["status"] != p_cols[c]["status"]},
            "demo_shape": d_shape,
        }
        if algorithm == "ML-DSA":
            ct = list(jsonl.read(session_dir / "ctilde.jsonl"))
            entry["commitment_view"] = dict(Counter(f"expected={r['expected_pass']} ct_equal={r['ct_equal']}" for r in ct))
        out["sets"][vdir] = entry
        print(f"{vdir}: demo {entry['demo_groups']} groups / {entry['demo_cases']} cases, pinned {entry['pinned_groups']} / {entry['pinned_cases']}, "
              f"same structure {same_shape}; negatives demo {entry['demo_negatives']} pinned {entry['pinned_negatives']}")
        for c in d_cols:
            mark = "" if d_cols[c]["status"] == p_cols[c]["status"] else "   <- differs"
            print(f"    {c:36s} pinned {p_cols[c]['status']:8s} {p_cols[c]['n_violating']:3d}/{p_cols[c]['n_isolated']:3d}   demo {d_cols[c]['status']:8s} {d_cols[c]['n_violating']:3d}/{d_cols[c]['n_isolated']:3d}{mark}")
    (HERE / "out" / "compare.json").write_text(json.dumps(out, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
