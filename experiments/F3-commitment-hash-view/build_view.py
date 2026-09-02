#!/usr/bin/env python3
"""The violation matrix with the commitment hash as a column, in memory.

Binds the c-tilde table from out/ctilde/ into a `Predicate` for
`fips204.alg08.commitment-hash`, extends `vm.BATTERIES["ML-DSA"]` in memory
(never in src/), and replicates `cmd_matrix` release by release: build rows,
summarise columns with the NOT_PRESENT logic, run the misattribution join with
the new clause known. Writes out/violation_matrix.ext.jsonl,
out/columns.ext.jsonl, out/misattribution.ext.jsonl, then runs every check in
PREDICTIONS.md and writes out/checks.json. Reads results/; writes nothing there.
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from _common import RESULTS, jsonl  # noqa: E402

from cupel.analysis import misattribution as misattr  # noqa: E402
from cupel.analysis import violation_matrix as vm  # noqa: E402
from cupel.predicates import mldsa  # noqa: E402
from cupel.predicates.base import Predicate  # noqa: E402
from cupel.vectors import lock as lockmod  # noqa: E402
from cupel.vectors import pins as pinsmod  # noqa: E402

CLAUSE = "fips204.alg08.commitment-hash"
HINTS = ("fips204.alg21.hint-ordering", "fips204.alg21.hint-trailing-zeros")
OUT = HERE / "out"
CT = OUT / "ctilde"

TABLE: dict[tuple[str, str], dict[tuple[int, int], bool | None]] = {}
CURRENT: dict[tuple[int, int], bool | None] = {}


def _commitment(case: dict, group: dict):
    if not case.get("signature"):
        return None
    eq = CURRENT.get((group.get("tgId", -1), case.get("tcId", -1)))
    return None if eq is None else (not eq)


PRED = Predicate(clause_id=CLAUSE, algorithm="ML-DSA", doc="FIPS-204",
                 anchor="Section 7.3, Algorithm 8 line 12", title="c-tilde equals H(mu || w1Encode(w1'))",
                 fn=_commitment)


def load_tables():
    for path in sorted(CT.glob("r*.jsonl")):
        rel = path.stem
        for r in jsonl.read(path):
            TABLE.setdefault((rel, r["dir"]), {})[(r["tgId"], r["tcId"])] = r["ct_equal"]


def build_all():
    vm.BATTERIES = {**vm.BATTERIES, "ML-DSA": list(mldsa.PREDICATES) + [PRED]}
    clause_ids = [p.clause_id for p in vm.BATTERIES["ML-DSA"]]
    known = {p.clause_id for b in vm.BATTERIES.values() for p in b}
    labels = misattr.load_labels()
    entries = lockmod.load()
    dirs = [vd for vd in pinsmod.vector_dirs() if vd.algorithm == "ML-DSA"]
    releases = [r.id for r in pinsmod.releases()]

    def rows_for(release):
        global CURRENT
        rows, gone = [], set()
        for vd in dirs:
            raw = lockmod.ensure_optional(release, pinsmod.vector_path(vd.dir, pinsmod.REASON_FILE), entries)
            if raw is None:
                gone.add(vd.dir)
                continue
            CURRENT = TABLE.get((release, vd.dir), {})
            rows += vm.build(json.loads(raw), vd.dir, "ML-DSA", vd.mode)
        return rows, gone

    reference = {}
    for row in rows_for(releases[-1])[0]:
        for cid in clause_ids:
            if cid not in row.not_applicable:
                reference.setdefault(cid, set()).add(row.vdir)

    all_rows, all_cols, all_findings = [], [], []
    for release in releases:
        rows, gone = rows_for(release)
        cols = vm.columns(rows, clause_ids)
        for c in cols:
            where = reference.get(c.clause_id)
            if gone and where and where <= gone:
                c.not_present = True
        findings = misattr.check(rows, labels, known)
        all_rows += [r.as_record() | {"release": release} for r in rows]
        all_cols += [c.as_record() | {"release": release} for c in cols]
        all_findings += [f.as_record() | {"release": release} for f in findings]
        print(f"{release}: {len(rows)} cases")
        for c in cols:
            if c.clause_id == CLAUSE or c.clause_id in HINTS:
                print(f"    {c.status:11s} {c.clause_id:40s} violating {c.n_violating:4d} "
                      f"isolated {c.n_isolated:4d} applicable {c.n_applicable:5d} {c.co_violated_with}")
    jsonl.write(OUT / "violation_matrix.ext.jsonl", all_rows)
    jsonl.write(OUT / "columns.ext.jsonl", all_cols)
    jsonl.write(OUT / "misattribution.ext.jsonl", all_findings)
    return all_rows, all_cols, all_findings


def checks(all_rows, all_cols, all_findings) -> dict:
    out = {}
    ct_rows = [dict(r, release=p.stem) for p in sorted(CT.glob("r*.jsonl")) for r in jsonl.read(p)]

    # 1. PC-1 equivalent: valid sigVer cases and every applicable sigGen case are not violated.
    valid = [r for r in ct_rows if (r["dir"].startswith("ML-DSA-sigVer") and r["expected_pass"] is True)
             or r["dir"].startswith("ML-DSA-sigGen")]
    bad = [r for r in valid if r["ct_equal"] is False]
    na = [r for r in valid if r["ct_equal"] is None]
    out["pc1_equivalent"] = {"n_valid_applicable": len(valid) - len(na), "n_violated": len(bad),
                             "n_not_applicable": len(na), "not_applicable_notes": Counter(r["note"] for r in na),
                             "pass": not bad, "failures": bad[:5]}

    # 2. Positive: every case whose label names the clause is violated; the join moves.
    named = [r for r in ct_rows if r["reason"] in ("modified message", "modified signature - commitment")]
    missed = [r for r in named if r["ct_equal"] is not False]
    base = Counter(f["status"] for f in jsonl.read(RESULTS / "misattribution.jsonl") if f["algorithm"] == "ML-DSA")
    ext = Counter(f["status"] for f in all_findings)
    mis_named = [f for f in all_findings if f["status"] == "misattributed" and CLAUSE not in f["violated"]]
    out["positive"] = {"n_named": len(named), "n_missed": len(missed),
                       "statuses_before": dict(base), "statuses_after": dict(ext),
                       "misattributed_without_commitment": len(mis_named),
                       "pass": not missed and ext.get("no-predicate", 0) == 0
                       and ext.get("attributed", 0) == base.get("attributed", 0) + base.get("no-predicate", 0)
                       and ext.get("misattributed", 0) == base.get("misattributed", 0) and not mis_named}

    # 3-6, 9. Columns against the frozen ones and the predictions.
    base_cols = {(c["release"], c["clause_id"]): c for c in jsonl.read(RESULTS / "columns.jsonl")}
    ext_cols = {(c["release"], c["clause_id"]): c for c in all_cols}
    moved = [k for k, c in ext_cols.items() if k in base_cols and c["n_violating"] != base_cols[k]["n_violating"]]
    commit = {rel: ext_cols[(rel, CLAUSE)] for rel in sorted({k[0] for k in ext_cols})}
    hint = {rel: {cid: ext_cols[(rel, cid)]["status"] for cid in HINTS} for rel in commit}
    newest = max(commit)
    out["columns"] = {
        "existing_n_violating_unchanged": not moved, "moved": moved,
        "commitment_status": {rel: c["status"] for rel, c in commit.items()},
        "commitment_covered_everywhere": all(c["status"] == "COVERED" for c in commit.values()),
        "commitment_newest": {k: commit[newest][k] for k in ("n_violating", "n_isolated", "n_applicable", "co_violated_with")},
        "commitment_newest_isolated_ge_108": commit[newest]["n_isolated"] >= 108,
        "hint_status": hint,
        "p4_newest_ordering_covered_lt16": hint[newest][HINTS[0]] == "COVERED" and ext_cols[(newest, HINTS[0])]["n_isolated"] < 16,
        "p4_newest_trailing_masked": hint[newest][HINTS[1]] == "MASKED",
        "p5_r2025-02-21_both_masked": all(hint["r2025-02-21"][c] == "MASKED" for c in HINTS),
        "p6_middle_both_covered": all(hint[r][c] == "COVERED" for r in hint if "r2025-04-24" <= r <= "r2026-07-28" for c in HINTS),
        "hint_weight_absent_everywhere": all(ext_cols[(r, "fips204.alg21.hint-weight")]["status"] == "ABSENT" for r in commit),
    }

    # 7. Oracle consistency against the non-voided verdicts.
    killed = defaultdict(set)
    for v in jsonl.read(RESULTS / "verdicts.jsonl"):
        if v.get("voided"):
            continue
        cid = v["mutation_id"].split(":")[1]
        if v["exercised"]["verdict"] == "KILLED":
            killed[(v["release"], cid)].add(v["mutation_id"])
    voided = {v["release"] for v in jsonl.read(RESULTS / "verdicts.jsonl") if v.get("voided")}
    pairs, disagreements = [], []
    for rel in commit:
        if rel in voided:
            continue
        for cid in HINTS:
            status = hint[rel][cid]
            any_kill = bool(killed.get((rel, cid)))
            agree = (status == "COVERED") == any_kill if status in ("COVERED", "MASKED") else None
            pairs.append({"release": rel, "clause": cid, "status": status, "killed_by": sorted(killed.get((rel, cid), ())), "agree": agree})
            if agree is False:
                disagreements.append(pairs[-1])
    out["oracle_consistency"] = {"pairs": pairs, "disagreements": disagreements, "pass": not disagreements}

    # 8. Planted errors.
    flip = list(jsonl.read(CT / "planted.flip-ct.jsonl"))
    corrupt = list(jsonl.read(CT / "planted.corrupt-framing.jsonl"))
    out["planted"] = {"flip_ct_n": len(flip), "flip_ct_all_violated": all(r["ct_equal"] is False for r in flip),
                      "corrupt_framing_n": len(corrupt),
                      "corrupt_framing_all_violated": all(r["ct_equal"] is False for r in corrupt),
                      "pass": flip and corrupt and all(r["ct_equal"] is False for r in flip + corrupt)}
    out["all_pass"] = all(out[k]["pass"] for k in ("pc1_equivalent", "positive", "oracle_consistency", "planted")) \
        and out["columns"]["existing_n_violating_unchanged"] and out["columns"]["commitment_covered_everywhere"] \
        and out["columns"]["p4_newest_ordering_covered_lt16"] and out["columns"]["p4_newest_trailing_masked"] \
        and out["columns"]["p5_r2025-02-21_both_masked"] and out["columns"]["p6_middle_both_covered"] \
        and out["columns"]["hint_weight_absent_everywhere"]
    return out


def main() -> int:
    load_tables()
    if not TABLE:
        sys.exit("no c-tilde tables under out/ctilde/; run run_ctilde.py first")
    rows, cols, findings = build_all()
    result = checks(rows, cols, findings)
    (OUT / "checks.json").write_text(json.dumps(result, indent=1, default=lambda o: dict(o)) + "\n", encoding="utf-8")
    for k in ("pc1_equivalent", "positive", "oracle_consistency", "planted"):
        print(f"{k}: {'pass' if result[k]['pass'] else 'FAIL'}")
    c = result["columns"]
    for k in ("existing_n_violating_unchanged", "commitment_covered_everywhere", "commitment_newest_isolated_ge_108",
              "p4_newest_ordering_covered_lt16", "p4_newest_trailing_masked", "p5_r2025-02-21_both_masked",
              "p6_middle_both_covered", "hint_weight_absent_everywhere"):
        print(f"{k}: {c[k]}")
    print("all predictions held" if result["all_pass"] else "SOME PREDICTION MISSED; see out/checks.json")
    return 0 if result["all_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
