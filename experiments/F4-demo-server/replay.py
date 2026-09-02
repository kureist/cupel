#!/usr/bin/env python3
"""Replay the Demo-issued vector sets through the paper's substrates and mutants.

For each substrate, the pristine build first (baseline agreement with the
server's expected results), then every mutation record the target carries,
applied with `anchor.apply` in a try and restored in a finally. Verdicts use
the paper's rule: a permissive mutant is KILLED when a case the server expects
to fail is accepted; a strict one when a case expected to pass is rejected.

  py-acvp-pqc   the ML-DSA sigVer set through the shipped per-case driver,
                all four interfaces; the Demo file is placed where the driver
                reads the pinned export and the export is restored afterwards
  mldsa-native  the external pure groups through `sigVer` (the paper's C path)
  mlkem-native  the ML-KEM set through the harness: encaps AFT, decaps VAL and
                both key checks

Writes out/replay/<target>.jsonl and out/replay/baseline.json. Takes each
target's measure lock in turn. Reads the pulled sets; nothing canonical moves.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from _common import take_lock  # noqa: E402

from cupel.mutate import anchor as anchormod  # noqa: E402
from cupel.runner import percase  # noqa: E402
from cupel.targets import native  # noqa: E402
from cupel.vectors import lock as lockmod  # noqa: E402

MLDSA = HERE / "out" / "sessions" / "765285"
MLKEM = HERE / "out" / "sessions" / "765275"
OUT = HERE / "out" / "replay"
PIN = "r2026-07-31"


def merged(session_dir: Path) -> dict:
    prompt = next(f for f in session_dir.glob("vs*.prompt.200.json"))
    expected = next(f for f in session_dir.glob("vs*.expected.200.json"))
    body = next(p for p in json.loads(prompt.read_text()) if isinstance(p, dict) and "testGroups" in p)
    ebody = next(p for p in json.loads(expected.read_text()) if isinstance(p, dict) and "testGroups" in p)
    exp = {(g["tgId"], t["tcId"]): t for g in ebody["testGroups"] for t in g["tests"]}
    for g in body["testGroups"]:
        for t in g["tests"]:
            t.update({k: v for k, v in exp.get((g["tgId"], t["tcId"]), {}).items() if k != "tcId"})
            # The server does not label its negatives for clients; the
            # substrate's loader prints the label on a mismatching case, so a
            # placeholder keeps that diagnostic from raising.
            if "testPassed" in t:
                t.setdefault("reason", "valid" if t["testPassed"] else "negative, unlabelled by the server")
    return body


def verdict(direction: str, outcomes: dict, base: dict) -> dict:
    """outcomes and base map case key -> observed accept (True/False/None)."""
    flipped_neg = sorted(k for k, v in outcomes.items() if base.get(k) is False and v is True)
    flipped_pos = sorted(k for k, v in outcomes.items() if base.get(k) is True and v is False)
    killed = bool(flipped_neg) if direction == "permissive" else bool(flipped_pos)
    return {"verdict": "KILLED" if killed else "SURVIVED",
            "negatives_now_accepted": flipped_neg, "valid_now_rejected": flipped_pos}


def records(target: str):
    return sorted(anchormod.load_for(target), key=lambda m: m.mutation_id)


def direction_of(m) -> str:
    return "strict" if getattr(m, "cls", getattr(m, "class_", "")) == "strengthen_predicate" else "permissive"


# ---------------------------------------------------------------------------
# py-acvp-pqc
# ---------------------------------------------------------------------------

def run_py(doc: dict) -> dict:
    target = "py-acvp-pqc"
    tree = native.tree(target)
    proc = subprocess.run([str(native.interpreter(target)), native.TARGETS[target]["percase_driver"]],
                          cwd=tree, capture_output=True, text=True, timeout=3600)
    out = {}
    for line in proc.stdout.splitlines():
        if line.startswith(percase.PERCASE_PREFIX):
            rec = json.loads(line[len(percase.PERCASE_PREFIX):])
            if not rec.get("summary"):
                out[(rec["param_set"], rec["tc_id"])] = rec["observed_pass"]
    if not out:
        sys.exit(f"py driver emitted no records: rc {proc.returncode} {proc.stderr[-300:]}")
    return out


def leg_py(doc: dict, expected: dict) -> list[dict]:
    target = "py-acvp-pqc"
    lock = take_lock(target)
    tree = native.tree(target)
    if subprocess.run(["git", "-C", str(tree), "diff", "--quiet", "--", "fips204.py", "test_mldsa.py"]).returncode:
        sys.exit("vendored tree has local edits; refusing")
    native.build(target)
    entries = lockmod.load()
    dest = tree / native.TARGETS[target]["corpus_subdir"] / "ML-DSA-sigVer-FIPS204"
    rows = []
    try:
        dest.mkdir(parents=True, exist_ok=True)
        # The substrate's loader reads all three files of a vector directory;
        # the merged Demo document serves as prompt and projection alike, and
        # the expected results are the server's own.
        expected_body = next(p for p in json.loads(next(MLDSA.glob("vs*.expected.200.json")).read_text())
                             if isinstance(p, dict) and "testGroups" in p)
        for name, payload in (("prompt.json", doc), ("internalProjection.json", doc), ("expectedResults.json", expected_body)):
            (dest / name).write_text(json.dumps(payload))
        base = run_py(doc)
        agree = sum(1 for k, v in base.items() if expected.get(k) == v)
        rows.append({"target": target, "mutation_id": None, "build": "pristine", "n_cases": len(base),
                     "baseline_agreement": agree, "disagreements": sorted(k for k, v in base.items() if expected.get(k) != v)})
        for m in records(target):
            if anchormod.check(m, tree):
                rows.append({"target": target, "mutation_id": m.mutation_id, "build": "mutant", "verdict": "ANCHOR_DRIFT"})
                continue
            originals = anchormod.apply(m, tree)
            try:
                got = run_py(doc)
            finally:
                anchormod.restore(originals, tree)
            assert not anchormod.check(m, tree)
            rows.append({"target": target, "mutation_id": m.mutation_id, "build": "mutant",
                         "direction": direction_of(m), **verdict(direction_of(m), got, base)})
            print(f"  {target:12s} {m.mutation_id:60s} {rows[-1]['verdict']}", flush=True)
    finally:
        native.export_corpus(target, PIN, entries)
    lock.close()
    return rows


# ---------------------------------------------------------------------------
# mldsa-native
# ---------------------------------------------------------------------------

def run_native_sigver(doc: dict) -> dict:
    out = {}
    for o in percase.run_sigver("mldsa-native", doc):
        out[(o.param_set, o.tc_id)] = o.observed_pass
    return out


def leg_mldsa_native(doc: dict, expected: dict) -> list[dict]:
    target = "mldsa-native"
    lock = take_lock(target)
    tree = native.tree(target)
    native.build(target)
    bins = {k: tree / v for k, v in percase.binaries(target).items()}
    sha = lambda: {k: hashlib.sha256(v.read_bytes()).hexdigest()[:16] for k, v in bins.items()}  # noqa: E731
    pristine = sha()
    base = run_native_sigver(doc)
    rows = [{"target": target, "mutation_id": None, "build": "pristine", "n_cases": len(base),
             "baseline_agreement": sum(1 for k, v in base.items() if expected.get(k) == v),
             "disagreements": sorted(k for k, v in base.items() if expected.get(k) != v),
             "note": "external pure groups only, the paper's C per-case path"}]
    for m in records(target):
        if anchormod.check(m, tree):
            rows.append({"target": target, "mutation_id": m.mutation_id, "build": "mutant", "verdict": "ANCHOR_DRIFT"})
            continue
        originals = anchormod.apply(m, tree)
        try:
            native.build(target)
            got = run_native_sigver(doc)
        finally:
            anchormod.restore(originals, tree)
            native.build(target)
        assert not anchormod.check(m, tree)
        rows.append({"target": target, "mutation_id": m.mutation_id, "build": "mutant",
                     "direction": direction_of(m), **verdict(direction_of(m), got, base)})
        print(f"  {target:12s} {m.mutation_id:60s} {rows[-1]['verdict']}", flush=True)
    assert sha() == pristine, "binaries not restored"
    lock.close()
    return rows


# ---------------------------------------------------------------------------
# mlkem-native
# ---------------------------------------------------------------------------

KEM_BIN = {"ML-KEM-512": "test/build/mlkem512/bin/acvp_mlkem512",
           "ML-KEM-768": "test/build/mlkem768/bin/acvp_mlkem768",
           "ML-KEM-1024": "test/build/mlkem1024/bin/acvp_mlkem1024"}


def run_kem(doc: dict) -> dict:
    """observed accept per case: key checks by testPassed line, encaps by
    (c, k) equality with the expected results, decaps by k equality."""
    tree = native.tree("mlkem-native")
    out = {}
    for g in doc["testGroups"]:
        b = tree / KEM_BIN[g["parameterSet"]]
        fn = g["function"]
        for t in g["tests"]:
            key = (g["parameterSet"], t["tcId"])
            if fn == "encapsulationKeyCheck":
                argv = ["encapDecap", "VAL", "encapsulationKeyCheck", f"ek={t['ek']}"]
            elif fn == "decapsulationKeyCheck":
                argv = ["encapDecap", "VAL", "decapsulationKeyCheck", f"dk={t['dk']}"]
            elif fn == "encapsulation":
                argv = ["encapDecap", "AFT", "encapsulation", f"ek={t['ek']}", f"m={t['m']}"]
            else:
                argv = ["encapDecap", "VAL", "decapsulation", f"dk={t['dk']}", f"c={t['c']}"]
            p = subprocess.run([str(b)] + argv, capture_output=True, text=True)
            text = p.stdout
            if fn.endswith("KeyCheck"):
                out[key] = ("testPassed=1" in text) if p.returncode == 0 else None
            elif fn == "encapsulation":
                out[key] = (f"c={t.get('c', '')}".lower() in text.lower() and f"k={t.get('k', '')}".lower() in text.lower()) if p.returncode == 0 else None
            else:
                out[key] = (f"k={t.get('k', '')}".lower() in text.lower()) if p.returncode == 0 else None
    return out


def leg_mlkem_native(doc: dict) -> list[dict]:
    target = "mlkem-native"
    lock = take_lock(target)
    tree = native.tree(target)
    native.build(target)
    bins = {k: tree / v for k, v in KEM_BIN.items()}
    sha = lambda: {k: hashlib.sha256(v.read_bytes()).hexdigest()[:16] for k, v in bins.items()}  # noqa: E731
    pristine = sha()
    expected = {}
    for g in doc["testGroups"]:
        for t in g["tests"]:
            expected[(g["parameterSet"], t["tcId"])] = t.get("testPassed", True)
    base = run_kem(doc)
    rows = [{"target": target, "mutation_id": None, "build": "pristine", "n_cases": len(base),
             "baseline_agreement": sum(1 for k, v in base.items() if expected.get(k) == v),
             "disagreements": sorted(k for k, v in base.items() if expected.get(k) != v)}]
    for m in records(target):
        if anchormod.check(m, tree):
            rows.append({"target": target, "mutation_id": m.mutation_id, "build": "mutant", "verdict": "ANCHOR_DRIFT"})
            continue
        originals = anchormod.apply(m, tree)
        try:
            native.build(target)
            got = run_kem(doc)
        finally:
            anchormod.restore(originals, tree)
            native.build(target)
        assert not anchormod.check(m, tree)
        rows.append({"target": target, "mutation_id": m.mutation_id, "build": "mutant",
                     "direction": direction_of(m), **verdict(direction_of(m), got, base)})
        print(f"  {target:12s} {m.mutation_id:60s} {rows[-1]['verdict']}", flush=True)
    assert sha() == pristine, "binaries not restored"
    lock.close()
    return rows


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    dsa = merged(MLDSA)
    kem = merged(MLKEM)
    dsa_expected = {(g["parameterSet"], t["tcId"]): t["testPassed"] for g in dsa["testGroups"] for t in g["tests"]}
    only = sys.argv[1] if len(sys.argv) > 1 else None
    legs = {"py-acvp-pqc": lambda: leg_py(dsa, dsa_expected),
            "mldsa-native": lambda: leg_mldsa_native(dsa, dsa_expected),
            "mlkem-native": lambda: leg_mlkem_native(kem)}
    for name, leg in legs.items():
        if only and name != only:
            continue
        rows = leg()
        t = rows[0]["target"]
        with open(OUT / f"{t}.jsonl", "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps({k: (v if not isinstance(v, list) else [list(x) if isinstance(x, tuple) else x for x in v]) for k, v in r.items()}, sort_keys=True) + "\n")
        print(f"{t}: baseline {rows[0]['baseline_agreement']}/{rows[0]['n_cases']}, "
              f"{sum(1 for r in rows if r.get('verdict') == 'KILLED')} killed, "
              f"{sum(1 for r in rows if r.get('verdict') == 'SURVIVED')} survived", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
