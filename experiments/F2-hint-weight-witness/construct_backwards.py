#!/usr/bin/env python3
"""F2c: the hint-weight witness that exists, built from the corpus itself.

A valid ML-DSA signature whose hint row i (i >= 1) is empty carries the same
tally byte for rows i-1 and i. Zeroing row i's tally makes the tally go
backwards, which Algorithm 21's `y[omega+i] < index` guard rejects and nothing
else in the battery notices. With that guard removed (the hint-weight
neutralize mutant) a decoder that keeps the running index reads an empty range
and decodes the signature as before, so the mutant accepts what the pristine
verifier rejects: a non-equivalence witness that needs no producer-side mutant.

Legs, selectable with --leg (default all):
  construct  locate the sources at the newest pin, build the cases, score them
             with the battery (must isolate exactly the hint-weight clause) and
             census every empty hint row in the three ML-DSA files;
  native     replay sources and cases on mldsa-native, pristine and under
             mldsa-native:fips204.alg21.hint-weight:neutralize, rebuilt and
             restored (takes the mldsa-native lock);
  python     the same on py-acvp-pqc through py_verify_helper.py under the
             substrate's interpreter, pristine and under
             py-acvp-pqc:fips204.alg21.hint-weight:neutralize (takes the
             py-acvp-pqc lock).

Writes out/backwards_cases.jsonl, out/empty_row_census.jsonl and
out/witness_backwards.jsonl (flat witness/1 rows, one per case per target).
Nothing under witness/ is touched.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from _common import jsonl, take_lock  # noqa: E402

from cupel.analysis import witness as witmod  # noqa: E402
from cupel.mutate import anchor as anchormod  # noqa: E402
from cupel.predicates import mldsa  # noqa: E402
from cupel.runner import percase  # noqa: E402
from cupel.targets import native  # noqa: E402
from cupel.vectors import lock as lockmod  # noqa: E402

CLAUSE = "fips204.alg21.hint-weight"
RELEASE = "r2026-07-31"
DIRS = ("ML-DSA-sigGen-FIPS204", "ML-DSA-sigGen-FIPS204-tr1", "ML-DSA-sigVer-FIPS204")
REGISTERED = {("ML-DSA-sigGen-FIPS204-tr1", 440), ("ML-DSA-sigGen-FIPS204-tr1", 467),
              ("ML-DSA-sigGen-FIPS204-tr1", 647), ("ML-DSA-sigGen-FIPS204-tr1", 348),
              ("ML-DSA-sigGen-FIPS204-tr1", 518)}
MUTANT = {"mldsa-native": "mldsa-native:fips204.alg21.hint-weight:neutralize",
          "py-acvp-pqc": "py-acvp-pqc:fips204.alg21.hint-weight:neutralize"}
OUT = HERE / "out"
CASES = OUT / "backwards_cases.jsonl"
METHOD = "tally byte of an empty hint row zeroed in a valid corpus signature"
NOTE = ("Built from a valid signature whose hint row {row} is empty (tally {before} "
        "repeated from the row before). Zeroing that tally makes the running tally go "
        "backwards, which only Algorithm 21's weight-order guard refuses; c-tilde, z and "
        "every other hint row are untouched, so the signature violates this clause and "
        "no other.")

# ACVP hashAlg -> (hashlib name, XOF length), as vendor/mldsa-native/test/acvp/acvp_client.py
HASHLIB = {"SHA2-224": ("sha224", None), "SHA2-256": ("sha256", None),
           "SHA2-384": ("sha384", None), "SHA2-512": ("sha512", None),
           "SHA2-512/224": ("sha512_224", None), "SHA2-512/256": ("sha512_256", None),
           "SHA3-224": ("sha3_224", None), "SHA3-256": ("sha3_256", None),
           "SHA3-384": ("sha3_384", None), "SHA3-512": ("sha3_512", None),
           "SHAKE-128": ("shake_128", 32), "SHAKE-256": ("shake_256", 64)}


# ---------------------------------------------------------------------------
# construct
# ---------------------------------------------------------------------------

def empty_rows(sig: bytes, p) -> list[tuple[int, int]]:
    """(row, tally) for every hint row whose tally repeats the previous one."""
    y = mldsa.hint_region(sig, p)
    assert sig.endswith(y), "hint region is not the signature's tail"
    rows, prev = [], 0
    for i in range(p.k):
        lim = y[p.omega + i]
        if lim == prev:
            rows.append((i, lim))
        prev = lim
    return rows


def flat(group: dict, case: dict, vdir: str) -> dict:
    """The case with its group's dispatch fields folded in, as the drivers see it."""
    return {
        "tcId": case["tcId"], "parameterSet": group["parameterSet"],
        "signatureInterface": group.get("signatureInterface"),
        "preHash": group.get("preHash") == "preHash",
        "externalMu": bool(group.get("externalMu")),
        "hashAlg": case.get("hashAlg"), "mu": case.get("mu"),
        "pk": case["pk"], "message": case.get("message", ""),
        "context": case.get("context", ""), "signature": case["signature"],
        "derived_from": f"{vdir} tcId {case['tcId']}",
    }


def construct() -> list[dict]:
    entries = lockmod.load()
    census, built = [], []
    for vdir in DIRS:
        doc = json.loads(lockmod.ensure(RELEASE, f"gen-val/json-files/{vdir}/internalProjection.json", entries))
        for group in doc["testGroups"]:
            p = mldsa.params_of(group)
            gmeta = {k: v for k, v in group.items() if k != "tests"}
            for case in group["tests"]:
                sig = bytes.fromhex(case.get("signature", ""))
                if len(sig) != p.sig_bytes or not case.get("pk"):
                    continue
                if vdir.endswith("sigVer-FIPS204") and not str(case.get("reason", "")).startswith("valid"):
                    continue
                rows = empty_rows(sig, p)
                if not rows:
                    continue
                row, before = rows[0]
                usable = row >= 1
                census.append({"release": RELEASE, "dir": vdir, "tgId": group["tgId"],
                               "tcId": case["tcId"], "param_set": group["parameterSet"],
                               "empty_rows": [r for r, _ in rows], "first_empty_row": row,
                               "tally": before, "usable": usable,
                               "registered": (vdir, case["tcId"]) in REGISTERED,
                               "why_unusable": None if usable else "row 0 empty: its tally is already 0, zeroing is a no-op"})
                if not usable:
                    continue
                y_off = len(sig) - (p.omega + p.k)
                mutated = bytearray(sig)
                mutated[y_off + p.omega + row] = 0
                src = flat(gmeta, case, vdir)
                new = dict(src, signature=bytes(mutated).hex())
                src_violates = witmod.evaluate({**case}, gmeta, "ML-DSA")
                violates = witmod.evaluate({**case, "signature": new["signature"]}, gmeta, "ML-DSA")
                built.append({**new, "source_signature": case["signature"], "hint_row": row,
                              "tally_before": before, "tally_after": 0,
                              "source_violates": src_violates, "violates": violates,
                              "isolates_clause": violates == [CLAUSE]})
    OUT.mkdir(exist_ok=True)
    with open(OUT / "empty_row_census.jsonl", "w", encoding="utf-8") as fh:
        for r in census:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    with open(CASES, "w", encoding="utf-8") as fh:
        for r in built:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    got = {(b["derived_from"].split(" tcId ")[0], b["tcId"]) for b in built}
    print(f"census: {len(census)} empty-row signatures, {sum(c['usable'] for c in census)} usable")
    for b in built:
        print(f"  {b['parameterSet']:10s} {b['derived_from']:36s} {b['signatureInterface']:8s} "
              f"preHash={b['preHash']} row {b['hint_row']} tally {b['tally_before']}->0 "
              f"source violates {b['source_violates']} built violates {b['violates']}")
    problems = []
    if got != REGISTERED:
        problems.append(f"usable set {sorted(got)} differs from the registered {sorted(REGISTERED)}")
    problems += [f"{b['derived_from']} does not isolate: {b['violates']}" for b in built if not b["isolates_clause"]]
    problems += [f"{b['derived_from']} source already violates {b['source_violates']}" for b in built if b["source_violates"]]
    if problems:
        sys.exit("construct: " + "; ".join(problems))
    return built


# ---------------------------------------------------------------------------
# native
# ---------------------------------------------------------------------------

def native_argv(x: dict, signature: str) -> list[str]:
    """The harness command for this interface, as mldsa-native's own client builds it."""
    if x["preHash"]:
        if x["hashAlg"] == "SHAKE-256":
            return ["sigVerPreHashShake256", f"message={x['message']}", f"context={x['context']}",
                    f"signature={signature}", f"pk={x['pk']}"]
        name, xof = HASHLIB[x["hashAlg"]]
        h = hashlib.new(name, bytes.fromhex(x["message"]))
        ph = h.hexdigest() if xof is None else h.hexdigest(xof)
        return ["sigVerPreHash", f"ph={ph}", f"context={x['context']}", f"signature={signature}",
                f"pk={x['pk']}", f"hashAlg={x['hashAlg']}"]
    if x["signatureInterface"] == "external":
        return ["sigVer", f"message={x['message']}", f"context={x['context']}",
                f"signature={signature}", f"pk={x['pk']}"]
    if x["externalMu"]:
        return ["sigVerInternal", f"message={x['mu']}", f"signature={signature}",
                f"pk={x['pk']}", "externalMu=1"]
    return ["sigVerInternal", f"message={x['message']}", f"signature={signature}",
            f"pk={x['pk']}", "externalMu=0"]


def native_verdict(binary: Path, x: dict, signature: str) -> dict:
    argv = native_argv(x, signature)
    proc = subprocess.run([str(binary)] + argv, capture_output=True, text=True)
    if proc.returncode == 0:
        verdict = "accept"
    elif proc.returncode == 1 and ("Argument " in proc.stderr or "acvp_mldsa{lvl}" in proc.stderr):
        verdict = "refused"
    else:
        verdict = "reject"
    return {"verdict": verdict, "rc": proc.returncode, "command": argv[0],
            "stderr_tail": proc.stderr.strip()[-100:]}


def leg_native(cases: list[dict]) -> list[dict]:
    target = "mldsa-native"
    lock = take_lock(target)
    tree = native.tree(target)
    mutant = {m.mutation_id: m for m in anchormod.load_for(target)}[MUTANT[target]]
    if anchormod.check(mutant, tree):
        sys.exit("native anchor drifted, refusing")
    native.build(target)
    bins = {k: tree / v for k, v in percase.binaries(target).items()}
    sha = lambda: {k: hashlib.sha256(v.read_bytes()).hexdigest()[:16] for k, v in bins.items()}  # noqa: E731
    pristine_sha = sha()
    res = {}
    for x in cases:
        b = bins[x["parameterSet"]]
        res[x["tcId"]] = {"source_pristine": native_verdict(b, x, x["source_signature"]),
                          "case_pristine": native_verdict(b, x, x["signature"])}
    originals = anchormod.apply(mutant, tree)
    try:
        native.build(target)
        mutant_sha = sha()
        for x in cases:
            b = bins[x["parameterSet"]]
            res[x["tcId"]]["source_mutant"] = native_verdict(b, x, x["source_signature"])
            res[x["tcId"]]["case_mutant"] = native_verdict(b, x, x["signature"])
    finally:
        anchormod.restore(originals, tree)
        native.build(target)
    assert not anchormod.check(mutant, tree), "tree not restored"
    assert sha() == pristine_sha, "rebuilt binaries differ from the pristine ones"
    lock.close()
    return rows(target, cases, res, pristine_sha, mutant_sha)


# ---------------------------------------------------------------------------
# python
# ---------------------------------------------------------------------------

def py_verify(target: str, xs: list[dict]) -> dict[int, dict]:
    proc = subprocess.run([str(native.interpreter(target)), str(HERE / "py_verify_helper.py")],
                          cwd=native.tree(target), input="".join(json.dumps(x) + "\n" for x in xs),
                          capture_output=True, text=True, timeout=1800)
    if proc.returncode:
        sys.exit(f"helper exited {proc.returncode}: {proc.stderr.strip()[-400:]}")
    out = {}
    for line in proc.stdout.splitlines():
        rec = json.loads(line)
        d = rec["decision"]
        out[rec["tcId"]] = {"verdict": {True: "accept", False: "reject", None: "not_dispatched"}.get(d, "raised"),
                            "raised": rec.get("raised")}
    return out


def leg_python(cases: list[dict]) -> list[dict]:
    target = "py-acvp-pqc"
    lock = take_lock(target)
    tree = native.tree(target)
    if subprocess.run(["git", "-C", str(tree), "diff", "--quiet", "--", "fips204.py", "test_mldsa.py"]).returncode:
        sys.exit("vendored tree has local edits to fips204.py or test_mldsa.py; refusing")
    mutant = {m.mutation_id: m for m in anchormod.load_for(target)}[MUTANT[target]]
    if anchormod.check(mutant, tree):
        sys.exit("python anchor drifted, refusing")
    native.build(target)
    sources = [dict(x, signature=x["source_signature"]) for x in cases]
    src_p, case_p = py_verify(target, sources), py_verify(target, cases)
    originals = anchormod.apply(mutant, tree)
    try:
        src_m, case_m = py_verify(target, sources), py_verify(target, cases)
    finally:
        anchormod.restore(originals, tree)
    assert not anchormod.check(mutant, tree), "tree not restored"
    lock.close()
    res = {x["tcId"]: {"source_pristine": src_p[x["tcId"]], "case_pristine": case_p[x["tcId"]],
                       "source_mutant": src_m[x["tcId"]], "case_mutant": case_m[x["tcId"]]}
           for x in cases}
    digest = hashlib.sha256((tree / "fips204.py").read_bytes()).hexdigest()[:16]
    return rows(target, cases, res, {"fips204.py": digest}, {"fips204.py": "applied in place, restored"})


# ---------------------------------------------------------------------------
# rows and main
# ---------------------------------------------------------------------------

def rows(target: str, cases: list[dict], res: dict, pristine_sha, mutant_sha) -> list[dict]:
    out = []
    for x in cases:
        r = res[x["tcId"]]
        out.append({
            "schema": "witness/1", "target": target, "clause_id": CLAUSE,
            "param_set": x["parameterSet"], "derived_from": x["derived_from"],
            "signature_interface": x["signatureInterface"], "pre_hash": x["preHash"],
            "hash_alg": x["hashAlg"], "hint_row": x["hint_row"],
            "tally_before": x["tally_before"], "tally_after": x["tally_after"],
            "attempt": 0, "method": METHOD,
            "note": NOTE.format(row=x["hint_row"], before=x["tally_before"]),
            "violates": x["violates"], "isolates_clause": x["isolates_clause"],
            "pk": x["pk"], "message": x["message"], "context": x["context"],
            "signature": x["signature"],
            "source_pristine_verdict": r["source_pristine"]["verdict"],
            "source_mutant_verdict": r["source_mutant"]["verdict"],
            "pristine_verdict": r["case_pristine"]["verdict"],
            "mutant_verdict": r["case_mutant"]["verdict"],
            "non_equivalent": r["case_pristine"]["verdict"] == "reject" and r["case_mutant"]["verdict"] == "accept",
            "detail": r, "build_pristine": pristine_sha, "build_mutant": mutant_sha,
        })
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--leg", choices=("construct", "native", "python", "all"), default="all")
    a = ap.parse_args()
    if a.leg in ("construct", "all") or not CASES.exists():
        cases = construct()
    else:
        cases = list(jsonl.read(CASES))
    if a.leg == "construct":
        return 0
    path = OUT / "witness_backwards.jsonl"
    kept = [r for r in jsonl.read(path)] if path.exists() else []
    new = []
    if a.leg in ("native", "all"):
        new += leg_native(cases)
    if a.leg in ("python", "all"):
        new += leg_python(cases)
    done = {r["target"] for r in new}
    merged = [r for r in kept if r["target"] not in done] + new
    with open(path, "w", encoding="utf-8") as fh:
        for r in sorted(merged, key=lambda r: (r["target"], r["param_set"], r["derived_from"])):
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    for r in new:
        print(f"  {r['target']:12s} {r['param_set']:10s} {r['derived_from']:36s} "
              f"src {r['source_pristine_verdict']}/{r['source_mutant_verdict']}  "
              f"case {r['pristine_verdict']}/{r['mutant_verdict']}  witness={r['non_equivalent']}")
    for t in sorted(done):
        n = [r for r in new if r["target"] == t]
        print(f"{t}: {sum(r['non_equivalent'] for r in n)} of {len(n)} witnesses; "
              f"sources accepted pristine {sum(r['source_pristine_verdict'] == 'accept' for r in n)}, "
              f"mutant {sum(r['source_mutant_verdict'] == 'accept' for r in n)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
