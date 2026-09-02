#!/usr/bin/env python3
"""F2b: the nine rejected hint-weight candidates through the hint-weight mutant.

For each candidate: the unperturbed source case must be ACCEPTED by the pristine
binary (the vacuity guard, or the harness path is wrong); the candidate is
REJECTED; then the mutant is applied, the binaries rebuilt, and both are replayed
again; then the tree is restored and rebuilt. The registered prediction is that
the mutant still rejects every candidate. The sig-length candidates ride along
as the check that acceptance is not universal under the mutant.

Writes out/mutant_replay.jsonl. Takes the mldsa-native lock.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from _common import WITNESS, jsonl, take_lock  # noqa: E402

from cupel.mutate import anchor as anchormod  # noqa: E402
from cupel.runner import percase  # noqa: E402
from cupel.targets import native  # noqa: E402
from cupel.vectors import lock as lockmod  # noqa: E402

TARGET = "mldsa-native"
MUTANT = "mldsa-native:fips204.alg21.hint-weight:neutralize"
RELEASE = "r2026-07-31"
OUT = HERE / "out"


def sigver(binary: Path, case: dict) -> dict:
    proc = subprocess.run(
        [str(binary), "sigVer", f"message={case.get('message', '')}",
         f"context={case.get('context', '')}", f"signature={case['signature']}",
         f"pk={case['pk']}"], capture_output=True, text=True)
    if proc.returncode == 0:
        state = "ACCEPTED"
    elif proc.returncode == 1 and ("Argument " in proc.stderr or "sigVer message=HEX" in proc.stderr):
        state = "HARNESS_REFUSED"
    else:
        state = "REJECTED"
    return {"state": state, "rc": proc.returncode, "stderr_tail": proc.stderr.strip()[-100:]}


def source_case(derived_from: str, entries: dict) -> dict:
    """The unperturbed case a candidate was built from, from the pinned corpus."""
    vdir, _, tc = derived_from.partition(" tcId ")
    data = lockmod.ensure(RELEASE, f"gen-val/json-files/{vdir}/internalProjection.json", entries)
    for group in json.loads(data)["testGroups"]:
        for case in group["tests"]:
            if case["tcId"] == int(tc):
                return {**case, "signatureInterface": group.get("signatureInterface"),
                        "preHash": group.get("preHash"), "externalMu": group.get("externalMu")}
    raise KeyError(derived_from)


def digests(bins: dict) -> dict:
    return {k: hashlib.sha256(v.read_bytes()).hexdigest()[:16] for k, v in bins.items()}


def main() -> int:
    lock = take_lock(TARGET)
    tree = native.tree(TARGET)
    muts = {m.mutation_id: m for m in anchormod.load_for(TARGET)}
    mutant = muts[MUTANT]
    if anchormod.check(mutant, tree):
        sys.exit("anchor drifted, refusing")
    entries = lockmod.load()
    bins = {k: tree / v for k, v in percase.binaries(TARGET).items()}
    cands = [w for w in jsonl.read(WITNESS / "direct.jsonl")
             if w["algorithm"] == "ML-DSA"
             and w["clause_id"] in ("fips204.alg21.hint-weight", "fips204.s3.6.2.sig-length")]
    for w in cands:
        w["source"] = source_case(w["derived_from"], entries)
        assert w["source"]["signatureInterface"] == "external" and w["source"]["preHash"] == "pure", \
            f"{w['derived_from']} is not an external pure case; sigVer cannot drive it"

    native.build(TARGET)
    pristine_sha = digests(bins)
    for w in cands:
        w["source_pristine"] = sigver(bins[w["param_set"]], w["source"])
        w["candidate_pristine"] = sigver(bins[w["param_set"]], w["case"])
    originals = anchormod.apply(mutant, tree)
    try:
        native.build(TARGET)
        mutant_sha = digests(bins)
        for w in cands:
            w["candidate_mutant"] = sigver(bins[w["param_set"]], w["case"])
            w["source_mutant"] = sigver(bins[w["param_set"]], w["source"])
    finally:
        anchormod.restore(originals, tree)
        native.build(TARGET)
    assert not anchormod.check(mutant, tree), "tree not restored"
    assert digests(bins) == pristine_sha, "rebuilt binaries differ from the pristine ones"
    lock.close()

    rows = []
    for w in cands:
        hw = w["clause_id"] == "fips204.alg21.hint-weight"
        predicted = "REJECTED" if hw else "HARNESS_REFUSED"
        rows.append({
            "schema": "experiment/witness-replay/1",
            "clause_id": w["clause_id"], "param_set": w["param_set"],
            "derived_from": w["derived_from"], "mutation_id": MUTANT, "target": TARGET,
            "source_pristine": w["source_pristine"]["state"],
            "candidate_pristine": w["candidate_pristine"]["state"],
            "candidate_mutant": w["candidate_mutant"]["state"],
            "source_mutant": w["source_mutant"]["state"],
            "rc": {k: w[k]["rc"] for k in ("source_pristine", "candidate_pristine",
                                             "candidate_mutant", "source_mutant")},
            "binary_sha256_pristine": pristine_sha[w["param_set"]],
            "binary_sha256_mutant": mutant_sha[w["param_set"]],
            "predicted_candidate_mutant": predicted,
            "prediction_held": w["candidate_mutant"]["state"] == predicted,
            "vacuity_guard": w["source_pristine"]["state"] == "ACCEPTED"
                             and w["source_mutant"]["state"] == "ACCEPTED",
            "non_equivalent": w["candidate_pristine"]["state"] == "REJECTED"
                              and w["candidate_mutant"]["state"] == "ACCEPTED",
        })
    OUT.mkdir(exist_ok=True)
    with open(OUT / "mutant_replay.jsonl", "w", encoding="utf-8") as fh:
        for r in sorted(rows, key=lambda r: (r["clause_id"], r["param_set"], r["derived_from"])):
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    for r in rows:
        print(f"  {r['clause_id']:30s} {r['param_set']:10s} {r['derived_from']:36s} "
              f"src {r['source_pristine']}/{r['source_mutant']}  cand {r['candidate_pristine']}"
              f"/{r['candidate_mutant']}  held={r['prediction_held']} witness={r['non_equivalent']}")
    bad = [r for r in rows if not r["vacuity_guard"] or not r["prediction_held"]]
    print(f"{len(rows)} candidates, {sum(r['non_equivalent'] for r in rows)} witnesses, "
          f"{len(bad)} rows off prediction or failing the guard")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
