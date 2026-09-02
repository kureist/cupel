#!/usr/bin/env python3
"""Reproduce the vacuous baseline at the two oldest pins, with a control.

At r2024-10-07 and r2024-11-05 every py-acvp-pqc verdict in
results/verdicts.jsonl is SURVIVED with harness_returncode 0, the sentinel
included, and MUT-5 voids both states without a cause. This runs the whole
corpus driver and the per-case driver at those two pins and at the control
r2025-02-21, on the pristine tree and with the commitment-hash sentinel
applied, and records what the substrate actually dispatched. Every mutation is
restored in a finally.

Writes out/evidence.jsonl and out/stdout/<release>.<build>.<driver>.txt.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from _common import REPO, take_lock  # noqa: E402

from cupel.mutate import anchor as anchormod  # noqa: E402
from cupel.targets import native  # noqa: E402
from cupel.vectors import lock as lockmod  # noqa: E402

TARGET = "py-acvp-pqc"
RELEASES = ("r2024-10-07", "r2024-11-05", "r2025-02-21")
SENTINEL = "py-acvp-pqc:fips204.alg08.commitment-hash:neutralize"
OUT = HERE / "out"
STDOUT = OUT / "stdout"

SKIP = re.compile(r"ML-DSA SigVer cupel: SKIP= (\d+)")
SUMMARY = re.compile(r"ML-DSA (\w+) cupel: PASS= (\d+)\s+FAIL= (\d+)")


def run(driver: str) -> subprocess.CompletedProcess:
    return subprocess.run([str(native.interpreter(TARGET)), driver],
                          cwd=native.tree(TARGET), capture_output=True, text=True,
                          timeout=3600)


def corpus_shape() -> dict:
    """What the sigVer vector file carries at this pin, read from the exported
    corpus the drivers themselves load."""
    path = native.tree(TARGET) / "json-copy" / "ML-DSA-sigVer-FIPS204" / "internalProjection.json"
    if not path.exists():
        return {"present": False}
    doc = json.loads(path.read_text(encoding="utf-8"))
    groups = doc.get("testGroups", [])
    cases = sum(len(g.get("tests", [])) for g in groups)
    return {
        "present": True, "groups": len(groups), "cases": cases,
        "signature_interface_present": all("signatureInterface" in g for g in groups),
        "pk_on_group": all("pk" in g for g in groups),
        "pk_on_case": all("pk" in t for g in groups for t in g.get("tests", [])),
    }


def observe(release: str, build: str) -> list[dict]:
    rows = []
    for driver in ("cupel_driver.py", "cupel_percase.py"):
        proc = run(driver)
        text = proc.stdout
        (STDOUT / f"{release}.{build}.{driver}.txt").write_text(
            text + ("\n[stderr]\n" + proc.stderr if proc.stderr.strip() else ""),
            encoding="utf-8")
        sigver_skips = None
        # The whole-corpus driver prints its own sigVer skip tally on a
        # summary line of its own; absent that line, nothing was skipped.
        if driver == "cupel_driver.py":
            m = SKIP.search(text)
            sigver_skips = int(m.group(1)) if m else 0
        summaries = {m.group(1): (int(m.group(2)), int(m.group(3)))
                     for m in SUMMARY.finditer(text)}
        percase = None
        if driver == "cupel_percase.py":
            for line in text.splitlines():
                if line.startswith("cupel-percase: "):
                    rec = json.loads(line[len("cupel-percase: "):])
                    if rec.get("summary"):
                        percase = rec
        rows.append({
            "release": release, "build": build, "driver": driver,
            "exit_code": proc.returncode,
            "sigver_pass_fail": summaries.get("SigVer"),
            "sigver_skipped": sigver_skips,
            "percase_summary": percase,
            "stdout_sha256": hashlib.sha256(text.encode()).hexdigest()[:16],
        })
    return rows


def main() -> int:
    OUT.mkdir(exist_ok=True)
    STDOUT.mkdir(exist_ok=True)
    lock = take_lock(TARGET)
    tree = native.tree(TARGET)
    if subprocess.run(["git", "-C", str(tree), "diff", "--quiet", "--",
                       "fips204.py", "test_mldsa.py"]).returncode:
        sys.exit("vendored tree has local edits to fips204.py or test_mldsa.py; refusing")
    muts = {m.mutation_id: m for m in anchormod.load_for(TARGET)}
    sentinel = muts[SENTINEL]
    problems = anchormod.check(sentinel, tree)
    if problems:
        sys.exit("sentinel anchor drifted: " + "; ".join(problems))
    native.build(TARGET)
    entries = lockmod.load()
    evidence = []
    for release in RELEASES:
        native.export_corpus(TARGET, release, entries)
        shape = corpus_shape()
        for row in observe(release, "pristine"):
            evidence.append({**row, "corpus": shape})
        originals = anchormod.apply(sentinel, tree)
        try:
            for row in observe(release, "sentinel"):
                evidence.append({**row, "corpus": shape})
        finally:
            anchormod.restore(originals, tree)
        assert not anchormod.check(sentinel, tree), "tree not restored"
    with open(OUT / "evidence.jsonl", "w", encoding="utf-8") as fh:
        for row in evidence:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    lock.close()
    for row in evidence:
        print(f"{row['release']} {row['build']:9s} {row['driver']:18s} exit={row['exit_code']} "
              f"sigver={row['sigver_pass_fail']} skipped={row['sigver_skipped']} "
              f"percase={row['percase_summary']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
