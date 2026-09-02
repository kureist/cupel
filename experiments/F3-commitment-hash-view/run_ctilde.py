#!/usr/bin/env python3
"""Prepare the ML-DSA cases at every pin and recompute c-tilde for each.

Reads every ML-DSA sigGen and sigVer file at every pinned release from the
cupel cache (offline), flattens each case with its group's dispatch fields into
the shape `ctilde_vendored.py` reads, and runs that script under the
substrate's own interpreter, one process per release in parallel. Then runs the
two planted-error variants on the valid external cases of the newest pin.

Writes out/ctilde/<release>.jsonl and out/ctilde/planted.<plant>.jsonl. Takes
the py-acvp-pqc lock so no mutation can be applied to the tree meanwhile.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from _common import take_lock  # noqa: E402

from cupel.targets import native  # noqa: E402
from cupel.vectors import lock as lockmod  # noqa: E402
from cupel.vectors import pins as pinsmod  # noqa: E402

TARGET = "py-acvp-pqc"
OUT = HERE / "out" / "ctilde"


def framing_of(group: dict) -> str:
    if "signatureInterface" not in group:
        return "internal"  # the pins before v1.1.0.38, verified in PREDICTIONS.md
    if group.get("preHash") == "preHash":
        return "prehash"
    if group.get("externalMu"):
        return "mu"
    return "external" if group["signatureInterface"] == "external" else "internal"


def flatten(doc: dict, vdir: str) -> list[dict]:
    out = []
    for g in doc.get("testGroups", []):
        fr = framing_of(g)
        for t in g.get("tests", []):
            pk = t.get("pk") or g.get("pk")
            if not t.get("signature") or not pk:
                continue
            out.append({"dir": vdir, "tgId": g.get("tgId", -1), "tcId": t.get("tcId", -1),
                        "param": g["parameterSet"], "framing": fr, "pk": pk,
                        "message": t.get("message", ""), "context": t.get("context", ""),
                        "hashAlg": t.get("hashAlg"), "mu": t.get("mu"),
                        "signature": t["signature"], "reason": t.get("reason"),
                        "expected_pass": t.get("testPassed")})
    return out


def main() -> int:
    lock = take_lock(TARGET)
    tree = native.tree(TARGET)
    if subprocess.run(["git", "-C", str(tree), "diff", "--quiet", "--", "fips204.py"]).returncode:
        sys.exit("vendored fips204.py has local edits; refusing")
    native.build(TARGET)
    entries = lockmod.load()
    OUT.mkdir(parents=True, exist_ok=True)
    scratch = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "out" / "ctilde" / "cases"
    scratch.mkdir(parents=True, exist_ok=True)
    dirs = [vd for vd in pinsmod.vector_dirs() if vd.algorithm == "ML-DSA" and vd.mode != "keyGen"]
    jobs = []
    newest_valid_external = []
    for rel in pinsmod.releases():
        cases = []
        for vd in dirs:
            raw = lockmod.ensure_optional(rel.id, pinsmod.vector_path(vd.dir, pinsmod.REASON_FILE), entries)
            if raw is None:
                continue
            cases += flatten(json.loads(raw), vd.dir)
        if rel.id == pinsmod.releases()[-1].id:
            newest_valid_external = [x for x in cases if x["framing"] == "external"
                                     and x["expected_pass"] is True][:12]
        path = scratch / f"{rel.id}.cases.json"
        path.write_text(json.dumps(cases), encoding="utf-8")
        jobs.append((rel.id, path, OUT / f"{rel.id}.jsonl", []))
        print(f"{rel.id}: {len(cases)} cases")
    assert newest_valid_external, "no valid external cases at the newest pin"
    ppath = scratch / "planted.cases.json"
    ppath.write_text(json.dumps(newest_valid_external), encoding="utf-8")
    for plant in ("flip-ct", "corrupt-framing"):
        jobs.append((f"planted.{plant}", ppath, OUT / f"planted.{plant}.jsonl", ["--plant", plant]))
    procs = []
    for name, cases_path, out_path, extra in jobs:
        procs.append((name, subprocess.Popen(
            [str(native.interpreter(TARGET)), str(HERE / "ctilde_vendored.py"), str(cases_path), str(out_path)] + extra,
            cwd=tree, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)))
    failed = 0
    for (name, _, out_path, _), (_, p) in zip(jobs, procs):
        _, err = p.communicate(timeout=3600)
        if p.returncode:
            failed += 1
            print(f"{name}: exit {p.returncode}: {err.strip()[-300:]}", file=sys.stderr)
        else:
            n = sum(1 for _ in open(out_path, encoding="utf-8"))
            print(f"{name}: done, {n} rows")
    for _, cases_path, _, _ in jobs:
        cases_path.unlink(missing_ok=True)
    scratch.rmdir()
    lock.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
