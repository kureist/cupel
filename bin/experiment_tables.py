#!/usr/bin/env python3
"""Macros and the verdict table for the paper, from results/ and experiments/.

The review-window fills (experiments/F1 to F10) produced results the paper now
quotes. A number does not exist until a committed script regenerates it from
committed data, so this script is that script: it reads the committed outputs of
the fills beside the canonical results and writes

    numbers_exp.tex      \\newcommand macros, digit and word forms, with cues
    verdict_matrix.tex   one row per mutant: what the published vectors, the
                         community set and the live server each do with it

into the directory given by --out (the manuscript's figures/). It changes
nothing under results/, witness/ or data/.

    python3 bin/experiment_tables.py --out paper/ctrsa27/figures
"""

from __future__ import annotations

import argparse
import ast
import glob
import io
import json
import sys
import tokenize
import tomllib
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from cupel.predicates import mldsa, mlkem, slhdsa  # noqa: E402

RESULTS = REPO / "results"
EXP = REPO / "experiments"

WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight",
         "nine", "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen",
         "sixteen", "seventeen", "eighteen", "nineteen", "twenty"]


def jsonl(path: Path):
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)


def live_verdicts() -> list[dict]:
    return [r for r in jsonl(RESULTS / "verdicts.jsonl") if not r.get("voided")]


def session_doc(session: str) -> dict:
    d = EXP / "F4-demo-server" / "out" / "sessions" / session
    prompt = next(d.glob("vs*.prompt.200.json"))
    expected = next(d.glob("vs*.expected.200.json"))
    body = next(p for p in json.loads(prompt.read_text()) if isinstance(p, dict) and "testGroups" in p)
    ebody = next(p for p in json.loads(expected.read_text()) if isinstance(p, dict) and "testGroups" in p)
    exp = {(g["tgId"], t["tcId"]): t for g in ebody["testGroups"] for t in g["tests"]}
    for g in body["testGroups"]:
        for t in g["tests"]:
            t.update({k: v for k, v in exp.get((g["tgId"], t["tcId"]), {}).items() if k != "tcId"})
    return body


# ---------------------------------------------------------------------------
# numbers
# ---------------------------------------------------------------------------

def numbers() -> tuple[dict, dict]:
    vals: dict[str, int] = {}
    cues: dict[str, str] = {}

    # Clause counts, from the verdicts and the clause id list.
    measured = {r["clause_id"] for r in live_verdicts()}
    vals["nMeasuredClauses"] = len(measured)
    import tomllib
    ids = tomllib.loads((REPO / "data" / "clauses" / "ids.toml").read_text())["clause_ids"]
    mapped = [c for c in ids if c.startswith(("fips203", "fips204"))]
    vals["nMappedClauses"] = len(mapped)
    vals["nUnmeasuredClauses"] = len([c for c in mapped if c not in measured])
    cues["nMeasuredClauses"] = r"checks we (?:can )?mutate|clauses we (?:can )?mutate"
    cues["nUnmeasuredClauses"] = r"unmeasured"

    # Clauses with a permissive fault that no measured state detects, on every
    # lineage that carries the mutant.
    by_mut: dict[str, list[str]] = defaultdict(list)
    for r in live_verdicts():
        by_mut[r["mutation_id"]].append(r["exercised"]["verdict"])
    never = set()
    for mid, vs in by_mut.items():
        if r_dir(mid) == "permissive" and "commitment-hash" not in mid and all(v == "SURVIVED" for v in vs):
            never.add(mid.split(":")[1])
    vals["nNeverDetectedClauses"] = len(never)
    cues["nNeverDetectedClauses"] = r"published sets detects|never detected"

    # F1, the native-arm differential.
    rep = json.loads((EXP / "F1-differential-mldsa-native" / "out" / "report.json").read_text())
    s = rep["summary"]
    vals["nNatDiffRows"] = s["rows"]
    vals["nNatDiffKilled"] = s["killed"]
    vals["nNatAcvpBlind"] = len(s["never_killed_by_acvp_killed_by_community"])
    vals["nCrossCells"] = len(rep["comparison"])
    vals["nCrossAgree"] = sum(1 for c in rep["comparison"] if c["agree"])
    cues["nCrossAgree"] = r"agree on the verdict|cells agree"

    # F2, corpus-derived hint-weight witnesses.
    w = list(jsonl(EXP / "F2-hint-weight-witness" / "out" / "witness_backwards.jsonl"))
    vals["nEmptyRowWitnesses"] = sum(1 for x in w if x["non_equivalent"])
    cues["nEmptyRowWitnesses"] = r"empty hint row|empty row"

    # F3, the commitment hash as a column.
    vals["nCtildeCases"] = sum(1 for f in (EXP / "F3-commitment-hash-view" / "out" / "ctilde").glob("r*.jsonl")
                               for _ in jsonl(f))
    checks = json.loads((EXP / "F3-commitment-hash-view" / "out" / "checks.json").read_text())
    hs = checks["columns"]["hint_status"]
    vals["nMaskedOrderingPins"] = sum(1 for v in hs.values() if v["fips204.alg21.hint-ordering"] == "MASKED")
    vals["nMaskedTrailingPins"] = sum(1 for v in hs.values() if v["fips204.alg21.hint-trailing-zeros"] == "MASKED")
    mis = Counter()
    for f in jsonl(EXP / "F3-commitment-hash-view" / "out" / "misattribution.ext.jsonl"):
        if f["reason"] == "modified signature - z" and "fips204.alg21.hint-trailing-zeros" in f["violated"]:
            mis[f["release"]] += 1
    vals["nAccidentalTrailingPins"] = len(mis)
    cues["nAccidentalTrailingPins"] = r"mislabelled|accident"

    # F4, the live Demo server.
    cmp = json.loads((EXP / "F4-demo-server" / "out" / "compare.json").read_text())
    dsa = cmp["sets"]["ML-DSA-sigVer-FIPS204"]
    kem = cmp["sets"]["ML-KEM-encapDecap-FIPS203"]
    vals["nDemoDsaCases"] = dsa["demo_cases"]
    vals["nDemoDsaNegatives"] = dsa["demo_negatives"]
    vals["nDemoKemCases"] = kem["demo_cases"]
    vals["nDemoKemNegatives"] = kem["demo_negatives"]
    base = {}
    for f in (EXP / "F4-demo-server" / "out" / "replay").glob("*.jsonl"):
        for r in jsonl(f):
            if r["build"] == "pristine":
                base[r["target"]] = (r["baseline_agreement"], r["n_cases"])
    vals["nDemoNativeDsaCases"] = base["mldsa-native"][1]
    assert all(a == n for a, n in base.values()), "a Demo baseline disagrees with the server"
    doc = session_doc("765285")
    closest = None
    for g in doc["testGroups"]:
        p = mldsa.params_of(g)
        for t in g["tests"]:
            if t.get("testPassed") is not True:
                continue
            dist = (p.gamma1 - p.beta) - max(abs(c) for c in mldsa.decode_z(bytes.fromhex(t["signature"]), p))
            closest = dist if closest is None else min(closest, dist)
    vals["nDemoClosestValidMargin"] = closest
    cues["nDemoClosestValidMargin"] = r"unit inside the bound|one unit"

    # The deletion rule: with the commitment check modelled (F3's extended
    # columns for ML-DSA, the canonical columns for ML-KEM), a deletion is
    # predicted KILLED exactly when its check is COVERED. Count how many of the
    # measured deletion verdicts that predicts.
    ext = {(c["release"], c["clause_id"]): c["status"]
           for c in jsonl(EXP / "F3-commitment-hash-view" / "out" / "columns.ext.jsonl")}
    canon = {(c["release"], c["clause_id"]): c["status"] for c in jsonl(RESULTS / "columns.jsonl")}
    #
    # Most of those verdicts cannot fail and so say nothing about the model: a
    # sentinel is chosen to die, and a deletion of a check that no case violates
    # (ABSENT) survives under any model. The model is tested only by the rest,
    # the deletions of a check some case violates, and there the count is given
    # with the commitment check and without it.
    n = agree = sentinel = absent = tested = tested_agree = tested_before = 0
    for r in live_verdicts():
        if not r["mutation_id"].endswith(":neutralize"):
            continue
        clause = r["mutation_id"].split(":")[1]
        st = (ext if clause.startswith("fips204") else canon).get((r["release"], clause))
        before = canon.get((r["release"], clause))
        verdict = r["exercised"]["verdict"]
        ok = ("KILLED" if st == "COVERED" else "SURVIVED") == verdict
        n += 1
        agree += ok
        if r["is_sentinel"]:
            sentinel += 1
        elif st == "ABSENT":
            absent += 1
            assert ok, "a deletion of a check no case violates was detected"
        else:
            tested += 1
            tested_agree += ok
            tested_before += (("KILLED" if before == "COVERED" else "SURVIVED") == verdict)
    assert sentinel + absent + tested == n
    assert agree == sentinel + absent + tested_agree
    vals["nDeletionVerdicts"] = n
    vals["nDeletionPredicted"] = agree
    vals["nDeletionSentinel"] = sentinel
    vals["nDeletionAbsent"] = absent
    vals["nDeletionTested"] = tested
    vals["nDeletionTestedAgreed"] = tested_agree
    vals["nDeletionTestedBefore"] = tested_before
    for k in ("nDeletionPredicted", "nDeletionVerdicts", "nDeletionSentinel", "nDeletionAbsent",
              "nDeletionTested", "nDeletionTestedAgreed", "nDeletionTestedBefore"):
        cues[k] = r"deletion verdicts|deletions"

    # F10, registration order.
    rows = list(jsonl(EXP / "F10-registration-order" / "out" / "chronology.jsonl"))
    po = Counter(r.get("prose_order") for r in rows)
    vals["nRegCells"] = len(rows)
    vals["nRegBefore"] = po.get("prose_before_verdict", 0)
    vals["nRegSameCommit"] = po.get("same_commit", 0)
    vals["nRegAfter"] = po.get("verdict_before_prose", 0)
    return vals, cues


def code_lines(src: str, lo: int = 1, hi: int | None = None) -> set[int]:
    """Lines in [lo, hi] that hold code: no blank, comment-only or docstring line."""
    doc: set[int] = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body:
            b = node.body[0]
            if isinstance(b, ast.Expr) and isinstance(getattr(b, "value", None), ast.Constant) \
                    and isinstance(b.value.value, str):
                doc.update(range(b.lineno, b.end_lineno + 1))
    skip = (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT,
            tokenize.DEDENT, tokenize.ENDMARKER)
    lines = set()
    for tok in tokenize.generate_tokens(io.StringIO(src).readline):
        if tok.type not in skip:
            lines.update(l for l in range(tok.start[0], tok.end[0] + 1) if l not in doc)
    return {l for l in lines if lo <= l <= (hi or 10**9)}


def effort(vals: dict, cues: dict) -> None:
    """The manual work per check and per implementation, measured on the instrument.

    A reviewer asked how much manual effort the method needs for a new standard.
    The manual parts are a predicate per check, a mutation edit per fault and a
    driver per implementation; their sizes are counted here so the answer is a
    measurement of this instrument and not an estimate.
    """
    sizes = []
    for mod in (mldsa, mlkem, slhdsa):
        src = Path(mod.__file__).read_text(encoding="utf-8")
        spans = {n.name: (n.lineno, n.end_lineno) for n in ast.parse(src).body
                 if isinstance(n, ast.FunctionDef)}
        for pred in mod.PREDICATES:
            lo, hi = spans[pred.fn.__name__]
            sizes.append(len(code_lines(src, lo, hi)))
    vals["nPredicateLinesMin"] = min(sizes)
    vals["nPredicateLinesMax"] = max(sizes)
    cues["nPredicateLinesMin"] = r"lines of code"
    cues["nPredicateLinesMax"] = r"lines of code"

    one = biggest = 0
    for f in sorted(glob.glob(str(REPO / "data" / "mutations" / "*" / "*.toml"))):
        rec = tomllib.loads(Path(f).read_text(encoding="utf-8"))
        n = max(len([l for l in e.get(k, "").splitlines() if l.strip()])
                for e in rec.get("edit", []) for k in ("anchor", "replacement"))
        one += n == 1
        biggest = max(biggest, n)
    vals["nEditOneLine"] = one
    vals["nEditMaxLines"] = biggest
    cues["nEditOneLine"] = r"change one line"
    cues["nEditMaxLines"] = r"lines"

    drivers = [f for f in glob.glob(str(REPO / "src" / "cupel" / "targets" / "drivers" / "*.py"))
               if not f.endswith("__init__.py")] + [str(REPO / "src" / "cupel" / "targets" / "native.py")]
    dl = [len(code_lines(Path(f).read_text(encoding="utf-8"))) for f in drivers]
    vals["nDriverLinesMin"] = min(dl)
    vals["nDriverLinesMax"] = max(dl)
    cues["nDriverLinesMin"] = r"lines of code"
    cues["nDriverLinesMax"] = r"lines of code"

    vals["nSlhdsaLines"] = len(code_lines(Path(slhdsa.__file__).read_text(encoding="utf-8")))
    cues["nSlhdsaLines"] = r"lines of code"


CHECK_NAMES = {
    "fips203.s7.2.ek-length": r"$\mathit{ek}$ length, FIPS 203 \S7.2",
    "fips203.s7.2.ek-modulus": r"$\mathit{ek}$ modulus, FIPS 203 \S7.2",
    "fips203.s7.3.dk-length": r"$\mathit{dk}$ length, FIPS 203 \S7.3",
    "fips203.s7.3.dk-hash": r"$\mathit{dk}$ hash, FIPS 203 \S7.3",
    "fips203.s7.3.ct-length": r"ciphertext length, FIPS 203 \S7.3",
    "fips203.dk-embedded-ek-modulus": r"embedded $\mathit{ek}$ modulus (our model only)",
    "fips204.s3.6.2.sig-length": r"signature length, FIPS 204 \S3.6.2",
    "fips204.alg08.commitment-hash": r"commitment check, Alg.~8",
    "fips204.alg08.z-inf-norm": r"norm bound, Alg.~8",
    "fips204.alg21.hint-decode": r"hint decoding, Alg.~8 and 21",
    "fips204.alg21.hint-weight": r"hint weight, Alg.~21",
    "fips204.alg21.hint-ordering": r"hint ordering, Alg.~21",
    "fips204.alg21.hint-trailing-zeros": r"hint padding, Alg.~21",
    "fips204.alg08.verify-decision": r"verify decision, Alg.~8",
    "fips205.alg20.sig-length": r"SLH-DSA signature length, FIPS 205",
    "fips205.s3.1.pk-length": r"SLH-DSA public-key length, FIPS 205",
    "fips205.alg24.ctx-length": r"SLH-DSA context length, FIPS 205",
}


def check_sets_table() -> str:
    """One row per check, one column per set the paper counts.

    A reviewer found "14 checks" meaning two different sets (Table 2, and the
    violation matrix, which drops three FIPS 204 checks and adds three FIPS 205
    ones) and two different "8"s (mandated, and mutated). This table reconciles
    them from the same sources the count macros come from.
    """
    import tomllib
    ids = tomllib.loads((REPO / "data" / "clauses" / "ids.toml").read_text())["clause_ids"]
    tracked = [c for c in ids if c.startswith(("fips203", "fips204"))]
    cols = {json.loads(l)["clause_id"] for l in (RESULTS / "columns.jsonl").read_text().splitlines() if l.strip()}
    mand = {c for f in tomllib.loads((REPO / "data" / "clauses" / "mandated_checks.toml").read_text())["function"]
            for c in f["clauses"]}
    meas = {r["clause_id"] for r in live_verdicts()}
    rows = tracked + sorted(c for c in cols if c not in tracked)
    for c in rows:
        if c not in CHECK_NAMES:
            raise SystemExit(f"check_sets: no display name for {c}")
    mark = lambda b: r"$\bullet$" if b else ""
    out = ["% Generated by bin/experiment_tables.py. Do not edit: regenerate.",
           r"\begin{tabular}{@{}lcccc@{}}", r"\toprule",
           r"check & Table~\ref{tab:checks} & matrix column & mandated & mutated \\", r"\midrule"]
    for c in rows:
        out.append(f"{CHECK_NAMES[c]} & {mark(c in tracked)} & {mark(c in cols)} & "
                   f"{mark(c in mand)} & {mark(c in meas)} \\\\")
    out += [r"\midrule",
            f"total & {len(tracked)} & {len(cols)} & {len(mand)} & {len(meas)} \\\\",
            r"\bottomrule", r"\end{tabular}"]
    return "\n".join(out) + "\n"


def r_dir(mutation_id: str) -> str:
    return "strict" if mutation_id.endswith(":strengthen") else "permissive"


def numbers_tex(vals: dict, cues: dict) -> str:
    out = ["% Generated by bin/experiment_tables.py from results/ and experiments/*/out.",
           "% Do not edit: regenerate. Cues bind a value to the wording of its sentence."]
    for k, v in vals.items():
        out.append(rf"\newcommand{{\{k}}}{{{v}}}")
    for k, v in vals.items():
        if isinstance(v, int) and 0 <= v <= 20:
            w = WORDS[v]
            out.append(rf"\newcommand{{\w{k[1:]}}}{{{w}}}")
            out.append(rf"\newcommand{{\W{k[1:]}}}{{{w.capitalize()}}}")
    out.append("%")
    for k, c in sorted(cues.items()):
        out.append(f"% cue {k} {vals[k]} {c}")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# the verdict table
# ---------------------------------------------------------------------------

CLAUSE = {
    "fips204.alg08.commitment-hash": r"commitment hash, Alg.~8",
    "fips204.alg08.z-inf-norm": r"norm bound $\|\mathbf{z}\|_\infty<\gamma_1-\beta$, Alg.~8",
    "fips204.alg21.hint-ordering": r"hint ordering, Alg.~21",
    "fips204.alg21.hint-weight": r"hint weight, Alg.~21",
    "fips204.alg21.hint-trailing-zeros": r"hint padding, Alg.~21",
    "fips204.alg21.hint-decode": r"hint decoding, Alg.~21",
    "fips203.s7.2.ek-modulus": r"$\mathit{ek}$ modulus, \S7.2",
    "fips203.s7.3.dk-hash": r"$\mathit{dk}$ hash, \S7.3",
}
FAULT = {
    ("fips204.alg08.commitment-hash", "neutralize"): "delete (sentinel)",
    ("fips204.alg08.z-inf-norm", "neutralize"): "delete",
    ("fips204.alg08.z-inf-norm", "wrong-constant"): r"bound $\gamma_1$",
    ("fips204.alg08.z-inf-norm", "strengthen"): "one unit tighter",
    ("fips204.alg21.hint-ordering", "neutralize"): "delete",
    ("fips204.alg21.hint-ordering", "wrong-operator"): "allow repeats (CVE)",
    ("fips204.alg21.hint-weight", "neutralize"): "delete",
    ("fips204.alg21.hint-trailing-zeros", "neutralize"): "delete",
    ("fips204.alg21.hint-decode", "strengthen"): "refuse empty row",
    ("fips203.s7.2.ek-modulus", "neutralize"): "delete",
    ("fips203.s7.2.ek-modulus", "strengthen"): "refuse all (sentinel)",
    ("fips203.s7.3.dk-hash", "neutralize"): "delete",
}
ORDER = list(FAULT)
LINEAGE = {"py-acvp-pqc": "py", "mldsa-native": "c", "mlkem-native": "c"}


def verdict_matrix() -> str:
    acvp: dict[tuple, dict] = defaultdict(dict)
    for r in live_verdicts():
        _, clause, op = r["mutation_id"].split(":")
        lin = LINEAGE[r["target"]]
        k, n = acvp[(clause, op)].get(lin, (0, 0))
        acvp[(clause, op)][lin] = (k + (r["exercised"]["verdict"] == "KILLED"), n + 1)

    comm: dict[tuple, dict] = defaultdict(lambda: defaultdict(list))
    for r in jsonl(RESULTS / "differential.jsonl"):
        _, clause, op = r["mutation_id"].split(":")
        comm[(clause, op)][LINEAGE[r["mutation_id"].split(":")[0]]].append(r)
    for r in jsonl(EXP / "F1-differential-mldsa-native" / "out" / "differential.jsonl"):
        _, clause, op = r["mutation_id"].split(":")
        comm[(clause, op)]["c"].append(r)

    live: dict[tuple, dict] = defaultdict(dict)
    for f in (EXP / "F4-demo-server" / "out" / "replay").glob("*.jsonl"):
        for r in jsonl(f):
            if not r.get("mutation_id") or r.get("verdict") not in ("KILLED", "SURVIVED"):
                continue
            _, clause, op = r["mutation_id"].split(":")
            live[(clause, op)][LINEAGE[r["target"]]] = r["verdict"]

    def a_cell(key, lin):
        if lin not in acvp[key]:
            return "--"
        k, n = acvp[key][lin]
        return f"{k}/{n}"

    def c_cell(key, lin):
        rows = comm[key].get(lin)
        if not rows:
            return "--"
        if key[0] == "fips203.s7.2.ek-modulus":
            return "n/a"
        k = sum(1 for r in rows if r["verdict"] == "KILLED")
        if k == len(rows):
            return "K"
        return f"K {k}/{len(rows)}" if k else "S"

    def l_cell(key, lin):
        v = live[key].get(lin)
        return {"KILLED": "K", "SURVIVED": "S"}.get(v, "--")

    out = [
        "% Generated by bin/experiment_tables.py from results/verdicts.jsonl,",
        "% results/differential.jsonl and experiments/F1, F4 outputs. Do not edit.",
        r"\begin{tabular}{@{}>{\raggedright\arraybackslash}p{3.15cm}>{\raggedright\arraybackslash}p{2.15cm}cccccc@{}}",
        r"\toprule",
        r" & & \multicolumn{2}{c}{published vectors} & \multicolumn{2}{c}{community set} & \multicolumn{2}{c}{live server} \\",
        r"\cmidrule(lr){3-4}\cmidrule(lr){5-6}\cmidrule(lr){7-8}",
        r"check & fault & Py & C & Py & C & Py & C \\",
        r"\midrule",
    ]
    last_alg = None
    last_clause = None
    for key in ORDER:
        if key not in acvp:
            continue
        alg = key[0].split(".")[0]
        if last_alg and alg != last_alg:
            out.append(r"\midrule")
        last_alg = alg
        cells = [a_cell(key, "py"), a_cell(key, "c"), c_cell(key, "py"), c_cell(key, "c"),
                 l_cell(key, "py"), l_cell(key, "c")]
        never = all(c.startswith("0/") for c in cells[:2] if c != "--")
        caught = any(c.startswith("K") for c in cells[2:4])
        if never and caught and "sentinel" not in FAULT[key]:
            cells[:2] = [rf"\textbf{{{c}}}" if c != "--" else c for c in cells[:2]]
        name = CLAUSE[key[0]] if key[0] != last_clause else ""
        last_clause = key[0]
        out.append(f"{name} & {FAULT[key]} & " + " & ".join(cells) + r" \\")
    out += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, metavar="DIR")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    vals, cues = numbers()
    effort(vals, cues)
    (out / "numbers_exp.tex").write_text(numbers_tex(vals, cues), encoding="utf-8")
    (out / "verdict_matrix.tex").write_text(verdict_matrix(), encoding="utf-8")
    (out / "check_sets.tex").write_text(check_sets_table(), encoding="utf-8")
    print(f"wrote {out / 'numbers_exp.tex'} ({len(vals)} values) and {out / 'verdict_matrix.tex'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
