#!/usr/bin/env python3
"""Controls. The tool proving its own oracle is not lying.

Every check here exists because its absence would have let a wrong number
through, and several of them are checks that were run by hand during
development and would otherwise have to be remembered. A control that lives in
someone's memory is not a control.

`bin/regen.py` refuses to print a headline while any of these is red, so a
result cannot be quoted out of a run whose instrument was broken.

Usage:  bin/selfcheck.py [--json]
Exit codes: 0 all green, 4 a control failed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

# The source tree is always this checkout; the data the controls read follows
# CUPEL_REPO when set, so a test can run a control over a perturbed copy.
HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "src"))
REPO = Path(os.environ.get("CUPEL_REPO") or HERE)

from cupel.analysis import violation_matrix as vm  # noqa: E402
from cupel.mutate import anchor as anchormod  # noqa: E402
from cupel.util import jsonl  # noqa: E402
from cupel.util.na import Rate  # noqa: E402
from cupel.vectors import pins as vm_pins  # noqa: E402

RESULTS = REPO / "results"
DATA = REPO / "data"

CONTROLS = []


def control(cid, title):
    def deco(fn):
        CONTROLS.append((cid, title, fn))
        return fn
    return deco


# ---------------------------------------------------------------------------

@control("PC-1", "no valid case violates any clause")
def _pc1():
    """If a positive control trips a predicate, the battery is wrong.

    Deleting a check can only widen acceptance, so a well-formed predicate can
    never fire on an input the standard says is valid. This is the cheapest
    check that would catch a decoder reading the wrong bytes.
    """
    rows = list(jsonl.read(RESULTS / "violation_matrix.jsonl"))
    if not rows:
        return None, "violation matrix not built"
    valid = [r for r in rows if (r.get("reason") or "").startswith("valid")]
    bad = [r for r in valid if r["violated"]]
    if not valid:
        return None, "no labelled-valid cases in the matrix"
    return not bad, f"{len(bad)} of {len(valid)} valid cases violate something"


@control("PC-2", "no mutant changes a verdict in the direction it cannot")
def _pc2():
    """The dual of PC-1, and the check that keeps the second oracle direction honest.

    PC-1 says a well-formed predicate cannot fire on a valid case, because
    deleting a check only ever widens acceptance. The same argument constrains
    the mutants themselves, once in each direction.

    A permissive mutant accepts at least everything the pristine build accepts,
    so no valid case may turn unacceptable under it. A strict mutant accepts at
    most what the pristine build accepts, so no negative case may turn acceptable
    under it. Either flip means the mutant is not doing what its record says, and
    its verdict is not evidence about coverage however loudly the harness failed.

    This reads results/percase.jsonl, which is the only artifact that records
    which cases moved. `measure` alone cannot support this check: a whole-corpus
    pass or fail cannot distinguish a mutant killed by the case it was aimed at
    from one killed by breaking something it should not have touched.
    """
    rows = list(jsonl.read(RESULTS / "percase.jsonl"))
    if not rows:
        return None, "no per-case measurement recorded"
    bad = [r for r in rows if r.get("n_voiding_witnesses")]
    by_direction = {}
    for r in rows:
        by_direction.setdefault(r.get("direction", "?"), []).append(r)
    covered = ", ".join(f"{k} {len(v)}" for k, v in sorted(by_direction.items()))
    if bad:
        detail = "; ".join(
            f"{r['clause_id']}@{r['release']} ({r['direction']}): "
            f"{r['n_voiding_witnesses']} case(s)" for r in bad[:4])
        return False, f"{len(bad)} of {len(rows)} mutant runs flipped a forbidden case: {detail}"
    # Name the substrates rather than only the count. Per-case measurement runs
    # on python-kind targets only, because the C path needs its compiled-driver
    # map filled in, so a bare "18 runs, none forbidden" would read as covering
    # every mutant when it covers one lineage.
    targets = sorted({r.get("target", "?") for r in rows})
    missing = sorted({t for t in _declared_targets() if t not in targets})
    # Carrying n per target, because the two paths have different denominators
    # and a bare run count invites reading 45 external-interface cases as the
    # whole corpus.
    per_target = {}
    for r in rows:
        per_target.setdefault(r.get("target", "?"), set()).add(r.get("n_cases", 0))
    scope = ", ".join(f"{t} n={sorted(v)[-1]}" for t, v in sorted(per_target.items()))
    msg = (f"{len(rows)} mutant runs, none flipped a forbidden case ({covered}); "
           f"measured on {scope}")
    if missing:
        return None, msg + (f"; no per-case measurement for {', '.join(missing)}, "
                            f"so those mutants are unchecked here")
    return True, msg


def _declared_targets() -> list[str]:
    return sorted(d.name for d in (DATA / "mutations").glob("*") if d.is_dir())


@control("PC-3", "ground-truth replay of ACVP-Server #460")
def _pc3():
    """The instrument must flag the defect pre-fix and clear it post-fix.

    Externally established, git-resolvable, and authored by other people before
    this tool existed, so it validates against truth cupel did not invent.
    """
    cols = list(jsonl.read(RESULTS / "columns.jsonl"))
    if not cols:
        return None, "columns not built"
    # The whole series, not three of eleven. Asserting only about the pins that
    # existed when this control was written left it green while covering a
    # shrinking fraction of the corpus, and the two clauses now have a shape that
    # is far more specific than a single before-and-after: the modulus check is
    # ABSENT at every release for twenty-one months and turns COVERED only at
    # r2026-07-28, while the length check is ABSENT until v1.1.0.40, COVERED for
    # a year, and ABSENT again from the same release that fixes the modulus. A
    # ground truth this shaped is much harder to reproduce by accident.
    want = {}
    for rel, status in (("r2024-10-07", "ABSENT"), ("r2024-11-05", "ABSENT"),
                        ("r2025-02-21", "ABSENT"), ("r2025-04-24", "ABSENT"),
                        ("r2025-07-22", "ABSENT"), ("r2025-11-03", "ABSENT"),
                        ("r2026-04-16", "ABSENT"), ("r2026-07-20", "ABSENT"),
                        ("r2026-07-24", "ABSENT"), ("r2026-07-28", "COVERED"),
                        ("r2026-07-31", "COVERED")):
        want[(rel, "fips203.s7.2.ek-modulus")] = status
    for rel, status in (("r2024-10-07", "ABSENT"), ("r2024-11-05", "ABSENT"),
                        ("r2025-02-21", "ABSENT"), ("r2025-04-24", "ABSENT"),
                        ("r2025-07-22", "COVERED"), ("r2025-11-03", "COVERED"),
                        ("r2026-04-16", "COVERED"), ("r2026-07-20", "COVERED"),
                        ("r2026-07-24", "COVERED"), ("r2026-07-28", "ABSENT"),
                        ("r2026-07-31", "ABSENT")):
        want[(rel, "fips203.s7.2.ek-length")] = status
    got, misses = {}, []
    for c in cols:
        key = (c.get("release"), c.get("clause_id"))
        if key in want:
            got[key] = c["status"]
    for key, expected in want.items():
        if key not in got:
            misses.append(f"{key[0]} not measured")
        elif got[key] != expected:
            misses.append(f"{key[0]} is {got[key]}, expected {expected}")
    return not misses, ("; ".join(misses)
                        or f"{len(want)} clause-release cells match the recorded "
                           f"upstream history exactly")


@control("MUT-1", "every mutation anchor matches its pinned source")
def _mut1():
    """Runs with no build, so drift surfaces the moment a pin moves.

    A target whose tree is not cloned cannot be checked, and this used to skip
    it in silence: with one substrate of three missing it printed a green pass
    over the other two and named nothing. That is worse than a red, because it
    is a control reporting success about records it never read. It now names
    every unchecked target, and returns indeterminate rather than pass whenever
    one exists, so a partially cloned checkout cannot look complete.

    That is also why this stays indeterminate rather than failing: CI does not
    clone the substrates, and a control that is red by construction there would
    be routed around within a week.
    """
    checked = problems = 0
    uncloned = []
    for target_dir in sorted((DATA / "mutations").glob("*")):
        if not target_dir.is_dir():
            continue
        tree = REPO / "vendor" / target_dir.name
        if not tree.exists():
            uncloned.append(target_dir.name)
            continue
        for m in anchormod.load_for(target_dir.name):
            checked += 1
            if anchormod.check(m, tree):
                problems += 1
    if not checked:
        return None, (f"no vendored target trees present; {len(uncloned)} target(s) "
                      f"unchecked: {uncloned}. Run: python -m cupel targets clone")
    if problems:
        return False, f"{problems} of {checked} anchors drifted"
    if uncloned:
        return None, (f"{checked} anchors checked and none drifted, but "
                      f"{len(uncloned)} target(s) were not cloned and so were not "
                      f"checked at all: {uncloned}. Run: python -m cupel targets clone")
    return True, f"{problems} of {checked} anchors drifted, across every declared target"


@control("MUT-5", "every declared sentinel was killed")
def _mut5():
    """A surviving sentinel voids its release. Survivors are counted and named.

    Review found this control reporting every sentinel killed, because the
    surviving rows had been deleted from the only file it reads: a denominator
    computed after its failures were removed is not a control, and this is the one
    place the instrument admits its oracle failed. Rows are now marked instead of
    deleted, so a survivor appears here.

    The rule: a sentinel may survive only where its release is marked void, and a
    void release is one whose verdicts are excluded from every coverage claim. A
    survivor at a release still counted is a failure.

    That first rule alone is a tautology and review said so. The pipeline step
    that observes a surviving sentinel is the step that writes `voided`, so
    "every survivor sits at a voided release" holds by construction and this
    control could not fail on the run it gates. The second half is what carries
    it, and it is checked here rather than assumed: voiding is a property of a
    (target, release) CELL, so every verdict in a voided cell must be voided and
    no verdict outside one may be. A partially voided cell is the failure that
    would actually hurt, because the live rows in it would feed coverage claims
    built on a run whose harness we cannot show reached the corpus, and nothing
    else in the instrument would notice.
    """
    all_rows = list(jsonl.read(RESULTS / "verdicts.jsonl"))
    rows = [r for r in all_rows if r.get("is_sentinel")]
    if not rows:
        return None, "no sentinel verdicts recorded"
    alive = [r for r in rows if r.get("exercised", {}).get("verdict") != "KILLED"]
    unexplained = [r for r in alive if not r.get("voided")]

    def where(rs):
        return sorted({r.get("target", "?") + "@" + r.get("release", "?") for r in rs})

    # The falsifiable half: voiding is per cell, so count how each cell voids.
    cells: dict[tuple, list] = {}
    for r in all_rows:
        c = cells.setdefault((r.get("target"), r.get("release")), [0, 0])
        c[0] += 1
        if r.get("voided"):
            c[1] += 1
    split = sorted(f"{t}@{rel}" for (t, rel), (n, v) in cells.items() if 0 < v < n)
    sentinel_cells = {(r.get("target"), r.get("release")) for r in alive}
    stray = sorted(f"{t}@{rel}" for (t, rel), (n, v) in cells.items()
                   if v == n and v and (t, rel) not in sentinel_cells)

    note = f"{len(alive)} of {len(rows)} sentinel runs survived"
    if alive and not unexplained:
        note += f", every one at a voided release: {where(alive)}"
    if unexplained:
        note += f"; {len(unexplained)} at releases NOT marked void: {where(unexplained)}"
    note += f"; {len(cells)} target-release cell(s), voiding all-or-nothing in each"
    if split:
        note += f"; PARTIALLY voided, live rows would feed coverage claims: {split}"
    if stray:
        note += f"; voided with no surviving sentinel to justify it: {stray}"
    return not (unexplained or split or stray), note


@control("WIT-1", "every witness violates exactly the clause it claims")
def _wit1():
    """A candidate violating two clauses is a witness for neither, and one
    violating none is a bug in the constructor. Non-isolating witnesses are
    permitted only where the record says so."""
    files = sorted((REPO / "witness").glob("*.jsonl"))
    if not files:
        return None, "no witnesses constructed"
    checked = bad = 0
    for f in files:
        for w in jsonl.read(f):
            cid, viol = w.get("clause_id"), w.get("violates")
            if not cid or viol is None:
                continue
            checked += 1
            isolates = viol == [cid]
            if isolates != bool(w.get("isolates_clause", True)):
                bad += 1
    return bad == 0, f"{bad} of {checked} witnesses disagree with their own record"


@control("WIT-2", "every witness file declares how it was produced")
def _wit2():
    """WIT-1 checks a witness against itself and says nothing about where the
    file came from. Two of the three witness files turned out to be read by
    regen and by WIT-1 while being written by no committed script, which is this
    project's own rule broken at the point it matters most. That cannot be
    fixed by a control, but going quiet about it can be.

    So: every witness file must be declared in witness/PROVENANCE.toml, with an
    origin of `script` (a committed command regenerates it) or `recorded` (it
    does not, and the note says what produced it). An undeclared file fails, and
    a `script` declaration whose command does not exist fails, so a file cannot
    claim a generator it lacks.
    """
    import tomllib

    path = REPO / "witness" / "PROVENANCE.toml"
    if not path.exists():
        return False, "witness/PROVENANCE.toml is missing"
    declared = {f["name"]: f for f in
                tomllib.loads(path.read_text(encoding="utf-8")).get("file", [])}
    present = {p.name for p in (REPO / "witness").glob("*.jsonl")}
    undeclared = sorted(present - declared.keys())
    stale = sorted(declared.keys() - present)
    bad_cmd = sorted(n for n, f in declared.items()
                     if f.get("origin") == "script" and not f.get("command"))
    problems = []
    if undeclared:
        problems.append(f"undeclared: {undeclared}")
    if stale:
        problems.append(f"declared but absent: {stale}")
    if bad_cmd:
        problems.append(f"claim a script with no command: {bad_cmd}")
    # PROVENANCE.toml claimed this control checked that validated.jsonl joins
    # back to direct.jsonl. It did not, so the file advertised a guarantee that
    # did not exist. Rather than delete the sentence, perform the join: a
    # recorded row naming a (clause, parameter set) that no constructed
    # candidate covers is a row about a witness nobody built.
    n_recorded = sum(1 for f in declared.values() if f.get("origin") == "recorded")
    # Joining on (clause, parameter set) alone was too weak: it could not see
    # 45 rows where the hand-recorded file claimed isolation the battery does
    # not grant. Those rows predated the fix that gates a clause's
    # applicability on the function under test, so they carried the old
    # field-presence verdict. The join is now on the full construction key and
    # compares the battery's own verdict fields.
    constructed = {}
    for w in jsonl.read(REPO / "witness" / "direct.jsonl"):
        constructed[(w.get("clause_id"), w.get("param_set"),
                     w.get("derived_from"))] = w
    orphans = disagree = 0
    if constructed:
        for w in jsonl.read(REPO / "witness" / "validated.jsonl"):
            key = (w.get("clause_id"), w.get("param_set"), w.get("derived_from"))
            src = constructed.get(key)
            if src is None:
                orphans += 1
            elif (src.get("violates") != w.get("violates")
                  or bool(src.get("isolates_clause")) != bool(w.get("isolates_clause"))):
                disagree += 1
    if orphans:
        problems.append(f"{orphans} recorded row(s) join to no constructed candidate")
    if disagree:
        problems.append(f"{disagree} recorded row(s) disagree with the battery "
                        f"about what they violate")
    if problems:
        return False, "; ".join(problems)
    return True, (f"{len(present)} witness file(s) declared, {n_recorded} of them "
                  f"hand-recorded rather than regenerable; every recorded row "
                  f"joins to a constructed candidate")


@control("MAN-1", "the generator's enums implement the mandated taxonomy")
def _man1():
    """D3 reads one implementation. D4 reads the documents that require it.

    The paper's lead claim is that the negative-case vocabulary is fixed by the
    ACVP algorithm specification, so the bound it yields is a property of the
    programme rather than of one repository. That step was asserted in prose
    until review pointed out it was the only unverified link in an artifact
    that verifies everything else. It is checked here: for every function both
    derivations describe, the set of negative labels must be identical.

    A disagreement is not necessarily an error in this repository. It could
    equally mean the specification moved, or that the generator has drifted
    from it, and either is worth stopping for.
    """
    d3 = list(jsonl.read(DATA / "clauses" / "generated" / "derivation_d3.jsonl"))
    # Scoped to one release. D3 is now derived at every pinned release and the
    # enums are not release-invariant: upstream renamed the decapsulation labels
    # at v1.1.0.38 and added the two ML-KEM key-check enums at v1.1.0.40. Pooling
    # eleven releases compares a union against a mandate that describes one
    # state, which is how this control first went red. The newest release is the
    # right comparison point because the mandate documents are pinned by
    # retrieval date and not by release.
    if any(r.get("release") for r in d3):
        newest = max(r.get("release", "") for r in d3)
        d3 = [r for r in d3 if r.get("release") == newest]
    d4 = list(jsonl.read(DATA / "clauses" / "generated" / "derivation_d4.jsonl"))
    if not d3 or not d4:
        return None, "D3 or D4 not yet derived"

    # Keyed on (algorithm, function), and both parts are load bearing.
    #
    # Function alone silently dropped ML-DSA, which is half of the claim this
    # control exists to check. D3 names the ACVP function, `sigVer`, and D4 names
    # the specification's modification list, `signature`, so the two never
    # joined and the intersection quietly held only the three ML-KEM functions.
    # The paper's LargeZNorm argument was therefore unverified against the
    # documents while this control reported that it had compared everything it
    # found.
    #
    # Algorithm is needed because `sigVer` is the ACVP function name for both
    # ML-DSA and SLH-DSA, so keying on the function alone pools their
    # disposition labels and compares a nine-label union against a four-label
    # ML-DSA list. D4 carries no algorithm field, so it is read off the document.
    FN_ALIAS = {"sigver": "signature"}
    DOC_ALGO = {"ml-dsa": "ML-DSA", "ml-kem": "ML-KEM", "slh-dsa": "SLH-DSA"}

    def norm(fn):
        fn = (fn or "").lower().replace(" ", "")
        return FN_ALIAS.get(fn, fn)

    def d4_algo(row):
        doc = (row.get("document") or "").lower()
        for key, algo in DOC_ALGO.items():
            if key in doc:
                return algo
        return "?"

    def by_key(rows, algo_of):
        out = {}
        for r in rows:
            if r.get("is_valid") or r.get("planned_but_absent"):
                continue
            out.setdefault((algo_of(r), norm(r.get("function"))), set()).add(
                (r.get("label") or "").strip().lower())
        return out

    impl = by_key(d3, lambda r: r.get("algorithm") or "?")
    mandated = by_key(d4, d4_algo)

    # An unjoined key is the failure this control had, so it is reported rather
    # than intersected away. D3 covers algorithms D4 has no document for, and
    # those are named instead of silently passing.
    shared = sorted(set(impl) & set(mandated))
    if not shared:
        return False, "no (algorithm, function) is common to D3 and D4"
    bad = [k for k in shared if impl[k] != mandated[k]]
    unjoined = sorted(set(mandated) - set(impl))
    note = (f"{len(shared)} (algorithm, function) pair(s) compared, "
            f"{len(bad)} disagree")
    if bad:
        detail = "; ".join(f"{a}/{f}: implemented {sorted(impl[(a, f)])} against "
                           f"mandated {sorted(mandated[(a, f)])}" for a, f in bad)
        return False, note + ": " + detail
    if unjoined:
        return False, (note + f"; {len(unjoined)} mandated pair(s) join nothing "
                              f"in the generator: {unjoined}")
    covered = sorted({a for a, _ in shared})
    return True, note + f", covering {', '.join(covered)}"


@control("ID-1", "every clause id in use is a registered id")
def _id1():
    """WIT-1 compares each witness only against itself, so nine rows naming a
    clause that had been renamed away passed it while joining to nothing. An id
    that exists in no derivation is an orphan however self-consistent its row is,
    so ids are checked against one canonical list.

    The list includes clauses with no predicate on purpose: the commitment hash
    is deliberately unimplemented, and hint-decode, verify-decision and
    root-compare are umbrella or unmodelled clauses. Requiring a predicate would
    fail on four legitimate ids.
    """
    import tomllib

    path = DATA / "clauses" / "ids.toml"
    if not path.exists():
        return None, "no canonical id list"
    known = set(tomllib.loads(path.read_text(encoding="utf-8"))["clause_ids"])
    # Every JSONL under results/ and witness/, not a hardcoded list, and every
    # key a clause id is stored under. The first version read four files and
    # checked two key names, so it could not catch a rename missing
    # reason_to_clause.toml, mechanisms.toml or mechanism_landings.jsonl, which
    # store the id as `clause` or `claims_clause`. A control that cannot fail on
    # the failure mode it exists for is not a control.
    KEYS = ("clause_id", "clause", "claims_clause")
    seen: dict[str, set[str]] = {}
    for f in sorted(list((REPO / "witness").glob("*.jsonl")) + list(RESULTS.glob("*.jsonl"))):
        for row in jsonl.read(f):
            for key in KEYS:
                if row.get(key):
                    seen.setdefault(row[key], set()).add(f.name)
    for d in sorted(DATA.rglob("*.toml")):
        try:
            rec = tomllib.loads(d.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError:
            continue
        stack = [rec]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                for key in KEYS:
                    val = node.get(key)
                    if isinstance(val, str) and val:
                        seen.setdefault(val, set()).add(d.name)
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
    orphans = sorted(set(seen) - known)
    return not orphans, (
        f"{len(seen)} distinct ids in use, {len(orphans)} not registered"
        + (f": {orphans}" if orphans else ""))


@control("PRED-1", "every registered prediction matches its recorded verdict")
def _pred1():
    """A prediction registered before a run is the only thing that makes the run
    a test rather than an observation. When one fails, the mutation record must
    say so in an `outcome` field: the prediction itself is never edited, because
    editing it after the fact destroys what made it a prediction."""
    import tomllib

    # Keyed on the mutation, which is the only key that is actually unique. The
    # clause is not: one clause now carries a neutralisation, a wrong constant
    # and a strengthening, and each registers its own prediction. Keying on
    # anything coarser lets whichever verdict was read last answer for all of
    # them, silently, with every record still present and looking checked.
    verd = {}
    for r in jsonl.read(RESULTS / "verdicts.jsonl"):
        if r.get("voided"):
            # Not evidence: the sentinel survived at this release, so nothing
            # measured there confirms or contradicts a prediction.
            continue
        if r.get("release") and r.get("mutation_id"):
            verd.setdefault(r["mutation_id"], {})[r["release"]] = \
                r.get("exercised", {}).get("verdict")
    checked = unacknowledged = 0
    unmeasured, unscored, failures = [], [], []
    # Cells that were measured and never predicted. This control scored 130 of
    # the 147 live verdict cells and said nothing about the other 17, which is
    # the shape of the MUT-5 defect: a denominator that quietly excludes what it
    # cannot answer for. Some of the 17 are legitimate, being releases added to a
    # substrate's window after a record was written, but a control cannot tell
    # the difference and must not decide it silently. They are counted and named.
    predicted_cells = set()
    # A prediction's record is worth what the prediction risked. A strengthening
    # mutant's SURVIVES is entailed by the boundary census: if no valid case
    # sits within the tightened margin, no verdict can change, and control
    # BND-1 joins the census to those verdicts and finds them consistent. Such a
    # prediction carries no independent evidential weight and reporting it in
    # one pooled record inflates the record. The permissive predictions are the
    # risky ones: whether a negative case reaches a guard is not determined by
    # any margin, and every prediction this project has got wrong is in that
    # class. Counted separately, so the pooled number cannot flatter us.
    # [checked, contradicted]. Contradicted counts every prediction the verdict
    # disagreed with, acknowledged or not, because the record a reader wants is
    # how often the instrument was wrong and not how often we forgot to say so.
    by_class = {"deductive": [0, 0], "risky": [0, 0]}
    for f in sorted((DATA / "mutations").rglob("*.toml")):
        rec = tomllib.loads(f.read_text(encoding="utf-8"))
        post = rec.get("postcondition", {})
        text = (post.get("prediction") or "").strip()
        if not text or rec.get("class") == "dual_producer":
            continue
        mid = rec.get("mutation_id", f.name)
        got = verd.get(mid)
        if not got:
            # Named rather than skipped. A registered prediction with no verdict
            # is not a passing check, it is an unrun experiment, and dropping it
            # silently let this control stay green over records nobody measured.
            unmeasured.append(mid)
            continue
        # Merge the table with the prose, do not let one silence the other. This
        # read `post.get("expected") or _expected_by_release(...)`, so a table
        # with any entry at all suppressed the prose reading for every release
        # it omitted, and no branch noticed. The lead mutant is one of the
        # affected records: `hint-trailing-zeros` predicts in prose that it dies
        # at two commit pins and survives at the third, calls that "the
        # strongest form of prediction this project makes", and its table stops
        # at r2026-07-20, so exactly those three cells went unscored while the
        # control reported itself green over the rest.
        table = post.get("expected") or {}
        prose = _expected_by_release(text, sorted(got)) or {}
        # The table wins where both speak, since it is the registered form; the
        # prose fills the releases the table never reached.
        expected = {**prose, **table}
        omitted = sorted(set(prose) - set(table)) if table else []
        if omitted:
            failures.append(
                f"{mid}: prose predicts {omitted} that the [postcondition."
                f"expected] table omits; complete the table or drop the prose")
            unacknowledged += 1
        if not expected:
            unscored.append(mid)
            continue
        for release, want in sorted(expected.items()):
            actual = got.get(release)
            predicted_cells.add((mid, release))
            if actual is None or want is None:
                continue
            checked += 1
            kind = ("deductive" if rec.get("kill_mode") == "accept_flip"
                    and want == "SURVIVED" else "risky")
            by_class[kind][0] += 1
            if want != actual:
                by_class[kind][1] += 1
            if want != actual and not post.get("outcome"):
                unacknowledged += 1
                failures.append(f"{mid}@{release}: predicted {want}, got {actual}")
    if not checked and not unmeasured:
        return None, "no predictions with recorded verdicts"
    split = ", ".join(f"{k} {v[0]} checked and {v[1]} contradicted"
                      for k, v in sorted(by_class.items()) if v[0])
    msg = (f"{checked} clause-release predictions checked, {unacknowledged} "
           f"contradicted without an acknowledgement ({split})")
    if failures:
        msg += ": " + "; ".join(failures[:4])
    if unacknowledged:
        return False, msg + " without an outcome field acknowledging it"
    live = {(r["mutation_id"], r["release"])
            for r in jsonl.read(RESULTS / "verdicts.jsonl")
            if not r.get("voided") and r.get("mutation_id") and r.get("release")}
    unpredicted = sorted(live - predicted_cells)
    gaps = []
    if unpredicted:
        by_mut = {}
        for mid, rel in unpredicted:
            by_mut.setdefault(mid, []).append(rel)
        gaps.append(f"{len(unpredicted)} measured cell(s) carry no registered "
                    f"prediction, so nothing here scores them: "
                    + "; ".join(f"{m} at {sorted(v)}" for m, v in sorted(by_mut.items())))
    if unmeasured:
        gaps.append(f"{len(unmeasured)} have no verdict: {sorted(unmeasured)}")
    if unscored:
        gaps.append(f"{len(unscored)} state their prediction only in prose this "
                    f"cannot read unambiguously, so add a postcondition.expected "
                    f"table to them: {sorted(unscored)}")
    if gaps:
        return None, msg + "; " + "; ".join(gaps)
    return True, msg


# A prediction may be uniform ("SURVIVES at all three pins") or per release
# ("DIES at r2026-07-24 and r2026-07-28, SURVIVES at r2026-07-31"). Reducing it
# to its first word and comparing against the newest release, which is what this
# control did, scores a correct per-release prediction as a failure: the
# trailing-zeros record predicts DIES first and SURVIVED last, and both held.
_VERB = re.compile(r"\b(DIES|SURVIVES)\b", re.IGNORECASE)


def _expected_by_release(text: str, releases: list[str]) -> dict[str, str]:
    """Best effort reading of a prose prediction, refusing every ambiguous case.

    A control should not be parsing English, and this only exists so that records
    written before `postcondition.expected` still get checked. It is deliberately
    unwilling: anything it cannot read unambiguously is returned as unscored, and
    the caller names those rather than counting them as passing.

    The rule. With two or more verbs the text is per release, so each verb governs
    the releases named between it and the next. A single verb governs nothing,
    because prose written against the pins that existed at the time says nothing
    about pins added later, and guessing produced two distinct failures: "DIES at
    this release ... at r2026-07-24 the same mutant would survive" was read as
    DIES everywhere and reported a correct prediction as failed, and a bare
    "SURVIVES" was silently spread across every release ever measured.
    """
    verbs = list(_VERB.finditer(text))
    if not verbs:
        return {}
    if len(verbs) == 1:
        # A single bare verb used to be spread over every release measured, which
        # is a prediction the author did not write. It was harmless while three
        # pins existed and the prose was composed against exactly those three.
        # Extending a series turns it into a claim about pins that did not exist
        # when the sentence was written, and the first pin where behaviour
        # differs fails a prediction nobody registered.
        #
        # So it is unscored, and named, and the record's author is asked for an
        # explicit table. That is the same answer this function already gives to
        # prose it cannot parse, and for the same reason.
        return {}
    out: dict[str, str] = {}
    for i, m in enumerate(verbs):
        want = "KILLED" if m.group(1).upper() == "DIES" else "SURVIVED"
        end = verbs[i + 1].start() if i + 1 < len(verbs) else len(text)
        for r in releases:
            if r in text[m.end():end]:
                out[r] = want
    return out


@control("MUT-6", "every mutation's declared postcondition matches its direction")
def _mut6():
    """`positive_vectors_must_pass` is not a free choice; the direction fixes it.

    A permissive mutant only ever widens acceptance, so it cannot break a case
    the standard calls valid and must declare true. A strict mutant refuses
    valid inputs by construction, so it must declare false, and a strict record
    declaring true would void itself the moment it worked.

    The flag was parsed and read by nothing for the whole first release, which
    is how it stayed consistent by luck. This is the check that keeps it so.
    """
    import tomllib

    strict_classes = {"strengthen_predicate"}
    checked, bad = 0, []
    for f in sorted((DATA / "mutations").rglob("*.toml")):
        rec = tomllib.loads(f.read_text(encoding="utf-8"))
        cls = rec.get("class")
        # A dual producer edits the generator rather than the implementation, so
        # no case of the corpus is replayed against it and the flag says nothing.
        if cls == "dual_producer":
            continue
        declared = rec.get("postcondition", {}).get("positive_vectors_must_pass")
        if declared is None:
            bad.append(f"{f.name}: declares no postcondition")
            continue
        checked += 1
        want = cls not in strict_classes
        if declared != want:
            bad.append(f"{f.name}: class {cls} implies {want}, record says {declared}")
    if not checked:
        # `bad` is reported even here. Returning a bare "nothing to check" while
        # holding a list of records that declare no postcondition would hide the
        # exact condition that produced the empty count.
        return (None if not bad else False), (
            "no mutation records carry a checkable postcondition"
            + ("; " + "; ".join(bad) if bad else ""))
    return not bad, (f"{checked} records checked"
                     + ("; " + "; ".join(bad) if bad else ""))


@control("BND-1", "the boundary census agrees with the strengthening verdicts")
def _bnd1():
    """The census says where the valid cases sit; the mutation says what that
    costs. They are computed from the same corpus by different code and must not
    disagree, so this joins them the way WIT-2 joins the witnesses to the battery.

    The rule is one-directional in a way worth stating. A boundary the census
    reports unreached predicts SURVIVED, and a boundary it reports reached
    predicts KILLED only if the case that reaches it is one the substrate
    actually puts to a verifier. Signature generation cases are excluded here for
    that reason: the module produces the signature and the server compares it, so
    a verifier made stricter is never consulted and could not be killed by them.

    A disagreement is not automatically a bug in the census. It can equally mean
    the mutant does not implement the boundary the census measures, which is the
    same failure and needs the same attention.
    """
    margins = [r for r in jsonl.read(RESULTS / "boundary_margins.jsonl")
               if r.get("tests_a_verifier")]
    # Sentinels are excluded. The strict sentinel refuses every input by
    # construction, so it is KILLED whatever the census says and its agreement
    # carries no information; counting it let a mutant that probes no boundary
    # supply a third of this control's evidence.
    verd = {}
    for r in jsonl.read(RESULTS / "verdicts.jsonl"):
        if (r.get("direction") == "strict" and r.get("release")
                and not r.get("is_sentinel") and not r.get("voided")):
            verd.setdefault((r["clause_id"], r["release"]), set()).add(
                r.get("exercised", {}).get("verdict"))
    if not margins or not verd:
        return None, "census or strengthening verdicts not yet produced"

    reached: dict[tuple, bool] = {}
    for m in margins:
        key = (m["clause_id"], m["release"])
        reached[key] = reached.get(key, False) or not m["boundary_unreached"]

    checked = disagree = 0
    detail, unjoined = [], []
    for key, verdicts in sorted(verd.items()):
        if key not in reached:
            # A strict verdict with no census entry is not evidence of agreement
            # and was previously dropped in silence, so the control could shrink
            # to nothing while still reporting a pass.
            unjoined.append(f"{key[0]}@{key[1]}")
            continue
        checked += 1
        expected = "KILLED" if reached[key] else "SURVIVED"
        if verdicts != {expected}:
            disagree += 1
            detail.append(f"{key[0]}@{key[1]}: census says {expected}, "
                          f"mutation says {'/'.join(sorted(map(str, verdicts)))}")
    if not checked:
        return None, ("no non-sentinel clause carries both a census entry and a "
                      "strengthening verdict")
    # Name which direction of the join was actually exercised. With every probe
    # sitting on an unreached boundary this only ever confirms unreached implies
    # survived, and reporting a bare pass would imply it had tested both.
    directions = sorted({("reached" if reached[k] else "unreached")
                         for k in verd if k in reached})
    msg = (f"{checked} clause-release pairs joined, {disagree} disagreeing; "
           f"boundaries exercised: {', '.join(directions)}"
           + ("; " + "; ".join(detail) if detail else ""))
    if disagree:
        return False, msg
    if unjoined:
        return None, (msg + f"; {len(unjoined)} strict verdict(s) have no census "
                            f"entry and were not joined: {sorted(unjoined)}")
    return True, msg


@control("DIF-1", "the differential corpora match their pins and no mutant is malformed")
def _dif1():
    """The second corpus has to be as pinned as the first.

    The differential result is the paper's lead, and it compares a mutant's
    verdict on the published ACVP vectors against its verdict on a community set.
    That comparison is worth nothing if the second set can move: a kill obtained
    against a corpus somebody updated last week is not a fact about the
    programme's vectors. So the files are committed and digested, and this checks
    the digests rather than trusting that nobody touched them.

    It also refuses a malformed mutant. A permissive edit that makes the
    substrate reject something it accepted is broken rather than effective, and
    counting one as a kill would credit a bad edit with detection, which is the
    error `percase` exists to prevent on the other corpus.
    """
    import hashlib
    import tomllib

    pinfile = REPO / "data" / "corpora" / "PINS.toml"
    if not pinfile.exists():
        return None, "no community corpora pinned"
    pins = tomllib.loads(pinfile.read_text(encoding="utf-8"))
    bad = []
    for entry in pins.get("file", []):
        path = REPO / "data" / "corpora" / entry["path"]
        if not path.exists():
            bad.append(f"{entry['path']} missing")
            continue
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        if got != entry["sha256"]:
            bad.append(f"{entry['path']} digest {got[:12]} against {entry['sha256'][:12]}")

    rows = list(jsonl.read(RESULTS / "differential.jsonl"))
    malformed = [r["mutation_id"] for r in rows if r.get("verdict") == "MALFORMED_MUTANT"]
    if malformed:
        bad.append(f"{len(malformed)} malformed mutant(s): {sorted(set(malformed))}")

    note = (f"{len(pins.get('file', []))} pinned corpus file(s), "
            f"{len(rows)} differential row(s)")
    if bad:
        return False, note + "; " + "; ".join(bad)
    if not rows:
        return None, note + "; differential not yet run"
    killed = sum(1 for r in rows if r["verdict"] == "KILLED")
    return True, note + f", {killed} killed and 0 malformed"


@control("SER-3", "no case label is classified against the case's own expectation")
def _ser3():
    """Two modules believed different things about the same string.

    A vector case carries both a disposition label and its own expected outcome,
    so our reading of the label can be checked against what the case declares.
    Nothing checked it, and upstream changed its vocabulary at v1.1.0.38: before
    that release a positive control was labelled `no modification`, which the
    census read as negative. 99 valid cases per release at the two oldest pins
    were counted as negative cases, the negative count the paper quotes as the
    start of its series more than doubled, and `derive_disposition.py` had
    already been taught the correct reading for the enum derivation while the
    census had not.

    The census now records every label whose classification disagrees with its
    case's `testPassed`, and this refuses to pass while any remain. It is the
    check that makes the vocabulary change a controlled fact rather than
    something we happen to have noticed.
    """
    rows = list(jsonl.read(RESULTS / "census.jsonl"))
    if not rows:
        return None, "census not built"
    bad = {}
    for r in rows:
        for label in r.get("unknown_labels", []):
            bad.setdefault(label, set()).add(r["release"])
    n_cases = sum(r.get("n_cases", 0) for r in rows)
    note = f"{n_cases} cases checked across {len({r['release'] for r in rows})} releases"
    if bad:
        detail = "; ".join(f"{k!r} at {len(v)} release(s)" for k, v in sorted(bad.items()))
        return False, f"{note}; label and expectation disagree: {detail}"
    return True, note + ", every label agrees with its case's declared outcome"


@control("SER-2", "every whole-series file covers every pinned release")
def _ser2():
    """A partial file must not be able to pass for a complete one.

    Several commands write a results file entire, and they used to default to
    the newest pin, so running one without `--release` replaced an eleven-release
    file with one release's rows. Artifact evaluation found it by following the
    README recipe: `clauses disposition` truncated derivation_d3.jsonl,
    disposition_bounds.jsonl and reconciliation.jsonl, nothing failed, and every
    number downstream changed. The default is now the whole series, and this
    control is the part that survives someone changing it back.

    Files carrying per-release rows must carry rows for every release in
    data/pins.toml. Files that legitimately cover fewer are listed with the
    reason, and the reason is always a substrate's compatibility window rather
    than a command's default, since the first is a fact about upstream and the
    second is a bug.
    """
    import tomllib

    pins_path = REPO / "data" / "pins.toml"
    if not pins_path.exists():
        return None, "no pin file"
    pinned = {r["id"] for r in
              tomllib.loads(pins_path.read_text(encoding="utf-8"))
              .get("acvp_server", {}).get("releases", [])}
    if not pinned:
        return None, "no releases pinned"

    # Files whose release set is decided by something other than the pin list,
    # each with the reason. A verdict exists only where a substrate reproduces
    # the corpus, and a diff is named for the pair it compares.
    # Only files that genuinely cannot cover the series. Three more were listed
    # here on the assumption that they could not, and all three do cover eleven
    # releases; the exemptions were dead weight that turned into holes. Artifact
    # evaluation truncated boundary_margins.jsonl from 255 rows to 33 and this
    # control stayed green, which is the failure it exists to prevent. An
    # exemption now has to be earned by a file that has never covered the series.
    # Per-file exemptions, each with the reason and the evidence. This list grew
    # when the blanket lock-derived exemption below was scoped correctly: what
    # had been excused silently for every file is now stated per file, which is
    # the difference between a control that passes and a control that explains.
    EXEMPT = {
        "percase.jsonl": "per-case records exist only where a harness reports "
                         "them, which is three releases on one substrate",
        "divergence.jsonl":
            "built from the MLKEM manipulator sources, which data/vectors/"
            "lock.toml records absent upstream at the four oldest pins",
        "divergence_keys.jsonl":
            "same inputs as divergence.jsonl, absent at the same four pins",
        "z_margins.jsonl":
            "selects cases labelled `modified signature - z`, a label the "
            "corpus does not carry at the two oldest pins; the label "
            "vocabulary there is the one §2 describes",
    }
    # A release that fetched NOTHING cannot produce a row anywhere, and demanding
    # one would be the SER-1 error in the other direction: inventing a
    # measurement where there was nothing to measure.
    #
    # This used to read `if paths`, excusing a release for EVERY file as soon as
    # any single input was absent there. Because the two `-tr1` directories do
    # not exist upstream before v1.1.0.43, that excused seven of the eleven pins
    # for every file in the repository. Artifact review demonstrated it three
    # ways, the worst being 3372 of 5916 rows deleted from misattribution.jsonl
    # with every control still green, after which regen printed four releases
    # instead of eleven and said nothing. A control that green-lights that is
    # worse than no control, because Appendix J tells a reader it is the part
    # that survives someone reintroducing the truncating default.
    #
    # In practice every pinned release fetches something, so this set is empty
    # and the exemption is inert. It stays because a future release that fetches
    # nothing is a real possibility and the reasoning should be visible when it
    # happens. Per-file shortfalls belong in EXEMPT above, with a written reason.
    lock_path = REPO / "data" / "vectors" / "lock.toml"
    absent_at, fetched_at = {}, {}
    if lock_path.exists():
        lock_doc = tomllib.loads(lock_path.read_text(encoding="utf-8"))
        for row in lock_doc.get("absent", []):
            absent_at.setdefault(row["release"], set()).add(row["path"])
        for row in lock_doc.get("entry", []):
            fetched_at.setdefault(row["release"], set()).add(row["path"])
    fully_absent = {rel for rel in absent_at if not fetched_at.get(rel)}

    checked, short = 0, []
    for path in sorted(RESULTS.glob("*.jsonl")) + sorted(
            (REPO / "data" / "clauses" / "generated").glob("*.jsonl")):
        if path.name.startswith("diff_"):
            continue
        rows = list(jsonl.read(path))
        seen = {r["release"] for r in rows if isinstance(r, dict) and r.get("release")}
        if not seen:
            continue
        checked += 1
        missing = pinned - seen
        # Only count a release as dropped where the corpus had something to
        # measure. `fully_absent` names releases where at least one input this
        # repository fetches did not exist upstream, and a file built from one
        # of those inputs legitimately has no row there.
        unexplained = sorted(missing - fully_absent)
        if unexplained and path.name not in EXEMPT:
            short.append(f"{path.name} covers {len(seen)} of {len(pinned)}, "
                         f"missing {unexplained} with no recorded absence")
    note = (f"{checked} per-release file(s) checked against {len(pinned)} pins, "
            f"{len(EXEMPT)} exempt with a recorded reason")
    if short:
        return False, note + "; " + "; ".join(short)
    return True, note


@control("SER-1", "absent upstream and measured-empty are never confused")
def _ser1():
    """The correctness spine of a series that spans two years of upstream change.

    The vector directory set is not constant: the two `-tr1` directories first
    appear at v1.1.0.43 and are absent at the eight releases before it. A
    directory that upstream had not yet created must leave no census row, and a
    directory that exists must leave one. Confuse the two and the instrument
    reports zero cases where there was no vector set to have cases in, which
    reads as "the suite had a gap here for two years" and would be the largest
    false finding this project could publish, in exactly the direction the paper
    argues.

    So this joins two artifacts written by different code: the absences recorded
    in data/vectors/lock.toml at fetch time, and the census rows. Each must
    account for the other exactly. A silent skip shows up as a directory missing
    from the census that the lock does not call absent; an invented zero shows up
    as a census row for a directory the lock says was not there.
    """
    import tomllib

    lock_path = REPO / "data" / "vectors" / "lock.toml"
    if not lock_path.exists():
        return None, "no lock"
    lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    census = list(jsonl.read(RESULTS / "census.jsonl"))
    if not census:
        return None, "census not built"

    absent = set()
    for row in lock.get("absent", []):
        path = row["path"]
        if "json-files/" in path:
            absent.add((row["release"], path.split("json-files/")[1].split("/")[0]))
    present = {(r["release"], r["dir"]) for r in census}
    measured = {r for r, _ in present}
    declared = {vd.dir for vd in vm_pins.vector_dirs()}

    invented = sorted(f"{rel}/{d}" for rel, d in present & absent)
    skipped = sorted(
        f"{rel}/{d}" for rel in measured for d in declared
        if (rel, d) not in present and (rel, d) not in absent)

    problems = []
    if invented:
        problems.append(f"census rows for directories the lock calls absent: {invented[:6]}")
    if skipped:
        problems.append(f"directories with neither a census row nor a recorded "
                        f"absence: {skipped[:6]}")
    return not problems, (
        f"{len(present)} directory-releases measured, {len(absent)} recorded absent, "
        f"across {len(measured)} release(s)" + ("; " + "; ".join(problems) if problems else ""))


@control("NA-1", "an empty aggregation prints NA rather than 0")
def _na1():
    from cupel.util.na import NA, Rate as R, mean
    ok = (R(0, 0).value is None and NA in R(0, 0).render()
          and mean([]).value is None and R(0, 5).value == 0.0)
    return ok, "Rate and mean distinguish undefined from zero"


@control("BAT-1", "every algorithm measured has a battery registered")
def _bat1():
    """This is a set-membership test and nothing more, retitled to say so. It
    checks that no algorithm appears in the matrix without a battery to evaluate
    it. Structural constants are covered by PC-1: a wrong size makes a valid case
    fail its own length check."""
    rows = list(jsonl.read(RESULTS / "violation_matrix.jsonl"))
    if not rows:
        return None, "violation matrix not built"
    algos = {r["algorithm"] for r in rows}
    missing = algos - set(vm.BATTERIES)
    return not missing, f"batteries cover {sorted(algos)}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--only", metavar="CID", help="run one control and write nothing")
    args = ap.parse_args()

    records, failed, skipped = [], 0, 0
    selected = [c for c in CONTROLS if not args.only or c[0] == args.only]
    if args.only and not selected:
        print(f"selfcheck: no control {args.only!r}", file=sys.stderr)
        return 2
    for cid, title, fn in selected:
        try:
            passed, note = fn()
        except Exception as exc:                     # a control that crashes is a failure
            passed, note = False, f"raised {type(exc).__name__}: {exc}"
        if passed is None:
            skipped += 1
            status = "skip"
        elif passed:
            status = "pass"
        else:
            failed += 1
            status = "FAIL"
        records.append({"schema": "control/1", "control_id": cid, "title": title,
                        "passed": bool(passed), "skipped": passed is None, "note": note})
        if not args.json:
            print(f"  {cid:8s} {status:5s} {title}")
            print(f"           {note}")

    if args.only:
        # One control, for a test or a quick look; the committed file records
        # the whole set and only a full run may rewrite it.
        print(json.dumps(records, indent=2))
        return 4 if failed else 0
    RESULTS.mkdir(parents=True, exist_ok=True)
    jsonl.write(RESULTS / "controls.jsonl", records)
    if args.json:
        print(json.dumps(records, indent=2))
        return 4 if failed else 0

    print()
    print(Rate(len(records) - failed - skipped, len(records) - skipped,
               "controls passing").render())
    if skipped:
        print(f"  skipped, their input is not built yet: {skipped}")
    return 4 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
