#!/usr/bin/env python3
"""Print every number this project will ever quote, each with its n.

The rule this enforces: a number does not exist until a committed script
regenerates it from committed data. Prose is not a number. A memory of a run is
not a number. If a figure is going into a paper, a table or a README, it is
printed here, from `data/` and `results/`, or it does not get quoted.

Two behaviours are deliberate and load bearing:

  * An empty aggregation prints NA, never 0. `mean([])` is not 0.00 and an
    unrun experiment is not a coverage of zero.
  * `--headline` refuses to print the paper's headline sentence unless every
    precondition holds: controls green, derivations reconciled, denominator
    derived. It exits 3 and says which precondition failed.

Usage:
    bin/regen.py                 print every section
    bin/regen.py --section corpus
    bin/regen.py --json          machine-readable state (no CI job consumes it yet)
    bin/regen.py --headline      print the headline sentence, or refuse

Exit codes: 0 ok, 3 precondition failed, 4 a control failed.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from cupel.util import jsonl  # noqa: E402
from cupel.util.na import NA, Rate, count  # noqa: E402

DATA = REPO / "data"
RESULTS = REPO / "results"


def _rows(path: Path) -> list[dict]:
    return list(jsonl.read(path)) if path.exists() else []


def _toml(path: Path) -> dict:
    import tomllib
    return tomllib.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _short_release(release_id: str) -> str:
    """A column label for a release id, without assuming the year.

    This stripped the literal prefix "r2026-", which is right for exactly one
    year of pins and produces a ragged table the moment a series reaches back
    into 2025 or forward into 2027. Keeps the year's last two digits, so
    r2026-07-24 reads 26-07-24 and sorts the way the ids do.
    """
    body = release_id[1:] if release_id.startswith("r") else release_id
    return body[2:] if len(body) >= 8 and body[:4].isdigit() else body


def _rule(title: str) -> None:
    print(f"\n{title}")
    print("-" * len(title))


# ----------------------------------------------------------------------------
# sections
# ----------------------------------------------------------------------------

def section_pins() -> dict:
    """What everything downstream is pinned to. No number is interpretable without this."""
    _rule("Pins")
    path = DATA / "pins.toml"
    if not path.exists():
        print(f"  pins.toml: {NA} (not yet written)")
        return {"defined": False, "pins": {}}
    import tomllib
    pins = tomllib.loads(path.read_text(encoding="utf-8"))
    out = {}
    for name, entry in sorted(pins.items()):
        if isinstance(entry, dict) and "commit" in entry:
            print(f"  {name:20s} {entry.get('repo', '?')} @ {entry['commit'][:12]}")
            out[name] = entry["commit"]
    releases = pins.get("acvp_server", {}).get("releases", [])
    for rel in releases:
        print(f"  {'acvp release':20s} {rel.get('id', '?')} @ {rel.get('commit', '?')[:12]}"
              f"  {rel.get('note', '')}")
    print(count("  pinned sources", len(out)))
    return {"defined": True, "pins": out, "n_releases": len(releases)}


def section_corpus() -> dict:
    """Table 1: what is actually in the mandated vector set."""
    _rule("Corpus census")
    rows = _rows(RESULTS / "census.jsonl")
    if not rows:
        print(f"  vector directories: {NA} (census not yet run)")
        print(f"  test cases:         {NA}")
        print(f"  negative cases:     {NA}")
        return {"defined": False}

    # Per release. Stacking three pinned states into one table would list every
    # directory three times and invite a reader to sum across them.
    by_release: dict[str, list[dict]] = {}
    for r in rows:
        by_release.setdefault(r.get("release", "?"), []).append(r)

    per_release = {}
    for release in sorted(by_release):
        rs = by_release[release]
        total_cases = sum(r["n_cases"] for r in rs)
        total_neg = sum(r["n_negative"] for r in rs)
        print(f"\n  {release}")
        print(f"    {'directory':38s} {'groups':>7s} {'cases':>7s} {'negative':>9s}")
        for r in sorted(rs, key=lambda r: r["dir"]):
            print(f"    {r['dir']:38s} {r['n_groups']:>7d} {r['n_cases']:>7d} "
                  f"{r['n_negative']:>9d}")
        print("    " + count("vector directories", len(rs)))
        print("    " + Rate(total_neg, total_cases, "negative case share").render())
        no_neg = sorted(r["dir"] for r in rs if r["n_negative"] == 0)
        print("    " + count("directories with zero negative cases", len(no_neg)))
        for d in no_neg:
            print(f"        {d}")
        per_release[release] = {
            "n_dirs": len(rs), "n_cases": total_cases, "n_negative": total_neg,
            "n_dirs_without_negatives": len(no_neg),
        }
    return {"defined": True, "n_releases": len(by_release), "per_release": per_release}


def section_reasons() -> dict:
    """The disposition labels the suite actually ships, per algorithm."""
    _rule("Reason labels in the shipped corpus")
    rows = _rows(RESULTS / "reason_histogram.jsonl")
    if not rows:
        print(f"  distinct reason labels: {NA} (census not yet run)")
        return {"defined": False}
    # Keyed on directory, not algorithm: ML-KEM ships two encapDecap vector sets
    # and the tr1 one carries key-check groups the other does not. Folding them
    # together would double-count and would hide exactly the difference that
    # matters.
    # Keyed on (release, dir). The file holds one row per (release, dir, reason),
    # so keying on dir alone stacked all three pinned releases into each bucket
    # and tripled every count printed here.
    newest = max(r.get("release", "") for r in rows)
    rows = [r for r in rows if r.get("release") == newest]
    print(f"  release {newest}")
    by_dir: dict[str, list[dict]] = {}
    for r in rows:
        by_dir.setdefault(r["dir"], []).append(r)
    for vdir in sorted(by_dir):
        rs = by_dir[vdir]
        n_neg = sum(r["n"] for r in rs if not r["is_valid_label"])
        print(f"  {vdir}  ({len(rs)} labels, {n_neg} negative cases)")
        for r in sorted(rs, key=lambda r: (r["is_valid_label"], -r["n"], r["reason"])):
            mark = " " if r["is_valid_label"] else "-"
            print(f"    {mark} {r['n']:>5d}  {r['reason']}")

    n_pairs = len({(r["dir"], r["reason"]) for r in rows})
    n_distinct_by_algo = {}
    for r in rows:
        n_distinct_by_algo.setdefault(r["algorithm"], set()).add(r["reason"])
    print()
    print(count("  distinct (directory, reason) pairs", n_pairs))
    for algo in sorted(n_distinct_by_algo):
        print(count(f"    distinct labels for {algo}", len(n_distinct_by_algo[algo])))
    return {
        "defined": True,
        "n_pairs": n_pairs,
        "n_distinct_by_algo": {k: len(v) for k, v in n_distinct_by_algo.items()},
    }


def section_disposition() -> dict:
    """D3: the structural upper bound read from the generator's own enums."""
    _rule("Disposition enums (structural bound on negative coverage)")
    rows = _rows(DATA / "clauses" / "generated" / "derivation_d3.jsonl")
    if not rows:
        print(f"  enum members: {NA} (enums not yet parsed)")
        return {"defined": False}
    planned = [r for r in rows if r.get("planned_but_absent")]
    declared = [r for r in rows if not r.get("planned_but_absent")]
    # These two counts must stay apart. The three TODO names are NOT enum
    # members: MLDSASignatureDisposition declares exactly five, and the names
    # occur only in a leading comment. Adding them to the member count turns 18
    # into 21 and misdescribes the source, which is a claim about someone else's
    # code and has to be exact.
    print(count("  members declared across all disposition enums", len(declared)))
    print(count("  further names appearing only in an upstream TODO comment, "
                "not declared as members", len(planned)))
    for r in sorted(planned, key=lambda r: r.get("name", "")):
        print(f"      {r.get('enum')}::{r.get('name')}  {r.get('note', '')}")

    # The bound. A generated vector set can contain at most as many distinct
    # failure modes as its enum has negative members, however many cases it
    # holds, so an enum with fewer negative members than the standard has
    # mandated checks bounds coverage for every set the generator can emit.
    print()
    print("  Negative members against mandated checks. The mandated side is a")
    print("  DECLARED input read from the standards by hand; see")
    print("  data/clauses/mandated_checks.toml for the citation behind each count.")
    spec = _toml(DATA / "clauses" / "mandated_checks.toml")
    mandated = spec.get("function", [])
    if not mandated:
        print(f"  bound: {NA} (no mandated-check record)")
        return {"defined": True, "n_members": len(rows), "n_planned_absent": len(planned),
                "bound_defined": False}

    # The effective count comes from results/disposition_bounds.jsonl, which
    # already excludes members marked planned_but_absent. Re-deriving it here
    # from D3 would have counted a declared-but-unimplemented member as a
    # negative disposition, which is the opposite of what this bound measures,
    # and it would have put two committed artifacts in contradiction.
    by_enum = {b["enum"]: b for b in _rows(RESULTS / "disposition_bounds.jsonl")}
    if not by_enum:
        print(f"  bound: {NA} (disposition bounds not yet computed)")
        return {"defined": True, "n_members": len(rows), "n_planned_absent": len(planned),
                "bound_defined": False}

    bounded, bounds = [], {}
    for fn in sorted(mandated, key=lambda f: f["id"]):
        b = by_enum.get(fn["enum"])
        if b is None:
            print(f"    {fn['id']:32s} {NA} (enum {fn['enum']} has no bound record)")
            continue
        n_eff, n_mand = b["n_negative"], len(fn["clauses"])
        short = n_eff < n_mand
        print(f"    {fn['id']:32s} {n_eff} implemented negative disposition(s)"
              f" against {n_mand} mandated check(s)"
              + ("  BOUNDED BELOW THE STANDARD" if short else ""))
        print(f"        {fn['citation']}")
        if b.get("n_planned_absent"):
            print(f"        plus {b['n_planned_absent']} declared in the enum and marked "
                  f"not implemented upstream")
        if short:
            # The actionable half: what a fix would have to add a member for.
            print(f"        implemented: {b['labels']}")
            print(f"        mandated:    {fn['clauses']}")
            bounded.append(fn["id"])
        bounds[fn["id"]] = {"enum": fn["enum"], "n_implemented_negative": n_eff,
                            "n_mandated": n_mand,
                            "n_planned_absent": b.get("n_planned_absent", 0)}

    print()
    print(count("  functions whose implemented dispositions are fewer than the "
                "mandated checks", len(bounded)))
    for f in bounded:
        print(f"      {f}")

    # Separately from the count: mandated checks for which the enum already
    # names a member and upstream marks it unimplemented. This is the ML-DSA
    # shape, where the count comparison does not bite but the gap is explicit
    # in the generator's own source.
    named = spec.get("planned_disposition", {})
    d3_names = {f"{r.get('enum')}::{r.get('name')}" for r in planned}
    stale = sorted(v for v in named.values() if v not in d3_names)
    live = sorted(k for k, v in named.items() if v in d3_names)
    print()
    print(count("  mandated checks whose disposition is declared but unimplemented",
                len(live)))
    for clause in live:
        print(f"      {clause}  <- {named[clause]}")
    if stale:
        print(f"  WARNING: {len(stale)} mapped disposition(s) no longer appear in D3 "
              f"as planned_but_absent: {stale}")

    # n_members counts DECLARED members. Returning len(rows) here put 21 into
    # --json while the printed line above said 18, which is a claim about
    # someone else's enum and has to agree with itself in both surfaces.
    return {"defined": True, "n_members": len(declared),
            "n_todo_names": len(planned), "n_planned_absent": len(planned),
            "bound_defined": True, "bounds": bounds, "n_bounded": len(bounded),
            "n_declared_unimplemented": len(live), "n_stale_mappings": len(stale)}


def section_reconciliation() -> dict:
    """The three derivations set against each other. KT3, mechanised."""
    _rule("Derivation reconciliation (D1b spec / D2 implementation / D3 disposition)")
    rows = _rows(RESULTS / "reconciliation.jsonl")
    if not rows:
        print(f"  cells: {NA} (reconciliation not yet run)")
        return {"defined": False}
    MEAN = {
        "123": "all three agree",
        "12": "specified and implemented, but no disposition can produce a violating input",
        "13": "specified and producible, but this implementation does not check it",
        "1": "specified only",
        "23": "implemented and producible, extraction missed it",
        "2": "implementation only", "3": "disposition only",
    }
    for r_ in sorted(rows, key=lambda r_: r_["clause"]):
        print(f"  {r_['clause']:40s} {r_['cell']:5s} {MEAN.get(r_['cell'], '?')}")
    agree = [r_ for r_ in rows if not r_["needs_decision"]]
    print()
    print("  " + Rate(len(agree), len(rows), "cells where all three derivations agree").render())
    struct = [r_ for r_ in rows if r_["cell"] == "12"]
    if struct:
        print(count("  structurally unexercisable (implemented, no disposition reaches them)",
                    len(struct)))
    return {"defined": True, "n_cells": len(rows), "n_agree": len(agree),
            "n_structurally_unexercisable": len(struct)}


def section_candidates() -> dict:
    """D1b: the candidate clause set, derived from definitions rather than tags."""
    _rule("Clause candidates (D1b, from definitions)")
    rows = _rows(DATA / "clauses" / "generated" / "candidates.jsonl")
    if not rows:
        print(f"  candidates: {NA} (derivation not yet run)")
        return {"defined": False}
    inb = [r for r in rows if r.get("proposed_surface") == "api_boundary_checkable"]
    untagged = [r for r in inb if not r.get("tagged")]
    undecided = [r for r in rows if r.get("proposed_surface") is None]
    print(count("  definitions at the module surface", len(rows)))
    print(Rate(len(inb), len(rows), "  proposed boundary-checkable").render())
    print(Rate(len(untagged), len(inb), "  of those, carrying no citation").render())
    print(count("  needing a recorded decision", len(undecided)))
    print("  A tag-based derivation cannot see the untagged ones, which is why D1")
    print("  supplies provenance and this supplies the candidate set.")
    return {"defined": True, "n_candidates": len(rows), "n_in_scope": len(inb),
            "n_untagged_in_scope": len(untagged), "n_undecided": len(undecided),
            "reconciled": not undecided}


def section_clauses() -> dict:
    """D1 provenance coverage. NOT the denominator, and titled so it cannot be
    mistaken for one.

    This section reads the superseded tag-based extraction. That derivation was
    retracted as a clause set, because tag presence does not correlate with
    boundary-checkability, so what it reports is how much of the specification
    carries a citation and nothing more. The denominator lives in the candidate
    section above.
    """
    _rule("Provenance coverage (D1, superseded as a clause set)")
    rows = _rows(DATA / "clauses" / "generated" / "clauses.jsonl")
    if not rows:
        print(f"  tagged docstrings:   {NA} (extractor not yet run)")
        return {"defined": False, "reconciled": False}

    in_scope = [r for r in rows if r.get("surface") == "api_boundary_checkable"]
    unclassified = [r for r in rows if not r.get("surface_rule")]
    # D1 records carry no api_boundary_checkable surface at all: every row is
    # out_of_scope or unclassified, so in_scope is empty by construction and the
    # per-document breakdown it fed was always blank. Report the citation spread
    # instead, which is what this section is actually about.
    by_doc: dict[str, int] = {}
    for r in rows:
        by_doc[r.get("doc", "?")] = by_doc.get(r.get("doc", "?"), 0) + 1

    print("  This is D1, the tag-based extraction, retained as PROVENANCE only.")
    print("  It was retracted as a clause set: tag presence does not correlate")
    print("  with boundary-checkability. The denominator is the candidate section.")
    print(count("  docstrings carrying a FIPS citation", len(rows)))
    for doc in sorted(by_doc):
        print(count(f"    {doc}", by_doc[doc]))
    print(f"    FIPS-205: {NA} (no specification-derived clause source; see plan)")

    by_rule: dict[str, int] = {}
    for r in rows:
        rule = r.get("surface_rule") or "UNCLASSIFIED"
        by_rule[rule] = by_rule.get(rule, 0) + 1
    print("  decided by scope rule:")
    for rule in sorted(by_rule):
        print(count(f"    {rule}", by_rule[rule]))

    adjudications = _rows(DATA / "clauses" / "overlay" / "adjudications.jsonl")
    open_adj = [a for a in adjudications if not a.get("decision")]
    print(count("  adjudications recorded", len(adjudications)))
    print(count("  adjudications still open", len(open_adj)))
    if unclassified:
        print(f"  WARNING: {len(unclassified)} clause(s) have no scope rule; the denominator is not final.")

    reconciled = not open_adj and not unclassified
    return {
        "defined": True,
        "reconciled": reconciled,
        "n_extracted": len(rows),
        "n_in_scope": len(in_scope),
        "n_unclassified": len(unclassified),
        "n_open_adjudications": len(open_adj),
        "by_doc": by_doc,
    }


def section_columns() -> dict:
    """The violation matrix, one column per clause per release.

    This is the evidence behind every claim about a gap opening or closing
    across a release boundary, and it was reachable only by reading the jsonl
    by hand until now. A clause that changes status between two adjacent pins
    is the whole of the traded-gap finding, so the change list is computed here
    instead of being spotted by eye.
    """
    _rule("Violation matrix columns")
    rows = _rows(RESULTS / "columns.jsonl")
    if not rows:
        print(f"  columns: {NA} (matrix not yet built)")
        return {"defined": False}

    releases = sorted({r["release"] for r in rows})
    by_clause: dict[str, dict[str, dict]] = {}
    for r in rows:
        by_clause.setdefault(r["clause_id"], {})[r["release"]] = r

    # Status is abbreviated in the table because three full words per release
    # does not fit, and an unabbreviated legend costs one line.
    SHORT = {"COVERED": "CO", "MASKED": "MA", "ABSENT": "--"}
    head = "  {:38s} {:>6s}".format("clause", "appl.")
    for rel in releases:
        head += " {:>10s}".format(_short_release(rel))
    print(head)

    ragged = []
    for clause in sorted(by_clause):
        per = by_clause[clause]
        appl = {p["n_applicable"] for p in per.values()}
        # A clause whose applicable population moved between releases cannot be
        # compared across them by isolated count alone, so say so rather than
        # printing one of the two numbers.
        appl_cell = str(next(iter(appl))) if len(appl) == 1 else "varies"
        if len(appl) != 1:
            ragged.append(clause)
        line = f"  {clause:38s} {appl_cell:>6s}"
        for rel in releases:
            p = per.get(rel)
            line += "        --" if p is None else " {:>7d} {:2s}".format(
                p["n_isolated"], SHORT.get(p["status"], "??"))
        print(line)
    print("  legend: CO covered, MA masked, -- absent; the number is isolated "
          "violations.")

    if ragged:
        print(f"  WARNING: applicable population differs by release for: {ragged}")

    # Two kinds of movement, reported separately. A status change is a coverage
    # gap opening or closing. A count change without a status change is a
    # quantity moving with nobody watching it, which is worth printing but is
    # not a finding about coverage.
    status_changes, count_changes = [], []
    for clause in sorted(by_clause):
        per = by_clause[clause]
        seq = [(rel, per[rel]) for rel in releases if rel in per]
        for (r0, p0), (r1, p1) in zip(seq, seq[1:]):
            if p0["status"] != p1["status"]:
                status_changes.append(
                    f"{clause}: {r0} {p0['status']} -> {r1} {p1['status']}")
            elif p0["n_isolated"] != p1["n_isolated"]:
                count_changes.append(
                    f"{clause}: {r0} {p0['n_isolated']} -> {r1} {p1['n_isolated']} "
                    f"(status unchanged at {p0['status']})")

    print()
    print(count("  status changes between adjacent releases", len(status_changes)))
    for line in status_changes:
        print(f"      {line}")
    print(count("  isolated-count changes without a status change", len(count_changes)))
    for line in count_changes:
        print(f"      {line}")

    per_release = {}
    for rel in releases:
        cols = [by_clause[c][rel] for c in by_clause if rel in by_clause[c]]
        covered = [c for c in cols if c["status"] == "COVERED"]
        print("  " + Rate(len(covered), len(cols),
                          f"  {rel}: columns covered").render())
        per_release[rel] = {"n_columns": len(cols), "n_covered": len(covered)}

    return {"defined": True, "n_clauses": len(by_clause), "releases": releases,
            "n_status_changes": len(status_changes),
            "n_count_changes": len(count_changes),
            "status_changes": status_changes, "count_changes": count_changes,
            "per_release": per_release}


def section_mechanisms() -> dict:
    """Where a generator manipulator actually writes, against where it claims to.

    A disposition names the clause it is meant to exercise. Whether the bit it
    flips lands in the field that clause is about is a separate question, and
    the answer decided one of this project's findings. It is computed rather
    than read off the source: reading the source is what produced the wrong
    answer the first time, because the bit-string abstraction that applies the
    flip indexes from the least significant bit over a reversed byte array.
    """
    _rule("Mechanism landing sites")
    rows = _rows(RESULTS / "mechanism_landings.jsonl")
    if not rows:
        print(f"  landings: {NA} (mechanics not yet run)")
        return {"defined": False}

    by_mech: dict[str, list[dict]] = {}
    for r in rows:
        by_mech.setdefault(r["mechanism_id"], []).append(r)

    per_mech = {}
    for mech in sorted(by_mech):
        landings = sorted(by_mech[mech], key=lambda r: r.get("param_set", ""))
        claimed = {r.get("claims_clause") for r in landings}
        print(f"\n  {mech}  claims {'/'.join(sorted(c or '?' for c in claimed))}")
        for r in landings:
            msb = ""
            if not r.get("reaches_claimed_region"):
                msb = (f"   (an MSB reading would give {r.get('msb_would_be_region')}"
                       f" +{r.get('msb_would_be_offset')})")
            print(f"    {r.get('param_set', '?'):12s} bit {r.get('bit_index'):5d}"
                  f"  byte {r.get('byte_offset'):6d}"
                  f"  lands in {r.get('region', '?')} slot {r.get('slot_within_region')}"
                  f"{msb}")
        hits = [r for r in landings if r.get("reaches_claimed_region")]
        print("    " + Rate(len(hits), len(landings), "reaches the claimed region").render())
        per_mech[mech] = {"n_landings": len(landings), "n_reaching": len(hits)}

    astray = [m for m, v in per_mech.items() if v["n_reaching"] == 0]
    print()
    print(count("  mechanisms that never reach the region they name", len(astray)))
    for m in sorted(astray):
        print(f"      {m}")
    return {"defined": True, "n_landings": len(rows), "per_mechanism": per_mech,
            "n_astray": len(astray)}


def section_witness() -> dict:
    """Witness construction, including the attempts that did not produce one.

    Reporting only the successes would misdescribe the exercise. A construction
    the target library cannot represent is evidence about that library, and a
    construction that violates two clauses at once is evidence that the clause
    is hard to isolate. Both are printed with their counts.
    """
    _rule("Witness construction")
    validated = _rows(REPO / "witness" / "validated.jsonl")
    if not validated:
        print(f"  attempts: {NA} (no witness run yet)")
        return {"defined": False}

    print(count("  construction attempts", len(validated)))
    by_state: dict[str, int] = {}
    for r in validated:
        by_state[r.get("state", "UNKNOWN")] = by_state.get(r.get("state", "UNKNOWN"), 0) + 1
    for state in sorted(by_state):
        print(Rate(by_state[state], len(validated), f"    {state}").render())
    iso = [r for r in validated if r.get("isolates_clause")]
    print(Rate(len(iso), len(validated), "  isolating the clause they claim").render())

    print("\n  by clause and state")
    pairs: dict[tuple, int] = {}
    for r in validated:
        pairs[(r.get("clause_id", "?"), r.get("state", "?"))] = \
            pairs.get((r.get("clause_id", "?"), r.get("state", "?")), 0) + 1
    for (clause, state), n in sorted(pairs.items()):
        print(f"    {clause:40s} {n:4d}  {state}")

    # A non-equivalence witness is the only thing that turns a surviving mutant
    # into a statement about the corpus, so it gets its own block with the
    # numbers a reader would want to check.
    noneq = []
    for wf in sorted((REPO / "witness").glob("*.jsonl")):
        for r in _rows(wf):
            if r.get("non_equivalent"):
                noneq.append(r)
    print()
    print(count("  constructed non-equivalence witnesses", len(noneq)))
    for r in sorted(noneq, key=lambda r: r.get("clause_id", "")):
        print(f"      {r.get('clause_id')}  {r.get('param_set')}  {r.get('method')}")
        if r.get("max_abs_z") is not None and r.get("bound") is not None:
            over = r["max_abs_z"] - r["bound"]
            print(f"        max|z| {r['max_abs_z']} against bound {r['bound']}, "
                  f"over by {over}")
        print(f"        pristine verdict {r.get('pristine_verdict')}, "
              f"mutant verdict {r.get('mutant_verdict')}")
    return {"defined": True, "n_attempts": len(validated), "by_state": by_state,
            "n_isolating": len(iso), "n_non_equivalent": len(noneq)}


def section_divergence() -> dict:
    """Whether the published producer source produces the published vectors.

    Both sides are pinned, so the comparison is mechanical. The vectors are
    measured; the source is only hashed. A producer whose bytes are identical at
    three consecutive pins, across a range in which the vectors it builds took
    two different shapes, produced at most one of them.
    """
    _rule("Source and data divergence")
    rows = _rows(RESULTS / "divergence.jsonl")
    if not rows:
        print(f"  divergence: {NA} (cupel divergence not yet run)")
        return {"defined": False}

    print(f"  {'release':12s} {'keys':>5s} {'length delta':>14s} "
          f"{'out-of-range':>13s} {'values':>10s}")
    for r in sorted(rows, key=lambda r: r["release"]):
        print(f"  {r['release']:12s} {r['n_invalid_keys']:5d} "
              f"{str(r['length_deltas']):>14s} "
              f"{str(r['out_of_range_counts']):>13s} "
              f"{str(r['out_of_range_values']):>10s}")

    sources = _rows(RESULTS / "divergence_sources.jsonl")
    by_path: dict[str, set] = {}
    for s in sources:
        by_path.setdefault(s["path"], set()).add(s["digest"])
    unchanged = sorted(p for p, d in by_path.items() if len(d) == 1)
    n_releases = len({s["release"] for s in sources})
    print()
    print(count(f"  producer sources byte-identical across {n_releases} pinned releases",
                len(unchanged)))
    for p in unchanged:
        print(f"      {p.split('/')[-1]}  {sorted(by_path[p])[0]}")

    # How near the corpus gets to a bound it never crosses. An empty column does
    # not distinguish vectors that were aimed at the bound and missed from
    # vectors that were never aimed at it, and the two are different findings.
    margins = _rows(RESULTS / "z_margins.jsonl")
    if margins:
        print()
        print("  Largest |z| in the cases labelled for a large z norm")
        print(f"  {'release':12s} {'param set':12s} {'peak |z|':>10s} {'bound':>8s} "
              f"{'closest':>8s} {'violating':>10s}")
        for r in sorted(margins, key=lambda r: (r["release"], r["param_set"])):
            print(f"  {r['release']:12s} {r['param_set']:12s} {r['max_abs_z_max']:10d} "
                  f"{r['bound']:8d} {r['closest_margin']:8d} {r['n_violating']:10d}")
        tight = min(r["closest_margin"] for r in margins)
        print(f"  closest any case comes to the bound, over all pins: {tight}")

    shapes = {(tuple(r["length_deltas"]), tuple(r["out_of_range_counts"])) for r in rows}
    print(count("  distinct shapes the invalid keys take across those releases",
                len(shapes)))
    diverges = bool(unchanged) and len(shapes) > 1
    if diverges:
        print("  DIVERGENCE: an unchanged producer cannot have built more than one shape.")
    else:
        print("  No divergence: source and data moved together, or neither moved.")
    return {"defined": True, "n_releases": len(rows), "n_shapes": len(shapes),
            "n_unchanged_sources": len(unchanged), "diverges": diverges}


def section_verdicts() -> dict:
    """The numerator: which clauses the vector set actually exercises.

    Per release. A clause killed at one pinned release and surviving at another
    is not 75 percent exercised; it is exercised at one and not at the other,
    and pooling them describes neither. Substrate is the axis the any-kill rule
    aggregates over, and release is not.
    """
    _rule("Exercised verdicts")
    rows = [r for r in _rows(RESULTS / "verdicts.jsonl") if r.get("release")]
    if not rows:
        print(f"  clauses with a verdict: {NA} (no runs yet)")
        print(f"  exercised:              {NA}")
        return {"defined": False}

    # Scan the whole directory rather than named files, so a new witness is
    # picked up by existing rather than by being remembered here.
    # A witness for a SURVIVING mutant has to separate the mutant from the
    # pristine build. Merely naming the clause is not enough, and neither is
    # the library rejecting the input: a rejection says the pristine build
    # refuses it, and says nothing about what the mutant would do. Counting
    # those credited the hint-weight bound with a witness it does not have and
    # put "2 of 3 survivors are witnessed" into a paper, where the whole point
    # of the sentence is to answer the equivalent-mutant objection.
    witnessed = set()
    for wf in sorted((REPO / "witness").glob("*.jsonl")):
        for w in _rows(wf):
            if not w.get("clause_id") or not w.get("isolates_clause", True):
                continue
            if (w.get("non_equivalent")
                    and w.get("pristine_verdict") and w.get("mutant_verdict")
                    and w["pristine_verdict"] != w["mutant_verdict"]):
                witnessed.add(w["clause_id"])

    # Split on direction before anything else. "SURVIVED" names opposite facts
    # in the two directions, and a clause can now carry a record in each: pooling
    # them would let a killed strengthening mutant turn a surviving clause's set
    # into {KILLED, SURVIVED} and drop a headline survivor out of the count.
    # This section reports the permissive direction, which is what "exercised"
    # has always meant here; the strict direction is reported below on its own
    # terms.
    # Every permissive class pools safely into one "exercised" answer, and the
    # reason is worth stating rather than rediscovering. A mutant that mis-states
    # a guard accepts a subset of what deleting the guard accepts, so any case
    # that kills the weaker mutant kills the stronger one too. The classes can
    # therefore never disagree in the direction that would matter.
    # Voided rows are evidence and not coverage. A release where a declared
    # sentinel survived is one where the harness did not demonstrably reach the
    # corpus, so its verdicts stay in the file for MUT-5 to count and are excluded
    # from every count below.
    rows = [r for r in rows if not r.get("voided")]
    permissive = [r for r in rows if r.get("direction", "permissive") == "permissive"]
    strict = [r for r in rows if r.get("direction") == "strict"]

    by_release: dict[str, dict[str, set]] = {}
    for r in permissive:
        v = r.get("exercised", {}).get("verdict", "UNKNOWN")
        by_release.setdefault(r["release"], {}).setdefault(r["clause_id"], set()).add(v)

    per_release = {}
    for release in sorted(by_release):
        per = by_release[release]
        killed = [c for c, vs in per.items() if "KILLED" in vs]
        survived = [c for c, vs in per.items() if vs <= {"SURVIVED"}]
        other = [c for c in per if c not in killed and c not in survived]
        print(f"\n  {release}")
        print("    " + Rate(len(killed), len(per), "exercised (killed in some substrate)").render())
        # A sentinel is chosen because we expect it to die, so it inflates every
        # rate it sits in. The paper quotes the sentinel-free rate beside the
        # raw one and both have to be regenerable, not arithmetic done by hand
        # against a printed table.
        sentinels = {r["clause_id"] for r in permissive
                     if r["release"] == release and r.get("is_sentinel")}
        real = {c: vs for c, vs in per.items() if c not in sentinels}
        print("    " + Rate(len([c for c, vs in real.items() if "KILLED" in vs]),
                            len(real), "exercised, excluding sentinels").render())
        for c in sorted(survived):
            mark = "witnessed" if c in witnessed else "no witness yet"
            print(f"      not exercised: {c}  ({mark})")
        if other:
            print("    " + count("inconclusive", len(other)))
        per_release[release] = {"n_clauses": len(per), "n_killed": len(killed),
                                "n_survived": len(survived), "n_other": len(other)}

    # Witness coverage is reported at the newest pinned release, not unioned
    # across releases. Unioning is the aggregation this section's docstring
    # forbids: a clause that survives at one release and dies at another is not
    # a survivor of the corpus, it is a survivor of that release.
    # The lineage rule, which README has stated as the intent since the first
    # release and nothing enforced. A clause counts as unexercised only if it
    # survives across substrates spanning at least two distinct code lineages;
    # mlkem-native and mldsa-native share one, so until a second existed every
    # survival rested on a single reading of the standard.
    lineage_of = {name: spec.get("lineage", "?")
                  for name, spec in _toml(DATA / "pins.toml").get("targets", {}).items()}
    # Keyed on the release as well as the clause. Pooling lineages across
    # releases would let a clause measured on the second lineage at an older pin
    # count as two-lineage at the newest one, where it may not have been measured
    # at all, and the whole point of the rule is what was measured where.
    by_clause_lineage: dict[tuple[str, str], set] = {}
    for r in rows:
        if r.get("direction", "permissive") != "permissive":
            continue
        by_clause_lineage.setdefault(
            (r["release"], r["clause_id"]), set()).add(
                lineage_of.get(r.get("target", ""), "?"))

    newest = max(by_release)
    surv_newest = {c for c, vs in by_release[newest].items() if vs <= {"SURVIVED"}}
    print()
    print("  " + Rate(len(surv_newest & witnessed), len(surv_newest),
                      f"surviving clauses at {newest} carrying a constructed witness").render())

    # Clauses and mutation records are different populations, and the manuscript
    # reported one under the other's name. A clause survives only if no mutant of
    # it is killed anywhere; a mutation record survives on its own account, and
    # both directions count. Review read three where the count was seven, and
    # both numbers were right about different things, so print both by name.
    surv_mutants = sorted({r["mutation_id"] for r in rows
                           if r["release"] == newest and not r.get("is_sentinel")
                           and r.get("exercised", {}).get("verdict") == "SURVIVED"})
    print("  " + count(f"distinct mutation records surviving at {newest}",
                       len(surv_mutants)))
    for m in surv_mutants:
        print(f"      {m}")

    two_lineage = {c for c in surv_newest
                   if len(by_clause_lineage.get((newest, c), set())) >= 2}
    print("  " + Rate(len(two_lineage), len(surv_newest),
                      "survivors measured across two distinct lineages").render())
    for c in sorted(surv_newest):
        lin = sorted(by_clause_lineage.get((newest, c), set()))
        mark = "two lineages" if len(lin) >= 2 else "SINGLE LINEAGE"
        print(f"      {c}  {mark}: {', '.join(lin)}")
    if len(two_lineage) < len(surv_newest):
        print("  A single-lineage survival is evidence about one reading of the")
        print("  standard. Read those accordingly.")

    # The second oracle direction, reported on its own terms and never folded
    # into the count above. A mutant in the strict direction leaves the check
    # present and makes it refuse more than the standard permits, so surviving
    # means no valid case sits near enough to that boundary to be refused, and
    # the suite cannot detect an implementation that is wrongly strict there.
    # Sentinels are excluded here for the same reason BND-1 excludes them. The
    # strict sentinel refuses every input by construction, so its death says the
    # harness reaches valid cases and says nothing whatever about whether a
    # boundary is reachable. Counted, it appeared in this table as a clause where
    # over-strictness IS detectable, which is the opposite of what its own record
    # says it licenses.
    str_release: dict[str, dict[str, set]] = {}
    for r in [x for x in strict if not x.get("is_sentinel")]:
        v = r.get("exercised", {}).get("verdict", "UNKNOWN")
        str_release.setdefault(r["release"], {}).setdefault(r["clause_id"], set()).add(v)
    n_over_strict = None
    if str_release:
        print()
        newest_s = max(str_release)
        per = str_release[newest_s]
        undetectable = sorted(c for c, vs in per.items() if vs <= {"SURVIVED"})
        print(f"  strict direction at {newest_s}")
        print("    " + Rate(len(undetectable), len(per),
                            "clauses where over-strictness is undetectable").render())
        for c in sorted(per):
            verdicts = str_release[newest_s][c]
            reading = ("no valid case near the boundary" if verdicts <= {"SURVIVED"}
                       else "a valid case would be refused")
            print(f"      {c}: {'/'.join(sorted(verdicts))}  ({reading})")
        n_over_strict = len(undetectable)

    return {"defined": True, "per_release": per_release, "newest": newest,
            "n_survivors": len(surv_newest),
            "n_surviving_mutants": len(surv_mutants),
            "n_witnessed": len(surv_newest & witnessed),
            "n_two_lineage": len(two_lineage),
            "n_over_strict_undetectable": n_over_strict,
            "lineages_by_clause": {f"{rel}/{c}": sorted(v)
                                   for (rel, c), v in by_clause_lineage.items()}}


def section_misattribution() -> dict:
    """Negative vectors that cannot fail for the reason their label claims."""
    _rule("Label misattribution")
    rows = _rows(RESULTS / "misattribution.jsonl")
    if not rows:
        print(f"  negative cases checked: {NA} (violation matrix not yet built)")
        print(f"  misattributed:          {NA}")
        return {"defined": False}
    # Per release, never pooled. These releases are consecutive states across a
    # corrective commit, so a pooled rate averages a pre-fix corpus with a
    # post-fix one and describes neither.
    scored = [r for r in rows if r.get("status") in ("attributed", "misattributed")]
    if not scored:
        print(f"  scored negative cases: {NA} (no label had an evaluable predicate)")
        skipped = len(rows)
        print(count("  not scored (no predicate or unmapped label)", skipped))
        return {"defined": False, "n_scored": 0}

    by_release: dict[str, list[dict]] = {}
    for r in scored:
        by_release.setdefault(r.get("release", "?"), []).append(r)

    per_release = {}
    for release in sorted(by_release):
        rs = by_release[release]
        bad = [r for r in rs if r.get("misattributed")]
        print(Rate(len(bad), len(rs), f"  {release}").render())
        by_reason: dict[str, int] = {}
        for r in bad:
            by_reason[r["reason"]] = by_reason.get(r["reason"], 0) + 1
        for reason in sorted(by_reason):
            n_total = sum(1 for r in rs if r["reason"] == reason)
            print(Rate(by_reason[reason], n_total, f"      {reason}").render())
        per_release[release] = {"n_scored": len(rs), "n_misattributed": len(bad)}

    n_skipped = len(rows) - len(scored)
    print(count("  not scored (no predicate or unmapped label)", n_skipped))
    return {
        "defined": True,
        "n_scored": len(scored),
        "n_skipped": n_skipped,
        "per_release": per_release,
    }


def section_controls() -> dict:
    """The tool's own oracle checks. A red control blocks the headline."""
    _rule("Controls")
    rows = _rows(RESULTS / "controls.jsonl")
    if not rows:
        print(f"  controls run: {NA} (selftest not yet run)")
        return {"defined": False, "all_green": False, "n_failed": 0}
    # A skipped control is not a failed one. selfcheck already draws that line
    # and writes skipped=true; reading only `passed` collapsed the two, so a
    # checkout without vendored trees, where MUT-1 correctly skips, made regen
    # exit 4 as though a control had gone red.
    skipped = [r for r in rows if r.get("skipped")]
    failed = [r for r in rows if not r.get("passed") and not r.get("skipped")]
    for r in sorted(rows, key=lambda r: r.get("control_id", "")):
        status = "skip" if r.get("skipped") else ("pass" if r.get("passed") else "FAIL")
        print(f"  {r.get('control_id', '?'):10s} {status:5s} {r.get('note', '')}")
    print()
    print(Rate(len(rows) - len(failed) - len(skipped), len(rows) - len(skipped),
               "  controls passing").render())
    if skipped:
        print(count("  skipped, their input is not present", len(skipped)))
    return {"defined": True, "all_green": not failed, "n_failed": len(failed),
            "n_skipped": len(skipped), "n_total": len(rows)}


# ----------------------------------------------------------------------------
# headline
# ----------------------------------------------------------------------------

def headline(state: dict) -> int:
    """Print the paper's headline sentence, or refuse and say why."""
    _rule("Headline")
    blockers = []
    if not state["controls"].get("all_green"):
        blockers.append("controls are not all green (bin/selfcheck.py)")
    # The gate reads the CANDIDATE derivation, not the tag-based one. D1 was
    # shown to select the wrong set, so gating on it would let a headline
    # through on the strength of a derivation known to be invalid.
    cand = state.get("candidates", {})
    if not cand.get("defined"):
        blockers.append("no clause candidate set has been derived")
    elif not cand.get("reconciled"):
        blockers.append(
            f"{cand.get('n_undecided')} clause candidate(s) await a recorded decision")
    if not state.get("clauses", {}).get("defined"):
        blockers.append("no provenance derivation has been run")
    if not state["verdicts"].get("defined"):
        blockers.append("no exercised verdicts exist")

    if blockers:
        print("  REFUSED. The headline is not yet a number.")
        for b in blockers:
            print(f"    - {b}")
        return 3

    cand, v = state["candidates"], state["verdicts"]
    pins = state["pins"]["pins"]

    # Both operands must be CLAUSE IDS. The candidate set counts Cryptol
    # DEFINITIONS (encapsulationKeyCheck, Verify, HintBitUnpack), while verdicts
    # count clause ids (fips203.s7.2.ek-modulus). Subtracting one from the other
    # produced a difference that counted nothing, and it was printed in the
    # headline. The bridge is the same declared mapping the reconciliation uses.
    from cupel.clauses import reconcile as _rec

    # `.get(name, [])` drops a definition with no declared mapping without a
    # word, which is the same population defect as before in the other
    # direction: the union would be credited to all 26 while 7 produce it.
    in_scope_clauses, unmapped = set(), []
    for c in _rows(DATA / "clauses" / "generated" / "candidates.jsonl"):
        if c.get("proposed_surface") != "api_boundary_checkable":
            continue
        mapped = _rec.SPEC_TO_CLAUSE.get(c["name"].split("::")[-1])
        if mapped is None:
            unmapped.append(c["name"])
            continue
        in_scope_clauses.update(mapped)
    measured_ids = {r["clause_id"] for r in _rows(RESULTS / "verdicts.jsonl")
                    if r.get("release")}
    unmeasured = sorted(in_scope_clauses - measured_ids)
    orphans = sorted(measured_ids - in_scope_clauses)

    print(
        f"  The {cand['n_in_scope']} boundary-checkable definitions derived from\n"
        f"  cryptol-specs @{pins.get('cryptol_specs', '?')[:12]} "
        f"({cand['n_in_scope']} of {cand['n_candidates']} at the module surface;\n"
        f"  {cand['n_untagged_in_scope']} carry no citation, so a tag-based derivation cannot\n"
        f"  see them), {cand['n_in_scope'] - len(unmapped)} carry a recorded clause\n"
        f"  mapping and together state {len(in_scope_clauses)} distinct normative clauses.\n"
        f"  {len(measured_ids & in_scope_clauses)} of those have been put to a mutation and\n"
        f"  have a verdict. The remaining {len(unmeasured)} are UNMEASURED: neither\n"
        f"  exercised nor unexercised, and not foldable into either count."
    )
    for c in unmeasured:
        print(f"      unmeasured: {c}")
    if unmapped:
        print(f"  WARNING: {len(unmapped)} of {cand['n_in_scope']} in-scope definitions have no\n"
              f"  recorded clause mapping, so {len(in_scope_clauses)} and the unmeasured count\n"
              f"  below are LOWER BOUNDS: {sorted(unmapped)}")
    if orphans:
        print(f"  WARNING: {len(orphans)} measured clause(s) are not reachable from the "
              f"candidate set: {orphans}")
    # A single ACVP-Server commit is what this printed before the series existed,
    # and pins.toml has held a list of releases ever since, so `.get` missed and
    # the headline said "@?" in a line whose whole job is to say what was
    # measured against what. Name the span instead: it is what the rows below
    # are, and it cannot silently degrade to a punctuation mark.
    rels = sorted(v["per_release"])
    span = f"{rels[0]} to {rels[-1]}" if rels else "?"
    print(f"  Against ACVP-Server, {len(rels)} release(s) from {span}, "
          f"over those measured:")
    for release, per in sorted(v["per_release"].items()):
        print(f"    {release}: " + Rate(per["n_killed"], per["n_clauses"],
                                        "exercised of those measured").render())
    print(f"  {v['n_witnessed']} of {v['n_survivors']} survivors carry a constructed witness.")
    print(f"  FIPS 205 denominator: {NA} (no specification-derived clause source).")
    return 0


def section_boundaries() -> dict:
    """Where the valid cases sit relative to each boundary a strict mutant moves.

    A strengthening mutant survives when no valid case sits near the boundary it
    tightens, so this is the census that predicts those verdicts. It is reported
    here because review asked the sharper question behind the zero-hint result:
    not whether one release happened to carry an empty hint polynomial, but
    whether anything in the generator ever puts one where a verifier would see
    it.

    The split that answers it is between the two populations. A signature
    generation case is scored against the signer's output and never reaches a
    verifier, so an empty hint polynomial there cannot kill a verifier mutant. A
    verification case can. The corpus produces empty hint polynomials at a low
    but non-zero rate in the generation directories at almost every release, and
    the verification directories hold twelve valid cases per parameter set at
    every release in the series. Nothing places a case at the boundary; the
    verification set is a small sample of the same distribution, and it catches
    the case when it happens to.
    """
    _rule("Boundary census")
    rows = _rows(RESULTS / "boundary_margins.jsonl")
    if not rows:
        print(f"  boundary margins: {NA} (census not yet run)")
        return {"defined": False}

    hint = [r for r in rows if r["clause_id"] == "fips204.alg21.hint-decode"]
    if not hint:
        print(f"  zero-hint census: {NA}")
        return {"defined": False}

    per_release = {}
    for release in sorted({r["release"] for r in hint}):
        rs = [r for r in hint if r["release"] == release]
        gen = [r for r in rs if not r.get("tests_a_verifier")]
        ver = [r for r in rs if r.get("tests_a_verifier")]
        n_gen = sum(r["n_valid_cases"] for r in gen)
        k_gen = sum(r["n_at_boundary"] for r in gen)
        n_ver = sum(r["n_valid_cases"] for r in ver)
        k_ver = sum(r["n_at_boundary"] for r in ver)
        # The probability that a verification set of this size, drawn from the
        # rate the generation set exhibits, contains at least one empty hint
        # polynomial. Binomial, which assumes independence between cases; the
        # generator draws each case from its own signing run, so that is the
        # right first approximation and it is stated rather than hidden.
        p_at_least_one = NA
        if n_gen and n_ver:
            rate = k_gen / n_gen
            p_at_least_one = f"{1 - (1 - rate) ** n_ver:.3f}"
        print(f"\n  {release}")
        print("    " + Rate(k_gen, n_gen,
                            "generation cases with an empty hint polynomial").render())
        print("    " + Rate(k_ver, n_ver,
                            "verification cases with one, which is what a verifier sees").render())
        print(f"    P(at least one in {n_ver} verification cases at the "
              f"generation rate): {p_at_least_one}")
        per_release[release] = {"n_gen": n_gen, "k_gen": k_gen,
                                "n_ver": n_ver, "k_ver": k_ver}

    caught = sorted(r for r, v in per_release.items() if v["k_ver"])
    print()
    print("  " + Rate(len(caught), len(per_release),
                      "releases whose verification set carries one").render())
    for r in caught:
        print(f"      {r}")
    print("  Nothing in the generator places a valid case at this boundary. The")
    print("  verification set is a small sample of the same distribution, so")
    print("  whether the case is present is a matter of how the sample fell.")
    return {"defined": True, "per_release": per_release, "n_caught": len(caught)}


def section_differential() -> dict:
    """The same mutant against two corpora, which is the paper's lead.

    Every other section here reports what the published ACVP vectors reach. This
    one reports the difference between that and a set built outside the
    validation programme, on the same substrate, in the same run. A mutant that
    survives the first and dies against the second is one the programme's vectors
    cannot detect and somebody else's can, and the kill closes the
    equivalent-mutant objection for it at the same time.
    """
    _rule("Differential: published vectors against community vectors")
    rows = _rows(RESULTS / "differential.jsonl")
    if not rows:
        print(f"  differential: {NA} (not yet run)")
        return {"defined": False}

    # The ACVP side, from the same file every other section reads, so the two
    # columns cannot drift apart.
    acvp: dict[str, list] = {}
    for r in _rows(RESULTS / "verdicts.jsonl"):
        if r.get("voided"):
            continue
        acvp.setdefault(r["mutation_id"], []).append(
            r.get("exercised", {}).get("verdict"))

    undetectable = []
    print(f"  {'mutation':46s} {'ACVP':>10s} {'community':>12s} {'killers':>8s}")
    for mid in sorted({r["mutation_id"] for r in rows}):
        rs = [r for r in rows if r["mutation_id"] == mid]
        a = acvp.get(mid, [])
        astr = (f"{a.count('KILLED')}K/{a.count('SURVIVED')}S" if a else "n/a")
        verdicts = {r["verdict"] for r in rs}
        killers = sum(r["n_killing"] for r in rs)
        short = mid.split(":", 1)[1] if ":" in mid else mid
        print(f"  {short:46s} {astr:>10s} {'/'.join(sorted(verdicts)):>12s} "
              f"{killers:>8d}")
        if a and "KILLED" not in a and verdicts == {"KILLED"}:
            undetectable.append(mid)

    print()
    print("  " + Rate(len(undetectable), len({r["mutation_id"] for r in rows}),
                      "mutants the published vectors never detect and the "
                      "community vectors do").render())
    for m in undetectable:
        rs = [r for r in rows if r["mutation_id"] == m]
        cases = [c for r in rs for c in r["killing_cases"]]
        print(f"      {m}")
        print(f"        killed by {len(cases)} case(s), for example "
              f"tcId {cases[0]['tc_id']}: {cases[0]['comment'][:56]}")
    malformed = [r for r in rows if r["verdict"] == "MALFORMED_MUTANT"]
    if malformed:
        print("  " + count("MALFORMED, and excluded from every count above",
                           len(malformed)))
    return {"defined": True, "n_rows": len(rows),
            "n_undetectable": len(undetectable),
            "undetectable": undetectable}


SECTIONS = {
    "pins": section_pins,
    "corpus": section_corpus,
    "reasons": section_reasons,
    "disposition": section_disposition,
    "candidates": section_candidates,
    "reconciliation": section_reconciliation,
    "clauses": section_clauses,
    "columns": section_columns,
    "mechanisms": section_mechanisms,
    "boundaries": section_boundaries,
    "differential": section_differential,
    "witness": section_witness,
    "divergence": section_divergence,
    "verdicts": section_verdicts,
    "misattribution": section_misattribution,
    "controls": section_controls,
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--section", choices=sorted(SECTIONS), help="print one section only")
    ap.add_argument("--json", action="store_true", help="emit machine-readable state")
    ap.add_argument("--headline", action="store_true", help="print the headline sentence, or refuse")
    args = ap.parse_args()

    names = [args.section] if args.section else list(SECTIONS)
    state = {}
    if args.json:
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            for name in names:
                state[name] = SECTIONS[name]()
        print(json.dumps(state, indent=2, sort_keys=True))
        return 0

    print(f"cupel regen: every number below is computed from data/ and results/ in {REPO}")
    for name in names:
        state[name] = SECTIONS[name]()

    if args.headline:
        for name in SECTIONS:
            if name not in state:
                import io, contextlib
                with contextlib.redirect_stdout(io.StringIO()):
                    state[name] = SECTIONS[name]()
        return headline(state)

    if state.get("controls", {}).get("n_failed"):
        print(f"\ncupel regen: {state['controls']['n_failed']} control(s) failed.", file=sys.stderr)
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
