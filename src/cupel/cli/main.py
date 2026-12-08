"""cupel command line.

Exit codes are contractual:
    0  success
    1  internal error
    2  a pin or lock hash did not verify
    3  an unadjudicated derivation disagreement, or an unmet precondition
    4  a control failed
    5  offline cache miss
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

from ..util import jsonl
from ..util.na import Rate, count
from ..vectors import census as censusmod
from ..vectors import fetch as fetchmod
from ..vectors import lock as lockmod
from ..vectors import pins as pinsmod

RESULTS = pinsmod.REPO / "results"


def _release_ids(args) -> list[str]:
    if args.release == "all":
        return [r.id for r in pinsmod.releases()]
    if args.release:
        return [pinsmod.release(args.release).id]
    return [pinsmod.latest_release().id]


def _series_release_ids(args) -> list[str]:
    """Releases for a command that REPLACES a whole-series file.

    These commands write the file entire, so defaulting them to the newest pin
    means a bare invocation silently rewrites an eleven-release file with one
    release's rows. Artifact evaluation found exactly that: the README recipe
    runs `clauses disposition` with no `--release`, and it truncated
    derivation_d3.jsonl, disposition_bounds.jsonl and reconciliation.jsonl to the
    newest pin without a word. Nothing failed, the numbers changed, and a
    reviewer following the documented recipe got a different artifact from ours.

    So the default here is the whole series, and `--release` narrows it. A
    narrowed run still replaces the file, which is what the caller asked for; the
    SER-2 control then fails, naming the file and the missing releases, so a
    partial file cannot pass for a complete one.
    """
    if args.release:
        return _release_ids(args)
    return [r.id for r in pinsmod.releases()]


def _only_release(args, command: str) -> str:
    """Resolve a single pin for commands that measure one.

    These two commands take one release. They used to accept `--release all`
    from the shared argument and silently keep the first pin, which made
    witness/PROVENANCE.toml name a regenerating command that did not reproduce
    its own file: run with `all` it rewrote 90 of 147 rows and then failed a
    control. Refusing is better than quietly measuring something else.
    """
    ids = _release_ids(args)
    if len(ids) > 1:
        print(f"cupel {command}: takes one release, and 'all' resolves to "
              f"{len(ids)}. Name one of: {', '.join(ids)}", file=sys.stderr)
        raise SystemExit(2)
    return ids[0]


def cmd_vectors_fetch(args) -> int:
    entries = lockmod.load()
    before = len(entries)
    n_files = n_absent = 0
    for release_id in _release_ids(args):
        rel = pinsmod.release(release_id)
        print(f"release {rel.id} @ {rel.commit[:12]}  {rel.subject}")
        paths = [
            pinsmod.vector_path(vd.dir, fn)
            for vd in pinsmod.vector_dirs()
            for fn in (args.files or [pinsmod.REASON_FILE])
        ]
        if args.disposition:
            paths += pinsmod.disposition_files()
        for path in paths:
            data = lockmod.ensure_optional(release_id, path, entries)
            if data is None:
                # Upstream does not have this path at this release. Printed and
                # counted, because a series over two years contains real
                # absences and a silent skip would leave a reader unable to tell
                # a directory that did not exist from one nobody fetched.
                n_absent += 1
                print(f"  {'absent':>10s}  {path}")
                continue
            n_files += 1
            print(f"  {len(data):>10d}  {path}")
    lockmod.save(entries)
    print(f"\nfetched {n_files} file(s), {n_absent} absent upstream; lock holds "
          f"{len(entries)} entr(ies) ({len(entries) - before} new)")
    return 0


def cmd_vectors_verify(args) -> int:
    """Re-verify every locked blob against its recorded hash."""
    entries = lockmod.load()
    if not entries:
        print("lock is empty; nothing to verify")
        return 0
    ok, missing, bad = 0, [], []
    for (release_id, path), e in sorted(entries.items()):
        blob = fetchmod.cached(e.digest)
        if blob is None:
            missing.append((release_id, path))
        elif len(blob) != e.n_bytes:
            bad.append((release_id, path))
        else:
            ok += 1
    print(Rate(ok, len(entries), "locked blobs verified from cache").render())
    for release_id, path in missing:
        print(f"  not cached: {release_id} {path}")
    for release_id, path in bad:
        print(f"  SIZE MISMATCH: {release_id} {path}")
    return 2 if bad else 0


def cmd_vectors_census(args) -> int:
    entries = lockmod.load()
    all_census, all_hist = [], []
    for release_id in _series_release_ids(args):
        censuses, histogram = censusmod.run(release_id, entries)
        all_census += [c.as_record() for c in censuses]
        all_hist += histogram

        print(f"\nrelease {release_id}")
        print(f"  {'directory':38s} {'groups':>7s} {'cases':>7s} {'negative':>9s} {'reasons':>8s}")
        for c in censuses:
            print(f"  {c.dir:38s} {c.n_groups:>7d} {c.n_cases:>7d} "
                  f"{c.n_negative:>9d} {len(c.reasons):>8d}")
        total_cases = sum(c.n_cases for c in censuses)
        total_neg = sum(c.n_negative for c in censuses)
        print("  " + Rate(total_neg, total_cases, "negative case share").render())

        unknown = sorted({u for c in censuses for u in c.unknown_labels})
        if unknown:
            print(f"  unrecognised labels ({len(unknown)}): {unknown}")

    lockmod.save(entries)
    RESULTS.mkdir(parents=True, exist_ok=True)
    n1 = jsonl.write(RESULTS / "census.jsonl", all_census)
    n2 = jsonl.write(RESULTS / "reason_histogram.jsonl", all_hist)
    print(f"\nwrote results/census.jsonl ({n1} rows), results/reason_histogram.jsonl ({n2} rows)")
    return 0


def cmd_mechanics(args) -> int:
    """Where each disposition's perturbation actually lands, resolved from source."""
    from ..analysis import mechanics as mech

    mechs = [m for m in mech.load() if m.algorithm == "ML-DSA"]
    rows = []
    print("Resolving each BitString index against the FIPS 204 signature layout.\n")
    print("  BitString.Bits is documented \"In LSb\" and is built by reversing the byte")
    print("  order, so Bits[i] addresses byte (n - 1 - i div 8) from the END.\n")
    print(f"  {'disposition':16s} {'param set':12s} {'bit':>7s} {'byte':>6s} "
          f"{'region':8s} {'slot':>5s}  {'reaches its claimed clause?'}")
    for m in mechs:
        for land in mech.land_mldsa(m):
            verdict = "yes" if land.reaches_claim else "NO"
            slot = "" if land.lsb_slot is None else str(land.lsb_slot)
            print(f"  {m.disposition:16s} {land.param_set:12s} {land.bit_index:>7d} "
                  f"{land.lsb_offset:>6d} {land.lsb_region:8s} {slot:>5s}  {verdict}")
            rows.append(land.as_record())
        print()

    missed = [r for r in rows if not r["reaches_claimed_region"]]
    print("  " + Rate(len(missed), len(rows), "landings that miss the region their label names").render())
    for r in missed:
        print(f"    {r['mechanism_id']} {r['param_set']}: claims {r['claims_clause']}, "
              f"lands in {r['region']} slot {r['slot_within_region']}")
        print(f"      under the MSB reading this module first assumed it would have been "
              f"{r['msb_would_be_region']}, which is how the error arose")

    RESULTS.mkdir(parents=True, exist_ok=True)
    jsonl.write(RESULTS / "mechanism_landings.jsonl", rows)
    print(f"\nwrote results/mechanism_landings.jsonl ({len(rows)} rows)")
    return 0


def cmd_clauses_disposition(args) -> int:
    """Derivation D3: parse the generator's disposition enums."""
    from ..clauses import derive_disposition as d3

    entries = lockmod.load()
    # Looped over releases, where it used to take one. The enums were treated as
    # release-invariant and that is false: MLKEMEncapsulationKeyDisposition.cs
    # and MLKEMDecapsulationKeyDisposition.cs do not exist at v1.1.0.38 at all,
    # so the vocabulary of negative cases the generator can emit for the ML-KEM
    # key checks was added partway through the series. An enum absent at a
    # release is a harder bound than an enum with no negative members, and
    # collapsing the two would hide the growth entirely.
    all_members, all_bounds = [], []
    for release_id in _series_release_ids(args):
        members, absent = [], []
        for path in pinsmod.disposition_files():
            raw = lockmod.ensure_optional(release_id, path, entries)
            if raw is None:
                absent.append(path.split("/")[-1])
                continue
            members += d3.parse(raw.decode("utf-8-sig"), path.split("/")[-1],
                                release_id)
        bounds = d3.bounds(members)
        all_members += members
        all_bounds += bounds
        _report_disposition(release_id, members, bounds, absent)

    out = pinsmod.REPO / "data" / "clauses" / "generated" / "derivation_d3.jsonl"
    jsonl.write(out, [m.as_record() for m in all_members])
    jsonl.write(RESULTS / "disposition_bounds.jsonl", [b.as_record() for b in all_bounds])
    print(f"\nwrote {out.relative_to(pinsmod.REPO)} ({len(all_members)} rows), "
          f"results/disposition_bounds.jsonl ({len(all_bounds)} rows)")
    return 0


def _report_disposition(release_id, members, bounds, absent) -> None:
    """Print one release's enum bound, naming the enums upstream did not have."""
    print(f"\nrelease {release_id}")
    if absent:
        print(f"  {len(absent)} enum(s) do not exist at this release: "
              f"{', '.join(sorted(absent))}")
        print("  A negative case kind has no enum member to select it here, which "
              "is a\n  harder bound than an enum whose members are all positive.")
    print(f"  {'enum':38s} {'algorithm':10s} {'function':24s} {'members':>8s} {'negative':>9s}")
    for b in bounds:
        print(f"  {b.enum:38s} {b.algorithm:10s} {b.function:24s} "
              f"{b.n_members:>8d} {b.n_negative:>9d}")
    planned = [m for m in members if m.planned_but_absent]
    print("  " + Rate(len(planned), len(members),
                      "enum members named but not implemented").render())
    for m in planned:
        print(f"    {m.enum}::{m.name}  {m.note}")


def cmd_clauses_mandate(args) -> int:
    """Derivation D4: the taxonomy the ACVP algorithm specification mandates.

    D3 reads one implementation's enums. This reads the documents that require
    them, which is what lets the bound be a statement about the programme rather
    than about a repository. Review found this step asserted in prose and
    measured nowhere, which in a project whose rule is that a number does not
    exist until a script regenerates it was the wrong place to have a gap.
    """
    import hashlib
    import urllib.request

    from ..clauses import derive_mandate as d4

    pins = pinsmod.load()
    spec = pins["acvp_server"].get("algorithm_specs")
    if not spec:
        print("cupel: no algorithm_specs pinned", file=sys.stderr)
        return 1
    # The documents are kept in data/specs/: the site serves only its newest
    # revision, so the bytes this derivation read cannot be fetched again.
    # A file that is missing is fetched, and either way it must match its pin.
    store = pinsmod.REPO / "data" / "specs"
    store.mkdir(parents=True, exist_ok=True)
    pinned = spec.get("sha256", {})

    rows = []
    for name in spec["files"]:
        local = store / name
        if not local.exists():
            url = f"{spec['base']}/{name}"
            print(f"  fetching {url}")
            with urllib.request.urlopen(url, timeout=60) as r:
                local.write_bytes(r.read())
        if name in pinned:
            got = hashlib.sha256(local.read_bytes()).hexdigest()
            if got != pinned[name]:
                print(f"cupel: {local.relative_to(pinsmod.REPO)} has sha256 {got}, "
                      f"pinned {pinned[name]}", file=sys.stderr)
                return 2
        raw = local.read_text(encoding="utf-8", errors="replace")
        rows += d4.parse(raw, name)

    if not rows:
        print("cupel: extracted no mandated modifications; the document shape "
              "may have changed", file=sys.stderr)
        return 3

    by_fn = d4.negative_by_function(rows)
    print(f"  {'function':26s} {'negative modifications mandated':>32s}")
    for fn, labels in by_fn.items():
        print(f"  {fn:26s} {len(labels):>32d}")
        for l in labels:
            print(f"      {l}")
    digests = sorted({r.digest for r in rows})
    print()
    print(count("  documents parsed", len(spec["files"])))
    for d in digests:
        print(f"      {d}")

    out = pinsmod.REPO / "data" / "clauses" / "generated" / "derivation_d4.jsonl"
    jsonl.write(out, [r.as_record() for r in rows])
    print(f"\nwrote {out.relative_to(pinsmod.REPO)} ({len(rows)} rows)")
    return 0


def cmd_clauses_spec(args) -> int:
    """Derivation D1: the tag-based extraction, retained as provenance.

    D1 was retracted as a clause set, because tag presence turned out not to
    track boundary-checkability. It is still a hard precondition on the
    headline, and its output file was committed once and written by nothing:
    the module existed, exposed extract() and classify(), and was wired to no
    command. So the artifact gated its headline on a file it could not
    reproduce, which is the project's own rule broken at a gate. Found by
    artifact evaluation.
    """
    from ..clauses import derive_spec as d1

    entries = lockmod.load()
    pins = pinsmod.load()
    cs = pins["cryptol_specs"]
    repairs = d1.load_repairs()
    clauses = []
    for spec in cs.get("files", []):
        src = lockmod.ensure_source("cryptol-specs", cs["repo"], cs["commit"],
                                    spec["path"], entries).decode("utf-8")
        found, _stats = d1.extract(src, spec["path"], spec["doc"], repairs)
        clauses += found
    lockmod.save(entries)

    decided = d1.classify(clauses, d1.load_scope_rules())
    print(f"cryptol-specs @ {cs['commit'][:12]}")
    print(Rate(len(clauses), len(clauses), "docstrings carrying a FIPS citation").render())
    by_doc: dict = {}
    for c in clauses:
        by_doc[c.doc] = by_doc.get(c.doc, 0) + 1
    for doc in sorted(by_doc):
        print(count(f"    {doc}", by_doc[doc]))
    for rule in sorted(decided):
        print(count(f"  {rule}", decided[rule]))

    out = pinsmod.REPO / "data" / "clauses" / "generated" / "clauses.jsonl"
    jsonl.write(out, [c.as_record() for c in clauses])
    print(f"\nwrote {out.relative_to(pinsmod.REPO)} ({len(clauses)} rows)")
    return 0


def cmd_clauses_defs(args) -> int:
    """Derivation D1b: candidates from definitions rather than from tags."""
    from ..clauses import derive_defs as d1b

    entries = lockmod.load()
    pins = pinsmod.load()
    cs = pins["cryptol_specs"]
    alld = []
    print(f"cryptol-specs @ {cs['commit'][:12]}\n")
    for f in cs["files"]:
        src = lockmod.ensure_source("cryptol-specs", cs["repo"], cs["commit"],
                                    f["path"], entries).decode()
        ds = d1b.extract(src, f["path"])
        d1b.propose(ds)
        alld += ds
        print(f"  {f['path'].split('/')[-1]:22s} {f['doc']}  {len(ds):>3d} definitions")
    lockmod.save(entries)

    adj = list(jsonl.read(pinsmod.REPO / d1b.ADJUDICATIONS))
    n_adj = d1b.apply_adjudications(alld, adj)
    if n_adj:
        print(f"\n  applied {n_adj} recorded adjudication(s)")

    inb = [d for d in alld if d.proposed_surface == "api_boundary_checkable"]
    untagged = [d for d in inb if not d.tagged]
    undecided = [d for d in alld if d.proposed_surface is None]
    print()
    print("  " + Rate(len(inb), len(alld), "proposed boundary-checkable").render())
    print("  " + Rate(len(untagged), len(inb), "of those, carrying NO citation").render())
    print(f"  needing a recorded decision: {len(undecided)}")
    print()
    print("  Clauses a tag-based derivation cannot see:")
    for d in sorted(untagged, key=lambda d: d.name):
        print(f"    {d.name:34s} {d.proposed_why}")
    if undecided:
        print()
        print("  Undecided, proposed by name shape alone:")
        for d in undecided:
            print(f"    {d.name:34s} {d.proposed_why}")

    out = pinsmod.REPO / "data" / "clauses" / "generated" / "candidates.jsonl"
    jsonl.write(out, [d.as_record() for d in alld])
    print(f"\nwrote {out.relative_to(pinsmod.REPO)} ({len(alld)} rows)")
    return 0


def cmd_witness(args) -> int:
    """Construct a witness for every clause that can have one, per parameter set.

    Generalised across parameter sets deliberately. A witness that exists only
    for ML-DSA-44 is evidence about ML-DSA-44, and a partial vector set is a
    worse contribution upstream than none at all.
    """
    import json

    from ..analysis import witness as wit

    entries = lockmod.load()
    release_id = _only_release(args, "witness")

    # One valid source case per (directory, function, parameter set), so a
    # keyGen case cannot shadow the sigVer case that carries a signature.
    sources = {}
    for vd in pinsmod.vector_dirs():
        if vd.algorithm not in wit.BATTERIES:
            continue
        raw = lockmod.ensure_optional(
            release_id, pinsmod.vector_path(vd.dir, pinsmod.REASON_FILE), entries)
        if raw is None:
            continue
        doc = json.loads(raw)
        for group in doc.get("testGroups", []):
            for test in group.get("tests", []):
                reason = test.get("reason") or ""
                if reason and not reason.startswith("valid"):
                    continue
                key = (vd.algorithm, vd.dir, group.get("function", ""),
                       group.get("parameterSet", ""))
                sources.setdefault(key, (test, group, vd.dir, test.get("tcId")))
    lockmod.save(entries)

    ALGO = {"fips203": "ML-KEM", "fips204": "ML-DSA", "fips205": "SLH-DSA"}
    built = []
    for clause, (field_name, _, _) in wit.DIRECT.items():
        algo = ALGO[clause.split(".")[0]]
        for (a, d, fn, ps), (t, g, dd, tc) in sorted(sources.items()):
            if a != algo or not t.get(field_name):
                continue
            w = wit.construct_direct(clause, t, g, a, f"{dd} tcId {tc}")
            if w:
                built.append(w)
    for (a, d, fn, ps), (t, g, dd, tc) in sorted(sources.items()):
        if a == "ML-DSA" and t.get("signature"):
            w = wit.construct_hint_weight(t, g, f"{dd} tcId {tc}")
            if w:
                built.append(w)
        if a == "ML-KEM" and t.get("dk"):
            w = wit.construct_dk_embedded_modulus(t, g, f"{dd} tcId {tc}")
            if w:
                built.append(w)

    by_clause = {}
    for w in built:
        by_clause.setdefault(w.clause_id, []).append(w)
    print(f"  {'clause':38s} {'param sets':>10s} {'isolating':>10s}")
    for clause, ws in sorted(by_clause.items()):
        iso = sum(1 for w in ws if w.isolates)
        print(f"  {clause:38s} {len({w.param_set for w in ws}):>10d} {iso:>4d}/{len(ws):<5d}")
    print()
    print("  " + Rate(sum(1 for w in built if w.isolates), len(built),
                      "witnesses isolating exactly their clause").render())
    out = wit.witness_path("direct.jsonl")
    jsonl.write(out, [w.as_record() for w in built])
    print(f"wrote {out.relative_to(pinsmod.REPO)} ({len(built)} rows)")
    return 0


def cmd_clauses_sites(args) -> int:
    """Derivation D2: where each target actually rejects an input."""
    from pathlib import Path

    from ..clauses import derive_sites as d2

    sites = []
    for target, subdir in (("mlkem-native", "mlkem/src"), ("mldsa-native", "mldsa/src")):
        root = pinsmod.REPO / "vendor" / target
        found = d2.scan_target(root, target, subdir)
        sites += found
        print(f"  {target:16s} {len(found):>3d} rejection sites in "
              f"{len({s.path for s in found})} file(s)")
    if not sites:
        print("cupel: no vendored target trees present", file=sys.stderr)
        return 1
    print()
    print(f"  {'function':34s} {'target':14s} {'n':>3s}")
    for fn, ss in sorted(d2.by_function(sites).items(), key=lambda kv: (kv[1][0].target, -len(kv[1]))):
        print(f"  {fn:34s} {ss[0].target:14s} {len(ss):>3d}")
    out = pinsmod.REPO / "data" / "clauses" / "generated" / "derivation_d2.jsonl"
    jsonl.write(out, [s.as_record() for s in sites])
    print(f"\nwrote {out.relative_to(pinsmod.REPO)} ({len(sites)} rows)")
    return 0


def cmd_clauses_reconcile(args) -> int:
    """Set the three derivations against each other. KT3, mechanised."""
    from ..clauses import reconcile as rec

    gen = pinsmod.REPO / "data" / "clauses" / "generated"
    cells = rec.build(list(jsonl.read(gen / "candidates.jsonl")),
                      list(jsonl.read(gen / "derivation_d2.jsonl")),
                      list(jsonl.read(gen / "derivation_d3.jsonl")))
    if not cells:
        print("cupel: run `clauses defs`, `clauses sites` and `clauses disposition` first",
              file=sys.stderr)
        return 3
    for c in cells:
        print(f"  {c.clause:40s} {c.code}")
    agree = [c for c in cells if not c.needs_decision]
    print()
    print("  " + Rate(len(agree), len(cells), "cells where all three agree").render())
    # D2 reads C only, and the cell legend says a clause absent from D2 is one
    # this implementation does not check. That reading stopped being safe when a
    # Python lineage was wired: the clause may be absent because the extractor
    # cannot see the language. Saying so here rather than in a file nobody opens,
    # because a silently degraded reconciliation is the failure mode.
    print("  D2 is extracted from C sources only (derive_sites.py globs *.c), so")
    print("  a clause absent from D2 means 'not found in a C target', which is not")
    print("  the same as 'not checked'. See data/clauses/overlay/derivation_limits.toml,")
    print("  LIMIT-05.")
    RESULTS.mkdir(parents=True, exist_ok=True)
    jsonl.write(RESULTS / "reconciliation.jsonl", [c.as_record() for c in cells])
    print(f"wrote results/reconciliation.jsonl ({len(cells)} rows)")
    return 0


def _reference_clause_dirs(args, entries, vm) -> dict[str, set[str]]:
    """For each clause, the vector directories it is applicable in.

    Read from the newest release being measured, which carries the full
    directory set, so it answers "where does this clause live when nothing is
    missing". Derived rather than declared, so a directory upstream adds or
    renames is picked up instead of needing a table here kept in step by hand.
    """
    import json

    newest = sorted(_release_ids(args))[-1]
    out: dict[str, set[str]] = {}
    for vd in pinsmod.vector_dirs():
        if vd.algorithm not in vm.BATTERIES:
            continue
        raw = lockmod.ensure_optional(
            newest, pinsmod.vector_path(vd.dir, pinsmod.REASON_FILE), entries)
        if raw is None:
            continue
        clause_ids = [p.clause_id for p in vm.BATTERIES[vd.algorithm]]
        for row in vm.build(json.loads(raw), vd.dir, vd.algorithm, vd.mode):
            for cid in clause_ids:
                if cid not in row.not_applicable:
                    out.setdefault(cid, set()).add(vd.dir)
    return out


def cmd_matrix(args) -> int:
    """Build the violation matrix and run the zero-column, masking and
    misattribution joins."""
    import json

    from ..analysis import misattribution as misattr
    from ..analysis import violation_matrix as vm

    entries = lockmod.load()
    all_rows, all_cols, all_findings = [], [], []
    # Which vector directories upstream did not have, per release. Measured at
    # fetch time and read back here, because a clause evaluated only in a
    # directory that did not yet exist must report NOT_PRESENT and not ABSENT.
    # Reporting it as ABSENT would say "the suite had a gap here for two years"
    # where the truth is that there was no suite here to have a gap in, which is
    # the largest false finding this project could publish.
    absent_dirs: dict[str, set[str]] = {}
    reference_dirs = _reference_clause_dirs(args, entries, vm)
    # Clause columns are per algorithm. Evaluating an ML-KEM clause against an
    # ML-DSA case would report six spurious ABSENT columns and a coverage rate
    # of zero, which is a statement about the battery rather than the corpus.
    known = {p.clause_id for battery in vm.BATTERIES.values() for p in battery}
    labels = misattr.load_labels()

    for release_id in _series_release_ids(args):
        rel = pinsmod.release(release_id)
        by_algo: dict[str, list] = {}
        for vd in pinsmod.vector_dirs():
            if vd.algorithm not in vm.BATTERIES:
                continue
            if args.dir and args.dir not in vd.dir:
                continue
            path = pinsmod.vector_path(vd.dir, pinsmod.REASON_FILE)
            raw = lockmod.ensure_optional(release_id, path, entries)
            if raw is None:
                # Upstream has no such directory at this release. Recorded so the
                # column logic can tell NOT_PRESENT from ABSENT, and skipped
                # rather than counted as zero cases.
                absent_dirs.setdefault(release_id, set()).add(vd.dir)
                continue
            doc = json.loads(raw)
            by_algo.setdefault(vd.algorithm, []).extend(
                vm.build(doc, vd.dir, vd.algorithm, vd.mode))

        n_total = sum(len(v) for v in by_algo.values())
        print(f"\nrelease {release_id} @ {rel.commit[:12]}   {n_total} cases")

        for algorithm in sorted(by_algo):
            rows = by_algo[algorithm]
            clause_ids = [p.clause_id for p in vm.BATTERIES[algorithm]]
            cols = vm.columns(rows, clause_ids)
            gone = absent_dirs.get(release_id, set())
            if gone:
                # A clause is NOT_PRESENT only when every directory it is
                # applicable in is absent here. A clause that merely lost one of
                # several directories is still measurable, and the cases it lost
                # are a coverage fact and not a representability one.
                #
                # The reference map comes from the newest release, which carries
                # the full directory set, so it says where each clause belongs
                # when nothing is missing.
                for c in cols:
                    where = reference_dirs.get(c.clause_id)
                    if where and where <= gone:
                        c.not_present = True
            findings = misattr.check(rows, labels, known)

            print(f"\n  {algorithm}  ({len(rows)} cases)")
            print(f"    {'status':9s} {'clause':44s} {'violating':>10s} "
                  f"{'isolated':>9s} {'applicable':>11s}")
            for c in cols:
                print(f"    {c.status:9s} {c.clause_id:44s} {c.n_violating:>10d} "
                      f"{c.n_isolated:>9d} {c.n_applicable:>11d}")
            print("    " + vm.coverage(cols).render())

            for c in cols:
                if c.status == "ABSENT":
                    print(f"      ABSENT: no case violates {c.clause_id}. "
                          f"Deleting this check cannot be caught by this corpus.")
                elif c.status == "MASKED":
                    masks = sorted(c.co_violated_with.items(), key=lambda kv: -kv[1])
                    print(f"      MASKED: {c.clause_id} is never violated alone; "
                          f"always with {masks[0][0]} ({masks[0][1]} cases)")

            scored = [f for f in findings if f.status in ("attributed", "misattributed")]
            bad = [f for f in scored if f.misattributed]
            print("    " + Rate(len(bad), len(scored), "negative vectors misattributed").render())
            by_reason: dict[str, list] = {}
            for f in bad:
                by_reason.setdefault(f.reason, []).append(f)
            for reason in sorted(by_reason):
                fs = by_reason[reason]
                n_tot = sum(1 for f in scored if f.reason == reason)
                print("      " + Rate(len(fs), n_tot, reason).render())
                ex = fs[0]
                print(f"        example tcId {ex.tc_id}: label names {ex.claimed}, "
                      f"case violates {sorted(ex.violated) or 'nothing in this battery'}")
            skipped = [f for f in findings if f.status in ("no-predicate", "unmapped-label")]
            if skipped:
                reasons = sorted({f.reason for f in skipped})
                print(f"    not scored, no predicate for the clause they name: "
                      f"{len(skipped)} ({', '.join(reasons)})")

            all_rows += [r.as_record() | {"release": release_id} for r in rows]
            all_cols += [c.as_record() | {"release": release_id} for c in cols]
            all_findings += [f.as_record() | {"release": release_id} for f in findings]

    lockmod.save(entries)
    RESULTS.mkdir(parents=True, exist_ok=True)
    jsonl.write(RESULTS / "violation_matrix.jsonl", all_rows)
    jsonl.write(RESULTS / "columns.jsonl", all_cols)
    jsonl.write(RESULTS / "misattribution.jsonl", all_findings)
    print(f"\nwrote results/violation_matrix.jsonl ({len(all_rows)} rows), "
          f"columns.jsonl ({len(all_cols)}), misattribution.jsonl ({len(all_findings)})")
    return 0


# Which way each mutation class moves the set of inputs the implementation
# accepts. This is a table rather than a comparison against one class name
# because getting it wrong is invisible: a mutant filed in the wrong direction
# is reported with its survival meaning inverted, and nothing downstream can
# tell. An unknown class is refused for the same reason.
_DIRECTION_BY_CLASS = {
    "neutralize_predicate": "permissive",   # the guard is gone
    "wrong_constant": "permissive",         # the guard is present and too loose
    "wrong_operator": "permissive",         # the guard is present and admits one form too many
    "strengthen_predicate": "strict",       # the guard is present and refuses what the standard permits
}


def _direction(cls: str) -> str:
    try:
        return _DIRECTION_BY_CLASS[cls]
    except KeyError:
        raise SystemExit(
            f"cupel: mutation class {cls!r} has no declared direction. Add it to "
            "_DIRECTION_BY_CLASS; defaulting would report its survival as meaning "
            "the opposite of what it means.")


def cmd_measure(args) -> int:
    """Run every mutation for a target and persist the verdicts.

    The mutation spine had been run by hand, which by this project's own rule
    means its results were not yet numbers. This makes them regenerable: one
    record per (clause, target, release) written to results/verdicts.jsonl, with
    the sentinel outcome recorded alongside so a run whose sentinel survived can
    be voided rather than believed.
    """
    from ..mutate import anchor as anchormod
    from ..targets import native

    target = args.target
    tree = native.tree(target)
    if not tree.exists():
        print(f"cupel: {tree} not present; clone the pinned target first", file=sys.stderr)
        return 1

    # One measurement per substrate at a time, enforced rather than remembered.
    # This command mutates files in the vendored tree and restores them after
    # each verdict, so two runs sharing a tree interleave each other's mutations
    # and every verdict either produces is a measurement of the other one's
    # edits. Observed: a second run read the first run's applied mutant as a
    # failing baseline. The baseline gate caught it and no verdict was written,
    # which is the gate working, but a gate that fires after the fact is a worse
    # answer than a lock that makes the state unreachable.
    import fcntl
    lockpath = tree.parent / f".{target}.measure.lock"
    lockfile = open(lockpath, "w")
    try:
        fcntl.flock(lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"cupel: another measurement holds {lockpath}. Two runs sharing a "
              f"tree measure each other, so this one refuses.", file=sys.stderr)
        return 2

    entries = lockmod.load()
    releases = _release_ids(args)
    # A make-kind harness keys its cache on the release, so all of them can be
    # exported once. A python-kind harness reads one fixed path, so its corpus
    # has to be re-exported immediately before each replay or every release
    # would silently measure whichever one was written last.
    per_release_export = native.kind(target) == "python"
    if not per_release_export:
        for rel in releases:
            native.export_corpus(target, rel, entries)
    lockmod.save(entries)

    muts = [m for m in anchormod.load_for(target) if m.cls != "dual_producer"]
    if not muts:
        print(f"cupel: no mutation records for {target}")
        return 0

    # Anchors first. This needs no build and catches upstream drift immediately.
    drift = {m.mutation_id: anchormod.check(m, tree) for m in muts}
    bad = {k: v for k, v in drift.items() if v}
    for k, v in bad.items():
        print(f"  ANCHOR DRIFT {k}: {v}", file=sys.stderr)
    if bad:
        # Dropping a drifted mutation and exiting 0 writes a verdicts file that
        # is quietly missing a result. For a tool whose worst failure mode is a
        # silently misapplied mutation, the command that produces the verdicts
        # has to refuse rather than leave it to whoever remembers to run
        # selfcheck afterwards.
        print(f"cupel: {len(bad)} of {len(muts)} anchors drifted; refusing to "
              f"measure against a moved target", file=sys.stderr)
        # Drift has two causes and they need different fixes. Upstream moved,
        # which means the pin and the records need revisiting. Or a previous
        # run of this command was interrupted before it could restore the tree:
        # the restore sits in a `finally`, which a kill signal does not honour.
        # Saying which costs one subprocess and saves a confused half hour.
        dirty = subprocess.run(
            ["git", "-C", str(tree), "diff", "--name-only"],
            capture_output=True, text=True).stdout.split()
        if dirty:
            print(f"\n  {len(dirty)} tracked file(s) in {tree} are modified: "
                  f"{', '.join(dirty[:4])}", file=sys.stderr)
            print("  That is this command's own mutation left behind by an "
                  "interrupted run,\n  not upstream drift. Restore with:\n"
                  f"    git -C {tree} checkout -- .", file=sys.stderr)
        else:
            print(f"\n  {tree} has no local modifications, so the pin has "
                  "moved under the records.\n  Re-locate the anchors against "
                  "the new upstream state.", file=sys.stderr)
        return 2
    muts = [m for m in muts if not drift[m.mutation_id]]

    print(f"target {target}   {len(muts)} mutation(s)   releases {', '.join(releases)}\n")
    baseline = {}
    for rel in releases:
        native.build(target)
        if per_release_export:
            native.export_corpus(target, rel, entries)
        baseline[rel] = native.run_acvp(target, rel).passed
        print(f"  baseline {rel}: {'PASS' if baseline[rel] else 'FAIL'}")
    # A release whose baseline fails is dropped from this run, and the rest
    # proceed. The gate's purpose is that no verdict is recorded against a
    # corpus the pristine substrate does not already reproduce, and excluding
    # the release serves that exactly. Voiding the whole invocation served it
    # too while there were three consecutive pins a week apart; across a series
    # of eleven spanning two years it means one release outside a substrate's
    # compatibility window silently costs the other ten.
    #
    # The two arms have different windows, which is itself the evidence that
    # this is about substrate compatibility and not about one bug: mlkem-native
    # reproduces from v1.1.0.40 and mldsa-native from v1.1.0.38.
    excluded = sorted(r for r, ok in baseline.items() if not ok)
    releases = [r for r in releases if baseline[r]]
    if excluded:
        print(f"\n  {len(excluded)} release(s) excluded, baseline does not "
              f"reproduce: {', '.join(excluded)}", file=sys.stderr)
        print("  That is a fact about this substrate's compatibility window and "
              "not about the\n  vector set. No verdict is recorded for them.",
              file=sys.stderr)
    if not releases:
        print("cupel: no release has a clean baseline; nothing measurable here",
              file=sys.stderr)
        return 4

    rows, sentinels = [], []
    # Releases where a declared sentinel survived. Their verdicts are not
    # evidence and are dropped, while the releases whose sentinel died keep
    # theirs. Voiding the whole run was right when the three pins were a week
    # apart and every sentinel died at all of them; over a series of eleven it
    # means the two oldest releases, where the corpus is thin enough that the
    # commitment-hash mutant is not caught, cost the other nine.
    voided: set[str] = set()
    print()
    # How many cases each replay actually covers, from the committed census, so
    # the scope of a verdict travels with the verdict.
    dirs = set(native.TARGETS[target]["dirs"])
    replay_scope: dict[str, int] = {}
    for c in jsonl.read(RESULTS / "census.jsonl"):
        if c.get("dir") in dirs and c.get("release") in releases:
            replay_scope[c["release"]] = replay_scope.get(c["release"], 0) + c["n_cases"]

    print(f"  {'clause':34s} {'direction':11s} {'class':12s} "
          + " ".join(f"{r:>13s}" for r in releases))
    for m in sorted(muts, key=lambda m: not m.is_sentinel):
        originals = anchormod.apply(m, tree)
        try:
            build = native.build(target)
            if build.returncode != 0:
                print(f"  {m.clause_id:34s} BUILD_FAILED")
                rows.append({"schema": "verdict/1", "clause_id": m.clause_id,
                             "target": target, "verdict": "BUILD_FAILED",
                             "mutation_id": m.mutation_id})
                continue
            verdicts, scope = {}, {}
            for rel in releases:
                if per_release_export:
                    native.export_corpus(target, rel, entries)
                run = native.run_acvp(target, rel)
                verdicts[rel] = "SURVIVED" if run.passed else "KILLED"
                scope[rel] = run.returncode
            # The class is printed as well as the direction. A clause can
            # carry several mutations in one direction, and two rows reading
            # `z-inf-norm permissive` tell a reader nothing about which is the
            # neutralisation and which the wrong constant.
            arrow = _direction(m.cls)
            label = m.cls.replace("_predicate", "")
            print(f"  {m.clause_id:34s} {arrow:11s} {label:12s} "
                  + " ".join(f"{verdicts[r]:>13s}" for r in releases))
            for rel, v in verdicts.items():
                rows.append({
                    "schema": "verdict/1", "clause_id": m.clause_id, "target": target,
                    "release": rel, "mutation_id": m.mutation_id,
                    "is_sentinel": m.is_sentinel, "prediction": m.prediction.strip(),
                    # The replayed-case count makes the paper's scope claim
                    # checkable from the artifact. Without it a reader has no
                    # way to confirm which corpus a verdict was reached over,
                    # and "we replayed all 1260 cases" is unverifiable prose.
                    "n_cases_replayed": replay_scope.get(rel, 0),
                    "harness_returncode": scope[rel],
                    # Which way the mutant moves the accepted set, because
                    # SURVIVED means opposite things either way. Permissive: the
                    # mutant accepts more than the standard, so surviving means
                    # no case exercises the difference and the suite cannot
                    # detect a check that is absent or too weak. Strict: the
                    # mutant accepts less, so surviving means no valid case sits
                    # near the boundary and the suite cannot detect a check that
                    # is too strong. A reader who sees only the verdict would
                    # take the second for the first.
                    #
                    # Named for the direction rather than for the edit, because
                    # neutralising a guard and mis-stating its constant are the
                    # same direction and differ only in degree; `class` is where
                    # that difference is recorded.
                    "direction": _direction(m.cls),
                    "exercised": {"verdict": v, "kill_mode": m.kill_mode},
                })
            if m.is_sentinel:
                # Counted per release, not pooled into one boolean. A sentinel
                # proves the harness reaches the corpus at the release it ran
                # against and says nothing about any other, so pooling both made
                # one release void ten and reported the survivor as 0 of 1 when
                # it had died at nine.
                for rel, v in verdicts.items():
                    sentinels.append(v == "KILLED")
                    if v != "KILLED":
                        voided.add(rel)
        finally:
            anchormod.restore(originals, tree)
    native.build(target)

    if voided:
        print(f"\n  SENTINEL SURVIVED at {', '.join(sorted(voided))}. Those "
              f"releases are void:\n  the harness did not demonstrably reach the "
              f"corpus there, so no verdict from them is\n  evidence. They are "
              f"marked, and the remaining releases stand.", file=sys.stderr)
        # Marked, not deleted. Deleting them removed the surviving sentinels from
        # the only file MUT-5 reads, so the control reported every sentinel killed
        # because the failures were gone before it looked. A control computed
        # after its failures were removed is not a control. Downstream consumers
        # exclude voided rows from coverage claims; the evidence stays.
        for r in rows:
            if r["release"] in voided:
                r["voided"] = True
                r["voided_reason"] = "a declared sentinel survived at this release"

    RESULTS.mkdir(parents=True, exist_ok=True)
    # Keyed on (target, release), so measuring one pin adds to the file instead
    # of replacing the target's whole history. Filtering on the target alone made
    # an eleven-release sweep a single unresumable process: a per-release
    # invocation deleted the other ten, and rows landed only after the final
    # loop, so an interrupt at release ten lost everything.
    # Every release attempted, including the voided ones. Excluding them
    # protected exactly the rows that must go: a voided release's verdicts are
    # not evidence, so the file must end with none for it, and leaving it out of
    # this set let a stale row from an earlier run survive as `existing`.
    measured = {(target, rel) for rel in releases}
    existing = [r for r in jsonl.read(RESULTS / "verdicts.jsonl")
                if (r.get("target"), r.get("release")) not in measured]
    # Sorted, because the file is committed. Appending per target made the bytes
    # depend on which target was measured first, so re-running the same
    # measurement produced a diff with no change in it. A committed result whose
    # bytes move for no reason trains a reader to ignore its diffs.
    merged = sorted(existing + rows,
                    key=lambda r: (r.get("target", ""), r.get("clause_id", ""),
                                   r.get("release", "")))
    jsonl.write(RESULTS / "verdicts.jsonl", merged)
    print()
    print("  " + Rate(sum(sentinels), len(sentinels),
                      "sentinel runs killed, counted per release").render())
    print(f"wrote results/verdicts.jsonl ({len(existing) + len(rows)} rows)")
    return 0


def cmd_diff(args) -> int:
    """Diff two pinned releases at the level of individual test cases."""
    import json

    from ..differ import report as diffmod

    entries = lockmod.load()
    a, b = pinsmod.release(args.from_release), pinsmod.release(args.to_release)
    print(f"from {a.id} @ {a.commit[:12]}  {a.subject}")
    print(f"to   {b.id} @ {b.commit[:12]}  {b.subject}\n")

    rows = []
    for vd in pinsmod.vector_dirs():
        if args.dir and args.dir not in vd.dir:
            continue
        path = pinsmod.vector_path(vd.dir, pinsmod.REASON_FILE)
        old_raw = lockmod.ensure_optional(a.id, path, entries)
        new_raw = lockmod.ensure_optional(b.id, path, entries)
        if old_raw is None or new_raw is None:
            # A directory present at one end of the pair and not the other is
            # the appearance or removal of a whole vector set, which is a bigger
            # event than a case-level diff and is reported by the census.
            print(f"  {vd.dir}: present at "
                  f"{a.id if old_raw is not None else b.id} only")
            continue
        old = json.loads(old_raw)
        new = json.loads(new_raw)
        d = diffmod.diff_dir(vd.dir, vd.mode, a.id, b.id, old, new)
        rows.append(d.as_record())
        if not d.changed:
            continue
        print(f"  {d.vdir}")
        print(f"    cases {d.n_cases_from} -> {d.n_cases_to}   "
              f"matched {d.n_matched_structural} structural, {d.n_matched_content} by content")
        if d.n_added or d.n_removed:
            print(f"    added {d.n_added}, removed {d.n_removed}")
        print("    " + Rate(d.n_input_changed, d.n_cases_to, "input bytes changed").render())
        print("    " + Rate(d.n_expectation_flipped, d.n_cases_to, "expectations flipped").render())
        print("    " + Rate(d.n_reason_changed, d.n_cases_to, "labels changed at slot").render())
        print("    " + Rate(d.n_groups_recomposed, d.n_groups, "groups recomposed").render())
        if d.composition_delta:
            print("    corpus composition delta:")
            for label, delta in sorted(d.composition_delta.items()):
                print(f"      {delta:+5d}  {label}")
        else:
            print("    corpus composition delta: none, the mix of labels is unchanged")

    changed = [r for r in rows if r["changed"]]
    total_flips = sum(r["n_expectation_flipped"] for r in rows)
    print()
    print(Rate(len(changed), len(rows), "directories changed").render())
    print(f"  expectations flipped across the whole corpus: {total_flips}")
    if changed and total_flips == 0:
        print("\n  Note: vector content changed while no expectation changed anywhere.")
        print("  Nothing an implementation must do to pass has changed.")

    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / f"diff_{a.id}_{b.id}.jsonl"
    jsonl.write(out, rows)
    lockmod.save(entries)
    print(f"\nwrote {out.relative_to(pinsmod.REPO)} ({len(rows)} rows)")
    return 0


def cmd_targets_clone(args) -> int:
    """Clone the pinned mutation substrates into vendor/.

    pins.toml told a reader to run this and it did not exist, so the file
    pointed at a command as the way to obtain the two targets and the command
    was not there. Written because a pin that a reader cannot act on is a pin
    that only the author can use.
    """
    import subprocess

    pins = pinsmod.load()
    targets = {name: spec for name, spec in pins.get("targets", {}).items()
               if spec.get("wired_up", True)}
    if args.target:
        targets = {k: v for k, v in targets.items() if k == args.target}
        if not targets:
            print(f"cupel: no wired-up target named {args.target!r}", file=sys.stderr)
            return 1

    failed = 0
    for name, spec in sorted(targets.items()):
        dest = pinsmod.REPO / "vendor" / name
        commit, repo = spec["commit"], spec["repo"]
        if dest.exists():
            head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=dest,
                                  capture_output=True, text=True).stdout.strip()
            state = "at the pin" if head == commit else f"at {head[:12]}, PIN IS {commit[:12]}"
            print(f"  {name:16s} present, {state}")
            if head != commit:
                failed += 1
            continue
        print(f"  {name:16s} cloning {repo} @ {commit[:12]}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        for cmd in (["git", "clone", "--quiet", f"https://github.com/{repo}.git", str(dest)],
                    ["git", "-C", str(dest), "checkout", "--quiet", commit]):
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode:
                print(f"    FAILED: {' '.join(cmd)}\n    {r.stderr.strip()}", file=sys.stderr)
                failed += 1
                break
        else:
            print(f"    ok, checked out at the pinned commit")
    if failed:
        print(f"\ncupel: {failed} target(s) not at their pin", file=sys.stderr)
        return 1
    print("\nvendor/ is at the pins. `python bin/selfcheck.py` should now run MUT-1.")
    return 0


def cmd_boundary(args) -> int:
    """Measure how close the VALID cases come to each clause boundary.

    The dual of the violation matrix. That one asks whether any case violates a
    clause, which bounds what a suite can detect about an omitted check. This
    asks whether any valid case sits near a boundary, which bounds what a suite
    can detect about a check that is present and too strict.
    """
    import json

    from ..analysis import boundary as bd
    from ..predicates import mlkem as mlkem_p

    entries = lockmod.load()
    rows = []
    n_inapplicable = 0
    for release_id in _series_release_ids(args):
        for vd in pinsmod.vector_dirs():
            if vd.algorithm not in ("ML-DSA", "ML-KEM"):
                continue
            raw = lockmod.ensure_optional(
                release_id, pinsmod.vector_path(vd.dir, pinsmod.REASON_FILE),
                entries)
            if raw is None:
                continue
            doc = json.loads(raw.decode("utf-8-sig"))
            fn = bd.mldsa_margins if vd.algorithm == "ML-DSA" else bd.mlkem_margins
            for group in doc.get("testGroups", []):
                for case in group.get("tests", []):
                    # Valid cases only. A negative case is already the violation
                    # matrix's business, and including one here would measure
                    # the distance of a deliberately broken input to a boundary,
                    # which means nothing.
                    reason = case.get("reason") or ""
                    if reason and not reason.startswith("valid"):
                        continue
                    if case.get("testPassed") is False:
                        continue
                    # Counted rather than dropped. A case carrying an ek under a
                    # decapsulation group is not measurable against the Section
                    # 7.2 check, and letting it disappear would leave the
                    # excluded-population line below describing only the
                    # generation directories while a second, larger exclusion
                    # went unmentioned.
                    if (vd.algorithm == "ML-KEM" and case.get("ek")
                            and not mlkem_p.applies_to_ek(group)):
                        n_inapplicable += 1
                        continue
                    rows += fn(case, group, release_id, vd.dir)
    lockmod.save(entries)

    if not rows:
        print("cupel: no valid cases carried a measurable boundary", file=sys.stderr)
        return 3

    summary = bd.summarise(rows)
    # Only the directories that put a verifier under test can bear on an
    # over-strict verifier, so those are what the table reports.
    verifying = [s for s in summary if s["tests_a_verifier"]]
    print("  Valid cases in the directories that put a verifier under test.\n")
    print(f"  {'release':12s} {'clause':34s} {'param set':12s} "
          f"{'cases':>6s} {'closest':>9s} {'at bound':>9s}")
    for s in verifying:
        print(f"  {s['release']:12s} {s['clause_id']:34s} {s['param_set']:12s} "
              f"{s['n_valid_cases']:6d} {s['closest_distance']:9d} "
              f"{s['n_at_boundary']:9d}")
    n_gen = sum(s["n_valid_cases"] for s in summary if not s["tests_a_verifier"])
    print(f"\n  {n_gen} further case-clause pairs come from generation "
          f"directories and are excluded:\n  the module produces the signature "
          f"there, so no verifier decision is taken.")
    print(f"  {n_inapplicable} ML-KEM case(s) carry an encapsulation key under a "
          f"function that does\n  not check one, so the Section 7.2 boundary is "
          f"not theirs to reach and they\n  are excluded before measurement.")

    unreached = [s for s in verifying if s["boundary_unreached"]]
    print()
    print(count("  boundaries no valid case reaches", len(unreached)))
    for s in unreached:
        print(f"      {s['release']} {s['clause_id']} {s['param_set']}: "
              f"closest {s['closest_distance']} from {s['quantity']} = "
              f"{s['boundary']}")
    print("  A boundary nothing reaches is one an over-strict implementation")
    print("  could refuse without any case noticing. The strengthening mutants")
    print("  decide whether that is so; this only says where to spend one.")

    RESULTS.mkdir(parents=True, exist_ok=True)
    jsonl.write(RESULTS / "boundary_margins.jsonl", summary)
    print(f"\nwrote results/boundary_margins.jsonl ({len(summary)} rows "
          f"over {len(rows)} case-clause pairs)")
    return 0


def cmd_differential(args) -> int:
    """Replay each mutant against a community corpus and report the difference.

    Every other measurement here answers "does the ACVP corpus distinguish this
    mutant from the pristine build", and a survival is an absence: no case did.
    An absence is consistent with the corpus being adequate and our mutant being
    equivalent, which is the standard objection and the one the witness appendix
    exists to answer, clause by clause and expensively.

    A second corpus answers it for every clause at once, and answers a second
    question the paper could not otherwise reach. If the same mutant on the same
    substrate in the same run survives the published vectors and dies against a
    set built outside the validation programme, then the mutant is not
    equivalent, the gap is the corpus's and not the implementation's, and the
    difference is the size of what the programme's taxonomy leaves out.

    A kill here is not a criticism of the community set and not a claim that it
    should be adopted. It is a counterfactual: these cases exist, they are
    public, and one of them separates a conformant verifier from the defect
    shape that carries a CVE.
    """
    import fcntl
    import hashlib
    import json
    import subprocess
    import tomllib

    from ..mutate import anchor as anchormod
    from ..targets import native

    target = args.target
    tree = native.tree(target)
    if not tree.exists():
        print(f"cupel: {tree} not present; clone the pinned target first",
              file=sys.stderr)
        return 1
    spec = native.TARGETS.get(target, {})
    if "community_source" not in spec:
        print(f"cupel: {target} has no community driver declared. See "
              f"targets/native.py.", file=sys.stderr)
        return 1
    # A compiled arm needs its harness built before anything can be replayed, and
    # rebuilt after every edit, which is what makes this arm expensive rather
    # than impossible. The build is the substrate's own target.
    make_target = spec.get("community_make_target")

    # Which corpus and which mutations, decided by the substrate rather than
    # written down twice. A target measures the algorithm its mutations name.
    prefix = "fips203" if target.startswith("mlkem") else "fips204"
    algo = "ML-KEM" if prefix == "fips203" else "ML-DSA"

    corpora_dir = pinsmod.REPO / "data" / "corpora"
    pinfile = corpora_dir / "PINS.toml"
    if not pinfile.exists():
        print("cupel: data/corpora/PINS.toml is missing", file=sys.stderr)
        return 3
    pins = tomllib.loads(pinfile.read_text(encoding="utf-8"))

    # The digest is checked here and not only by a control, because a
    # differential result computed against a corpus that moved is not a
    # differential result. Refusing is cheaper than explaining afterwards.
    files = []
    for entry in pins.get("file", []):
        path = corpora_dir / entry["path"]
        if not path.exists():
            print(f"cupel: {path} is pinned and missing", file=sys.stderr)
            return 3
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        if got != entry["sha256"]:
            print(f"cupel: {entry['path']} has digest {got[:16]}, pinned as "
                  f"{entry['sha256'][:16]}", file=sys.stderr)
            return 3
        if entry.get("algorithm") == algo:
            files.append(entry)
    if not files:
        print(f"cupel: no {algo} community files pinned", file=sys.stderr)
        return 3

    lockpath = tree.parent / f".{target}.measure.lock"
    lockfile = open(lockpath, "w")
    try:
        fcntl.flock(lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"cupel: another run holds {lockpath}.", file=sys.stderr)
        return 2

    muts = [m for m in anchormod.load_for(target)
            if m.cls != "dual_producer" and m.clause_id.startswith(prefix)]
    drifted = [m.mutation_id for m in muts if anchormod.check(m, tree)]
    if drifted:
        print(f"cupel: {len(drifted)} anchor(s) drifted: {drifted}", file=sys.stderr)
        return 2

    native.install_driver(target)

    def build():
        """Rebuild a compiled arm's harness. A no-op on an interpreted one."""
        if not make_target:
            return
        proc = subprocess.run(["make", make_target], cwd=tree,
                              capture_output=True, text=True, timeout=3600)
        if proc.returncode:
            print(f"cupel: `make {make_target}` failed:\n"
                  f"{proc.stderr.strip()[-600:]}", file=sys.stderr)
            raise SystemExit(4)

    def replay(entry):
        """One (accepted, raised) decision per case, keyed on tcId.

        The driver runs under this interpreter for both arms. On the compiled
        arm it shells out to the substrate's binary; keeping the invocation
        identical means the two arms differ in the driver and in nothing else,
        which is the same discipline the differential itself rests on.
        """
        proc = subprocess.run(
            [sys.executable if make_target else str(native.interpreter(target)),
             "cupel_community.py",
             str((corpora_dir / entry["path"]).resolve()), entry["param_set"]],
            cwd=tree, capture_output=True, text=True, timeout=1800)
        if proc.returncode:
            print(f"cupel: driver failed on {entry['path']}:\n"
                  f"{proc.stderr.strip()[-400:]}", file=sys.stderr)
            raise SystemExit(4)
        out = {}
        for line in proc.stdout.splitlines():
            if not line.startswith("cupel-community: "):
                continue
            rec = json.loads(line[len("cupel-community: "):])
            if rec.get("summary"):
                continue
            out[rec["tc_id"]] = rec
        return out

    rows = []
    build()
    for entry in files:
        before = replay(entry)
        print(f"\n  {entry['path']} ({entry['param_set']}): "
              f"{len(before)} cases replayed")
        for m in muts:
            originals = anchormod.apply(m, tree)
            try:
                build()
                after = replay(entry)
            finally:
                anchormod.restore(originals, tree)
                build()
            flipped = [tc for tc in sorted(before)
                       if before[tc]["accepted"] != after.get(tc, {}).get("accepted")]
            # Direction matters for the same reason it does everywhere else. A
            # permissive mutant that makes the substrate REJECT something it
            # accepted is malformed, not effective, and counting it as a kill
            # would credit a broken edit with detection.
            widened = [tc for tc in flipped if after[tc]["accepted"]]
            narrowed = [tc for tc in flipped if not after[tc]["accepted"]]
            direction = _direction(m.cls)
            if direction == "permissive":
                killers, wrong = widened, narrowed
            else:
                killers, wrong = narrowed, widened
            verdict = ("MALFORMED_MUTANT" if wrong
                       else "KILLED" if killers else "SURVIVED")
            mark = {"KILLED": "KILLED  ", "SURVIVED": "survived",
                    "MALFORMED_MUTANT": "MALFORMED"}[verdict]
            print(f"    {m.clause_id:36s} {direction:11s} {mark} "
                  f"{len(killers):>3d} killing case(s)")
            for tc in killers[:3]:
                print(f"        tcId {tc}: {before[tc]['comment'][:60]} "
                      f"{before[tc]['flags']}")
            rows.append({
                "schema": "differential/1",
                "corpus": pins.get("source", "?"),
                "corpus_file": entry["path"],
                "corpus_sha256": entry["sha256"],
                "param_set": entry["param_set"],
                "clause_id": m.clause_id,
                "mutation_id": m.mutation_id,
                "target": target,
                "direction": direction,
                "verdict": verdict,
                "n_cases": len(before),
                "n_killing": len(killers),
                "n_wrong_direction": len(wrong),
                "killing_cases": [
                    {"tc_id": tc, "flags": before[tc]["flags"],
                     "comment": before[tc]["comment"]} for tc in killers],
            })

    lockfile.close()

    # An experiment writes beside the canonical file, never into it. The merge
    # below is the one path that rewrites results/differential.jsonl, so --out
    # returns before reaching it.
    if getattr(args, "out", None):
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        ordered = sorted(rows, key=lambda r: (r.get("mutation_id", ""), r.get("param_set", "")))
        jsonl.write(out, ordered)
        print(f"\nwrote {out} ({len(ordered)} rows from {target}; "
              f"results/differential.jsonl untouched)")
        return 0

    # Merge, do not replace. This file now carries two arms and a run measures
    # one of them, so writing `rows` alone deleted the other arm's 24 records
    # the first time this was tried. Rows for the target being measured are
    # replaced wholesale, since a rerun supersedes them; every other target's
    # rows are carried through untouched.
    keep = [r for r in jsonl.read(RESULTS / "differential.jsonl")
            if r.get("target") != target]
    merged = sorted(keep + rows,
                    key=lambda r: (r.get("target", ""), r.get("mutation_id", ""),
                                   r.get("param_set", "")))
    jsonl.write(RESULTS / "differential.jsonl", merged)
    print(f"\nwrote results/differential.jsonl ({len(merged)} rows: "
          f"{len(rows)} from {target}, {len(keep)} carried through)")
    return 0


def cmd_percase(args) -> int:
    """Which cases each mutant flips, rather than whether the run broke.

    `measure` records a binary per (clause, release). That is enough to say a
    mutant died and not enough for a reader to check why, and the backstop
    account behind this project's ABSENT/COVERED asymmetry is exactly a claim
    about which cases do the killing. This records them.

    It also enforces `positive_vectors_must_pass`, which was parsed into
    `Mutation` and read by nothing: a flip in the direction the record forbids
    makes the mutant MALFORMED_MUTANT and not KILLED, however loudly the harness
    failed.
    """
    import fcntl

    from ..mutate import anchor as anchormod
    from ..runner import percase as pc
    from ..targets import native

    target = args.target
    tree = native.tree(target)
    if not tree.exists():
        print(f"cupel: {tree} not present; clone the pinned target first", file=sys.stderr)
        return 1
    # Both kinds are driven, and the difference is entirely in what a mutation
    # costs. An interpreted substrate picks the edit up on the next import; a
    # compiled one does not exist until it is rebuilt, so applying a mutation and
    # running immediately would measure the previous binary and report the
    # pristine build's verdicts under the mutant's name. Every case would look
    # unflipped and every mutant would survive.
    is_make = native.kind(target) != "python"
    if is_make and not pc.binaries(target):
        print(f"cupel: {target} is compiled and declares no percase_binaries, so "
              f"this path cannot drive it case by case. Add the map to its entry "
              f"in targets/native.py.", file=sys.stderr)
        return 1

    # The same lock `measure` takes, for the same reason: this applies and
    # restores mutations in the vendored tree.
    lockpath = tree.parent / f".{target}.measure.lock"
    lockfile = open(lockpath, "w")
    try:
        fcntl.flock(lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"cupel: another run holds {lockpath}.", file=sys.stderr)
        return 2

    muts = [m for m in anchormod.load_for(target) if m.cls != "dual_producer"]
    drifted = [m.mutation_id for m in muts if anchormod.check(m, tree)]
    if drifted:
        print(f"cupel: {len(drifted)} anchor(s) drifted: {drifted}", file=sys.stderr)
        return 2

    def _rebuild():
        built = native.build(target)
        if built.returncode:
            print(f"cupel: rebuilding {target} failed:\n"
                  f"{built.stderr.strip()[-400:]}", file=sys.stderr)
            raise SystemExit(4)

    entries = lockmod.load()
    rows = []
    for release_id in _release_ids(args):
        _rebuild()
        doc = None
        if is_make:
            doc = pc.load_sigver(release_id, entries)
        else:
            native.export_corpus(target, release_id, entries)
        before = pc.run_sigver_for(target, doc)
        n_wrong = sum(1 for c in before if not c.correct)
        print(f"\n  {release_id}: baseline {len(before)} verification cases, "
              f"{n_wrong} disagreeing with their expected result")
        if n_wrong:
            print("  cupel: the baseline does not reproduce the expected results, so "
                  "no flip\n  measured against it means anything.", file=sys.stderr)
            return 4

        for m in muts:
            direction = _direction(m.cls)
            originals = anchormod.apply(m, tree)
            try:
                if is_make:
                    _rebuild()
                after = pc.run_sigver_for(target, doc)
            finally:
                anchormod.restore(originals, tree)
            rep = pc.compare(before, after, direction)
            print(f"    {m.clause_id:34s} {direction:11s} {rep.verdict:17s} "
                  f"{len(rep.kill_witnesses):>4d} kill, "
                  f"{len(rep.voiding_witnesses):>4d} voiding")
            for w in rep.kill_witnesses[:3]:
                print(f"        killed by tcId {w['tc_id']} {w['param_set']}: "
                      f"{w['reason']}")
            rows.append({
                "schema": "percase/1", "clause_id": m.clause_id,
                "mutation_id": m.mutation_id, "target": target,
                "release": release_id, "class": m.cls,
                "positive_vectors_must_pass": m.positive_must_pass,
                **rep.as_record(),
            })

    if is_make:
        # Leave the tree holding the pristine binary. The sources were restored
        # in the loop above, but the last mutant's object files were not, and a
        # later command reading that binary would be reading a mutant.
        _rebuild()

    lockmod.save(entries)
    if not rows:
        print("cupel: no mutations to measure", file=sys.stderr)
        return 3
    malformed = [r for r in rows if r["verdict"] == "MALFORMED_MUTANT"]
    print()
    print("  " + Rate(len(malformed), len(rows),
                      "mutant runs voided by a flip in the forbidden direction").render())

    # Merged per target, the way cmd_measure merges its verdicts. Overwriting
    # would mean the file always described whichever substrate ran last, and
    # PC-2 would report full coverage of a single lineage while the rows it
    # checked yesterday were gone.
    RESULTS.mkdir(parents=True, exist_ok=True)
    # Same key as cmd_measure, for the same reason.
    measured = {(target, r["release"]) for r in rows}
    existing = [r for r in jsonl.read(RESULTS / "percase.jsonl")
                if (r.get("target"), r.get("release")) not in measured]
    merged = sorted(existing + rows,
                    key=lambda r: (r.get("target", ""), r.get("release", ""),
                                   r.get("clause_id", ""), r.get("mutation_id", "")))
    jsonl.write(RESULTS / "percase.jsonl", merged)
    print(f"\nwrote results/percase.jsonl ({len(merged)} rows, "
          f"{len(rows)} of them from {target})")
    return 4 if malformed else 0


def cmd_forms(args) -> int:
    """Decompose each violation into the sub-forms a mis-stated guard separates.

    The matrix says a clause is violated. A guard usually has more than one way
    to fail, and a mutant that mis-states rather than omits it stops rejecting
    only one of them. This says which forms the corpus contains, so a prediction
    about such a mutant rests on the corpus rather than on an expectation.
    """
    import json

    from ..analysis import forms as fm

    entries = lockmod.load()
    rows = []
    for release_id in _series_release_ids(args):
        for vd in pinsmod.vector_dirs():
            if vd.algorithm != "ML-DSA":
                continue
            raw = lockmod.ensure_optional(
                release_id, pinsmod.vector_path(vd.dir, pinsmod.REASON_FILE),
                entries)
            if raw is None:
                continue
            doc = json.loads(raw.decode("utf-8-sig"))
            for group in doc.get("testGroups", []):
                for case in group.get("tests", []):
                    rows += fm.hint_ordering_forms(case, group, release_id, vd.dir)
    lockmod.save(entries)

    if not rows:
        print("cupel: no case violates a clause this decomposition covers",
              file=sys.stderr)
        return 3

    summary = fm.summarise(rows)
    print(f"  {'release':12s} {'clause':34s} {'form':18s} "
          f"{'carrying':>9s} {'of':>5s}")
    for s in summary:
        print(f"  {s['release']:12s} {s['clause_id']:34s} {s['form']:18s} "
              f"{s['n_carrying_form']:9d} {s['n_violating_cases']:5d}")
    absent = [s for s in summary if s["form_absent"]]
    print()
    print(count("  forms no violating case carries", len(absent)))
    for s in absent:
        print(f"      {s['release']} {s['clause_id']}: {s['form']}")
    print("  A form nothing carries is one a guard could stop rejecting without")
    print("  any case noticing, unless a later check refuses it anyway. The")
    print("  mutation decides that; this only says where to spend one.")

    RESULTS.mkdir(parents=True, exist_ok=True)
    jsonl.write(RESULTS / "violation_forms.jsonl", summary)
    print(f"\nwrote results/violation_forms.jsonl ({len(summary)} rows "
          f"over {len(rows)} violating cases)")
    return 0


def cmd_divergence(args) -> int:
    """Compare the published producer source against the vectors it should produce."""
    import json

    from ..analysis import divergence as dv

    entries = lockmod.load()
    releases = pinsmod.releases()
    # BOTH encapsulation directories. The first version read only the tr1 set
    # and reported 15 invalid keys per release, which is half the population:
    # the non-tr1 set carries 15 more, all distinct. The violation matrix had
    # been reporting 30 isolated violations for the same clause all along, so
    # the two artifacts disagreed and the smaller number reached the paper.
    dirs = [d.dir for d in pinsmod.vector_dirs()
            if d.algorithm == "ML-KEM" and d.mode == "encapDecap"]

    keys, sources = [], []
    for rel in releases:
        for vdir in dirs:
            raw = lockmod.ensure_optional(
                rel.id, pinsmod.vector_path(vdir, pinsmod.REASON_FILE), entries)
            if raw is None:
                continue
            keys += dv.measure_release(
                rel.id, json.loads(raw.decode("utf-8-sig")), vdir)
        for src in pinsmod.manipulator_files():
            data = lockmod.ensure_optional(rel.id, src, entries)
            if data is None:
                # The producer sources are pinned per release precisely so their
                # invariance is measured. A release where one does not exist is
                # part of that measurement and not a failure of it.
                continue
            sources.append(dv.digest_source(rel.id, rel.commit, src, data))
    lockmod.save(entries)

    if not keys:
        print("divergence: no invalid encapsulation keys found in any pinned release",
              file=sys.stderr)
        return 2

    print(f"  {'release':12s} {'keys':>5s} {'length delta':>14s} "
          f"{'out-of-range':>13s} {'values':>10s}")
    summary = dv.summarise(keys, sources)
    for row in summary:
        print(f"  {row['release']:12s} {row['n_invalid_keys']:5d} "
              f"{str(row['length_deltas']):>14s} "
              f"{str(row['out_of_range_counts']):>13s} "
              f"{str(row['out_of_range_values']):>10s}")

    print()
    for row in summary:
        clean = row["n_keys_with_no_violation"]
        if clean:
            print(f"  {row['release']}: {clean} of {row['n_invalid_keys']} invalid key(s) "
                  f"are the standard length and carry no out-of-range coefficient.")

    unchanged = dv.unchanged_sources(sources)
    n_releases = len({s.release for s in sources})
    print()
    print(count(f"  producer sources byte-identical across all {n_releases} pinned releases",
                len(unchanged)))
    for path_, digests in unchanged.items():
        print(f"      {path_}")
        print(f"        {digests[0]}")

    # The comparison the whole command exists for. Only report it when the data
    # actually moved: identical source over identical data is not a divergence,
    # it is a repository that did not change.
    shapes = {(tuple(r["length_deltas"]), tuple(r["out_of_range_counts"]))
              for r in summary}
    if unchanged and len(shapes) > 1:
        print()
        print(f"  DIVERGENCE: the invalid keys take {len(shapes)} distinct shapes across "
              f"these\n  releases while {len(unchanged)} producer source(s) did not change "
              f"at all.\n  Regenerating from the published source cannot yield more than one "
              f"of them.")
    elif unchanged:
        print("\n  No divergence: the source did not change and neither did the data.")

    # How near the corpus gets to the bound it never crosses. An empty column
    # says nothing about whether the vectors were aimed at the bound and missed
    # or never aimed at all, and the answer differs by release.
    margins, msum = [], []
    zpath = pinsmod.vector_path("ML-DSA-sigVer-FIPS204", pinsmod.REASON_FILE)
    for rel in releases:
        zraw = lockmod.ensure_optional(rel.id, zpath, entries)
        if zraw is None:
            continue
        doc = json.loads(zraw.decode("utf-8-sig"))
        margins += dv.z_margins(doc, rel.id, "modified signature - z")
    lockmod.save(entries)
    if margins:
        msum = dv.summarise_margins(margins)
        print()
        print(f"  Largest |z| in the cases labelled for a large z, against the bound")
        print(f"  {'release':12s} {'param set':12s} {'cases':>5s} {'peak |z|':>10s} "
              f"{'bound':>8s} {'closest':>8s} {'violating':>10s}")
        for r in msum:
            print(f"  {r['release']:12s} {r['param_set']:12s} {r['n_cases']:5d} "
                  f"{r['max_abs_z_max']:10d} {r['bound']:8d} {r['closest_margin']:8d} "
                  f"{r['n_violating']:10d}")

    RESULTS.mkdir(parents=True, exist_ok=True)
    if margins:
        jsonl.write(RESULTS / "z_margins.jsonl", msum)
    jsonl.write(RESULTS / "divergence.jsonl", summary)
    jsonl.write(RESULTS / "divergence_keys.jsonl", [k.as_record() for k in keys])
    jsonl.write(RESULTS / "divergence_sources.jsonl", [s.as_record() for s in sources])
    print(f"\nwrote results/divergence.jsonl ({len(summary)} rows), "
          f"divergence_keys.jsonl ({len(keys)}), "
          f"divergence_sources.jsonl ({len(sources)})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="cupel", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="group", required=True)

    vectors = sub.add_parser("vectors", help="acquire and characterise ACVP vector sets")
    vsub = vectors.add_subparsers(dest="cmd", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--release", help="pinned release id, or 'all' (default: newest pinned)")

    p = vsub.add_parser("fetch", parents=[common], help="fetch pinned files into the cache")
    p.add_argument("--files", nargs="*", help=f"filenames (default: {pinsmod.REASON_FILE})")
    p.add_argument("--disposition", action="store_true", help="also fetch the C# disposition enums")
    p.set_defaults(func=cmd_vectors_fetch)

    # No `common` parent for these two: neither reads --release. `verify`
    # re-hashes every entry in the lock and `mechanics` resolves the producer
    # source, which carries no release dimension at all. Accepting a flag and
    # ignoring it reads as a scoped run that is not scoped, and at eleven pins
    # that is a real invitation to misread the output.
    p = vsub.add_parser("verify", help="re-verify every locked blob")
    p.set_defaults(func=cmd_vectors_verify)

    p = vsub.add_parser("census", parents=[common], help="count groups, cases, negatives, reasons")
    p.set_defaults(func=cmd_vectors_census)

    clauses = sub.add_parser("clauses", help="derive and reconcile the clause list")
    csub = clauses.add_subparsers(dest="cmd", required=True)
    p = csub.add_parser("sites", help="derivation D2: implementation rejection sites")
    p.set_defaults(func=cmd_clauses_sites)
    p = csub.add_parser("reconcile", help="set the three derivations against each other")
    p.set_defaults(func=cmd_clauses_reconcile)
    p = csub.add_parser("mandate",
                        help="derivation D4: the taxonomy the ACVP spec mandates")
    p.set_defaults(func=cmd_clauses_mandate)

    p = csub.add_parser("spec", help="derivation D1: tag-based extraction (provenance only)")
    p.set_defaults(func=cmd_clauses_spec)

    p = csub.add_parser("defs", help="derivation D1b: candidates from definitions")
    p.set_defaults(func=cmd_clauses_defs)
    p = csub.add_parser("disposition", parents=[common],
                        help="derivation D3: parse the generator disposition enums")
    p.set_defaults(func=cmd_clauses_disposition)

    p = sub.add_parser("mechanics",
                       help="what a disposition can detect, not what its label claims")
    p.set_defaults(func=cmd_mechanics)

    p = sub.add_parser("matrix", parents=[common],
                       help="build the violation matrix and run its joins")
    p.add_argument("--dir", help="restrict to vector directories matching this substring")
    p.set_defaults(func=cmd_matrix)

    p = sub.add_parser("witness", parents=[common],
                       help="construct a witness per clause per parameter set")
    p.set_defaults(func=cmd_witness)

    p = sub.add_parser("measure", parents=[common],
                       help="run every mutation for a target and persist the verdicts")
    p.add_argument("--target", required=True, help="e.g. mldsa-native")
    p.set_defaults(func=cmd_measure)

    p = sub.add_parser("targets", help="obtain the pinned mutation substrates")
    tsub = p.add_subparsers(dest="cmd", required=True)
    q = tsub.add_parser("clone", help="clone pinned targets into vendor/ at their pins")
    q.add_argument("--target", help="one target only (default: every wired-up target)")
    q.set_defaults(func=cmd_targets_clone)

    p = sub.add_parser("boundary", parents=[common],
                       help="how close valid cases come to each clause boundary")
    p.set_defaults(func=cmd_boundary)

    p = sub.add_parser("forms", parents=[common],
                       help="which sub-forms of a violation the corpus contains")
    p.set_defaults(func=cmd_forms)

    p = sub.add_parser("percase", parents=[common],
                       help="which cases each mutant flips, and in which direction")
    p.add_argument("--target", required=True, help="a python-kind target name")
    p.set_defaults(func=cmd_percase)

    p = sub.add_parser("differential",
                       help="replay each mutant against a pinned community corpus")
    p.add_argument("--target", default="py-acvp-pqc", help="a python-kind target name")
    p.add_argument("--out", help="write this target's rows to PATH and leave "
                                 "results/differential.jsonl untouched")
    p.set_defaults(func=cmd_differential)

    p = sub.add_parser("divergence",
                       help="compare the producer source against the vectors it should produce")
    p.set_defaults(func=cmd_divergence)

    p = sub.add_parser("diff", help="diff two pinned releases case by case")
    p.add_argument("--from", dest="from_release", required=True, help="pinned release id")
    p.add_argument("--to", dest="to_release", required=True, help="pinned release id")
    p.add_argument("--dir", help="restrict to vector directories matching this substring")
    p.set_defaults(func=cmd_diff)

    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except fetchmod.OfflineMiss as exc:
        print(f"cupel: {exc}", file=sys.stderr)
        return 5
    except fetchmod.HashMismatch as exc:
        print(f"cupel: hash mismatch\n{exc}", file=sys.stderr)
        return 2
    except fetchmod.NotPresent as exc:
        # A path that does not exist at a pinned commit is a fact about upstream
        # and the series depends on being able to see it. Reaching this handler
        # means a command asked for one without being prepared for the answer,
        # which is a defect in that command rather than in the pin.
        print(f"cupel: not present at that commit: {exc}\n"
              "  The vector directory set changes across releases, so this is "
              "expected for older pins.\n  The command that asked for it should "
              "record the absence instead of failing.", file=sys.stderr)
        return 3
    except KeyError as exc:
        print(f"cupel: {exc}", file=sys.stderr)
        return 3
    finally:
        # Whatever happened, keep the fetches already paid for. See
        # cupel.vectors.lock.EntryMap for why this is not left to each command.
        lockmod.save_all()


if __name__ == "__main__":
    sys.exit(main())
