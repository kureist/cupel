#!/usr/bin/env python3
"""Order of registration and measurement, from git history alone.

For every mutation record this walks the repository's first-parent history and
records three moments: the first commit whose copy of the record carries a
non-empty prose prediction, the first commit whose `[postcondition.expected]`
table names each release, and the first commit whose results files carry a
verdict for that (record, release). Each cell is then classified by the order
of those moments. A second pass compares each Python-arm registration with the
earliest native verdict for the same clause, which is the cross-lineage
question a reviewer asked.

Git can order commits and nothing finer: a record and its verdict landing in
one commit are `same_commit`, and that is all the history says about them.

Usage:
    chronology.py            write out/chronology.jsonl, out/cross_lineage.jsonl,
                             out/summary.json
    chronology.py --self-test  classify a fabricated verdict-first sequence
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tomllib
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
OUT = HERE / "out"
RESULT_FILES = ("results/verdicts.jsonl", "results/percase.jsonl",
                "results/differential.jsonl")

# Clause identifiers renamed in history. The record's history is keyed on the
# normalised id so a rename does not read as a new record.
ALIASES = {"fips204.alg15.": "fips204.alg21."}


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=REPO, capture_output=True,
                          text=True, check=True).stdout


def normalise(mutation_id: str) -> str:
    for old, new in ALIASES.items():
        mutation_id = mutation_id.replace(old, new)
    return mutation_id


def commits() -> list[dict]:
    lines = git("log", "--reverse", "--first-parent",
                "--format=%H%x1f%aI%x1f%cI%x1f%G?%x1f%s", "HEAD").splitlines()
    out = []
    for line in lines:
        h, a, c, sig, subj = line.split("\x1f")
        out.append({"hash": h, "author_date": a, "committer_date": c,
                    "signed": sig, "subject": subj})
    return out


def touched(commit: str) -> set[str]:
    names = git("show", "--name-only", "--format=", commit).split()
    return set(names)


def records_at(commit: str) -> dict[str, dict]:
    """mutation_id -> {prediction, expected: {release: verdict}} at that commit."""
    try:
        paths = git("ls-tree", "-r", "--name-only", commit, "--",
                    "data/mutations").split()
    except subprocess.CalledProcessError:
        return {}
    found = {}
    for path in paths:
        if not path.endswith(".toml"):
            continue
        try:
            doc = tomllib.loads(git("show", f"{commit}:{path}"))
        except (tomllib.TOMLDecodeError, subprocess.CalledProcessError):
            continue
        mid = doc.get("mutation_id")
        if not mid:
            continue
        post = doc.get("postcondition", {}) or {}
        found[normalise(mid)] = {
            "path": path,
            "prediction": (post.get("prediction") or "").strip(),
            "expected": {str(k): str(v) for k, v in (post.get("expected") or {}).items()},
            "is_sentinel": bool(post.get("is_sentinel")),
        }
    return found


def verdicts_at(commit: str, path: str) -> set[tuple[str, str]]:
    """(mutation_id, release-or-corpus-key) pairs a results file carries."""
    try:
        text = git("show", f"{commit}:{path}")
    except subprocess.CalledProcessError:
        return set()
    keys = set()
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        mid = row.get("mutation_id")
        if not mid:
            continue
        release = row.get("release") or f"community:{row.get('param_set', '?')}"
        keys.add((normalise(mid), release))
    return keys


def when(commit: dict) -> datetime:
    return datetime.fromisoformat(commit["author_date"])


def classify(prose: datetime | None, verdict: datetime | None,
             same: bool) -> str:
    if verdict is None:
        return "no_verdict"
    if prose is None:
        return "never_registered"
    if same:
        return "same_commit"
    return "prose_before_verdict" if prose < verdict else "verdict_before_prose"


def build() -> tuple[list[dict], list[dict], dict]:
    history = commits()
    prose_first: dict[str, dict] = {}
    table_first: dict[tuple[str, str], dict] = {}
    prose_hash_changes: dict[str, list[dict]] = {}
    verdict_first: dict[tuple[str, str], dict] = {}
    last_prose_hash: dict[str, str] = {}
    n_touching = 0
    for c in history:
        files = touched(c["hash"])
        if any(f.startswith("data/mutations/") for f in files):
            n_touching += 1
            for mid, rec in records_at(c["hash"]).items():
                if rec["prediction"]:
                    h = hashlib.sha256(rec["prediction"].encode()).hexdigest()[:12]
                    if mid not in prose_first:
                        prose_first[mid] = {**c, "path": rec["path"],
                                            "is_sentinel": rec["is_sentinel"]}
                    if last_prose_hash.get(mid) != h:
                        prose_hash_changes.setdefault(mid, []).append(
                            {"hash": c["hash"], "author_date": c["author_date"]})
                        last_prose_hash[mid] = h
                for release in rec["expected"]:
                    table_first.setdefault((mid, release), c)
        for path in RESULT_FILES:
            if path in files:
                for key in verdicts_at(c["hash"], path):
                    verdict_first.setdefault(key, {**c, "file": path})

    rows = []
    for (mid, release), vc in sorted(verdict_first.items()):
        pc = prose_first.get(mid)
        tc = table_first.get((mid, release))
        same_prose = bool(pc and pc["hash"] == vc["hash"])
        same_table = bool(tc and tc["hash"] == vc["hash"])
        v_at, p_at, t_at = when(vc), (when(pc) if pc else None), (when(tc) if tc else None)
        rows.append({
            "mutation_id": mid, "release": release,
            "target": mid.split(":")[0], "clause_id": mid.split(":")[1],
            "is_sentinel": bool(pc and pc["is_sentinel"]),
            "verdict_commit": vc["hash"][:7], "verdict_at": vc["author_date"],
            "verdict_file": vc["file"],
            "prose_commit": pc["hash"][:7] if pc else None,
            "prose_at": pc["author_date"] if pc else None,
            "prose_minutes_before_verdict": (round((v_at - p_at).total_seconds() / 60, 1)
                                            if p_at else None),
            "prose_order": classify(p_at, v_at, same_prose),
            "table_commit": tc["hash"][:7] if tc else None,
            "table_at": tc["author_date"] if tc else None,
            "table_minutes_before_verdict": (round((v_at - t_at).total_seconds() / 60, 1)
                                            if t_at else None),
            "table_order": classify(t_at, v_at, same_table) if tc else "no_table",
            "prose_rewrites": len(prose_hash_changes.get(mid, [])) - 1,
        })

    # Cross-lineage, both directions: each record's prose registration against
    # the earliest ACVP verdict for the same clause on the other lineage, any
    # mutant of that clause, any release. "Blind" means registered before any
    # such verdict existed in the repository.
    lineage_of = {"mldsa-native": "native", "mlkem-native": "native",
                  "py-acvp-pqc": "python"}
    first_by_lineage_clause: dict[tuple[str, str], dict] = {}
    for (mid, release), vc in verdict_first.items():
        target, clause = mid.split(":")[0], mid.split(":")[1]
        if release.startswith("community"):
            continue
        key = (lineage_of.get(target, target), clause)
        cur = first_by_lineage_clause.get(key)
        if cur is None or when(vc) < when(cur):
            first_by_lineage_clause[key] = vc
    cross = []
    for mid, pc in sorted(prose_first.items()):
        target, clause = mid.split(":")[0], mid.split(":")[1]
        mine = lineage_of.get(target, target)
        other = "python" if mine == "native" else "native"
        ov = first_by_lineage_clause.get((other, clause))
        p_at = when(pc)
        cross.append({
            "mutation_id": mid, "lineage": mine, "clause_id": clause,
            "prose_commit": pc["hash"][:7], "prose_at": pc["author_date"],
            "other_lineage": other,
            "other_first_verdict_commit": ov["hash"][:7] if ov else None,
            "other_first_verdict_at": ov["author_date"] if ov else None,
            "hours_registered_after_other_verdict": (
                round((p_at - when(ov)).total_seconds() / 3600, 2) if ov else None),
            "blind_of_other_lineage": (None if ov is None else p_at < when(ov)),
        })

    sig = [c["signed"] for c in history]
    limits = {
        "commits_walked": len(history),
        "commits_touching_mutations": n_touching,
        "signed_commits": sum(1 for s in sig if s in ("G", "U", "E", "X", "Y", "R")),
        "author_equals_committer_date": sum(
            1 for c in history if c["author_date"] == c["committer_date"]),
        "history_rewrite_note": (REPO / "HISTORY-REWRITE.md").exists(),
        "zenodo_anchor_commits": [c["hash"][:7] for c in history
                                  if "zenodo" in c["subject"].lower()],
    }
    tally: dict[str, int] = {}
    for r in rows:
        tally[r["prose_order"]] = tally.get(r["prose_order"], 0) + 1
    table_tally: dict[str, int] = {}
    for r in rows:
        table_tally[r["table_order"]] = table_tally.get(r["table_order"], 0) + 1
    summary = {"cells": len(rows), "prose_order": tally, "table_order": table_tally,
               "cross_lineage_not_blind": sorted(
                   (c for c in cross if c["blind_of_other_lineage"] is False),
                   key=lambda c: c["mutation_id"]),
               "cross_lineage_blind": sorted(
                   (c["mutation_id"] for c in cross if c["blind_of_other_lineage"] is True)),
               "cross_lineage_no_other_verdict": sorted(
                   (c["mutation_id"] for c in cross if c["blind_of_other_lineage"] is None)),
               "limits": limits}
    return rows, cross, summary


def self_test() -> int:
    """A verdict committed before its prose registration must classify so."""
    earlier = datetime.fromisoformat("2026-08-10T10:00:00+08:00")
    later = datetime.fromisoformat("2026-08-10T11:00:00+08:00")
    assert classify(later, earlier, False) == "verdict_before_prose"
    assert classify(earlier, later, False) == "prose_before_verdict"
    assert classify(earlier, earlier, True) == "same_commit"
    assert classify(None, earlier, False) == "never_registered"
    assert normalise("mldsa-native:fips204.alg15.hint-weight:neutralize") == \
        "mldsa-native:fips204.alg21.hint-weight:neutralize"
    print("self-test: ok")
    return 0


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    rows, cross, summary = build()
    OUT.mkdir(parents=True, exist_ok=True)
    with open(OUT / "chronology.jsonl", "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    with open(OUT / "cross_lineage.jsonl", "w", encoding="utf-8") as fh:
        for r in cross:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    (OUT / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n",
                                      encoding="utf-8")
    print(json.dumps(summary, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
