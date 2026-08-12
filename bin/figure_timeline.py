#!/usr/bin/env python3
"""Emit the release timeline as a TikZ fragment, from committed results.

Section 6 argues that coverage moves under ordinary maintenance, and until now it
argued it in prose across four paragraphs of sequence: the corpus growing without
coverage following, four column transitions, a detection window opening and
closing, and the taxonomy moving first. A reader had to hold eleven dated states
in working memory to follow it.

This carries the sequence, so the prose can carry the findings. Figure 1 stays
what it is, a data matrix of every cell; this is the narrative one, and the two
answer different questions. A reader asking "what happened when" reads this. A
reader asking "what was the status of clause c at release r" reads the matrix.

Every event is derived, not annotated by hand:

  taxonomy created   the first release whose disposition bounds carry a negative
                     member for the ML-KEM key checks, from disposition_bounds
  detection window   the first and last release at which a clause's mutant is
                     KILLED with a SURVIVED on either side, from verdicts
  the #460 window    the adjacent pins across which ek-length and ek-modulus
                     exchange status, from columns
  regeneration       the release at which the ML-DSA verify grain digest changes,
                     from divergence_sources

Hardcoding those dates would put four numbers in the paper that no script
regenerates, which is the rule this repository is built around. Stdlib only; the
output is TikZ that LaTeX renders at build time.

Usage:
    bin/figure_timeline.py            write paper/usenix/figures/timeline.tex
    bin/figure_timeline.py --stdout   print it instead

Exit codes: 0 ok, 3 nothing to draw.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from cupel.util import jsonl  # noqa: E402
from cupel.vectors import pins as pinsmod  # noqa: E402

RESULTS = REPO / "results"
OUT = REPO / "paper" / "usenix" / "figures" / "timeline.tex"

WIDTH = 11.0     # two-column float, in cm
LANE = 0.42      # vertical distance between annotation lanes


def _label(r) -> str:
    """A tick's label: the tag a laboratory would recognise, or the date.

    The tag alone loses the year. Eight of the eleven ticks read `.36` to `.43`
    with nothing to anchor them while the three commit pins carried `26-07-24`,
    so the figure asked the reader to supply the years from the text for exactly
    the ticks it labelled most helpfully. Prefixing the tag with its own
    two-digit year costs three characters and fixes the span in place.
    """
    if not r.tag:
        return r.id[3:]
    return f"{r.id[3:5]}/{r.tag.replace('v1.1.0.', '.')}"


def _months(a: str, b: str) -> int:
    ya, ma = int(a[1:5]), int(a[6:8])
    yb, mb = int(b[1:5]), int(b[6:8])
    return (yb - ya) * 12 + (mb - ma)


def events(cols: list[dict], verdicts: list[dict], rels: list[str]) -> list[tuple]:
    """(start_release, end_release_or_None, lane, text). Derived, never typed."""
    idx = {r: i for i, r in enumerate(rels)}
    out = []

    # The taxonomy: first release at which the ML-KEM key-check clauses stop
    # being NOT_PRESENT. Read from the matrix rather than from the enum file,
    # because the claim section 6 makes is about the corpus a module receives.
    status = {(c["release"], c["clause_id"]): c.get("status") for c in cols}
    keyclauses = ["fips203.s7.2.ek-length", "fips203.s7.3.dk-hash"]
    first = next((r for r in rels
                  if any(status.get((r, c)) == "COVERED" for c in keyclauses)), None)
    if first:
        out.append((first, None, 0, "ML-KEM key-check taxonomy created"))

    # A detection window: KILLED runs bounded by SURVIVED on both sides, on any
    # substrate. The hint-trailing-zeros clause is the one that has one; finding
    # it by shape rather than by name means a second window would draw itself.
    by_mut: dict[str, dict[str, str]] = {}
    for v in verdicts:
        if v.get("voided"):
            continue
        by_mut.setdefault(v["mutation_id"], {})[v["release"]] = \
            v.get("exercised", {}).get("verdict")
    for mid, per in sorted(by_mut.items()):
        seen = [(r, per[r]) for r in rels if r in per]
        kills = [r for r, x in seen if x == "KILLED"]
        if not kills or len(seen) < 3:
            continue
        i0, i1 = idx[kills[0]], idx[kills[-1]]
        before = [x for r, x in seen if idx[r] < i0]
        after = [x for r, x in seen if idx[r] > i1]
        if before and before[-1] == "SURVIVED" and after and after[0] == "SURVIVED":
            clause = mid.split(":")[1].split(".")[-1]
            out.append((kills[0], kills[-1], 1, f"{clause} detected"))
            break

    # The #460 window: adjacent pins across which the two section 7.2 clauses
    # exchange status. Found by the exchange, so it cannot point at the wrong pair.
    for a, b in zip(rels, rels[1:]):
        la, lb = status.get((a, "fips203.s7.2.ek-length")), status.get((b, "fips203.s7.2.ek-length"))
        ma, mb = status.get((a, "fips203.s7.2.ek-modulus")), status.get((b, "fips203.s7.2.ek-modulus"))
        if la == "COVERED" and lb == "ABSENT" and ma == "ABSENT" and mb == "COVERED":
            out.append((a, b, 2, "\\#460 fix: coverage traded"))
            break

    # Wholesale regeneration: the release at which the ML-DSA verify grain digest
    # changes while the vectors it builds also change.
    src = list(jsonl.read(RESULTS / "divergence_sources.jsonl"))
    grain = [(s["release"], s.get("digest", "")) for s in src
             if "MLDSAVerify" in s.get("path", "")]
    grain = [g for g in sorted(grain, key=lambda g: idx.get(g[0], 99))]
    for (ra, da), (rb, db) in zip(grain, grain[1:]):
        if da != db:
            out.append((rb, None, 3, "verify grain regenerated"))
            break
    return out


def draw(rels: list[str], labels: list[str], evs: list[tuple]) -> str:
    idx = {r: i for i, r in enumerate(rels)}
    step = WIDTH / max(1, len(rels) - 1)
    span = _months(rels[0], rels[-1])
    out = [
        "% Generated by bin/figure_timeline.py from results/columns.jsonl,",
        "% results/verdicts.jsonl and results/divergence_sources.jsonl.",
        "% Do not edit: regenerate.",
        r"\begin{tikzpicture}[x=1cm, y=1cm]",
        rf"  \draw[gray!60] (0,0) -- ({WIDTH:.2f},0);",
    ]
    for i, (r, lab) in enumerate(zip(rels, labels)):
        x = i * step
        out.append(rf"  \draw[gray!60] ({x:.2f},-0.06) -- ({x:.2f},0.06);")
        out.append(rf"  \node[rotate=90, anchor=east, font=\tiny\ttfamily] "
                   rf"at ({x:.2f},-0.10) {{{lab}}};")
    for start, end, lane, text in evs:
        y = 0.30 + lane * LANE
        x0 = idx[start] * step
        if end is None:
            out.append(rf"  \draw[gray!70] ({x0:.2f},0.04) -- ({x0:.2f},{y:.2f});")
            out.append(rf"  \node[anchor=west, font=\tiny] at ({x0:.2f},{y:.2f}) "
                       rf"{{{text}}};")
        else:
            x1 = idx[end] * step
            out.append(rf"  \draw[|-|, gray!70] ({x0:.2f},{y:.2f}) -- ({x1:.2f},{y:.2f});")
            out.append(rf"  \node[anchor=west, font=\tiny] at ({x1:.2f},{y:.2f}) "
                       rf"{{{text}}};")
    out.append(rf"  \node[anchor=north west, font=\tiny\itshape] at "
               rf"(0,-1.05) {{{len(rels)} pinned states, {span} months}};")
    out.append(r"\end{tikzpicture}")
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stdout", action="store_true")
    args = ap.parse_args()

    cols = list(jsonl.read(RESULTS / "columns.jsonl"))
    verdicts = list(jsonl.read(RESULTS / "verdicts.jsonl"))
    if not cols:
        print("figure_timeline: no columns; run `cupel matrix`", file=sys.stderr)
        return 3
    releases = list(pinsmod.releases())
    rels = [r.id for r in releases]
    labels = [_label(r) for r in releases]

    evs = events(cols, verdicts, rels)
    tex = draw(rels, labels, evs)
    if args.stdout:
        print(tex, end="")
    else:
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(tex, encoding="utf-8")
        print(f"wrote {OUT.relative_to(REPO)}")
    print(f"{len(evs)} event(s) derived: "
          + "; ".join(t for _, _, _, t in evs), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
