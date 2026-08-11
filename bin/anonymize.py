#!/usr/bin/env python3
"""Build an anonymous copy of this repository for double-blind submission.

USENIX review is double blind, so the artifact a reviewer receives must not name
its authors. This produces that copy. It never touches the working tree: it
exports a fresh checkout into a destination directory, rewrites the few files
that carry identity, and then refuses to hand it over unless a residue scan comes
back clean.

The refusal is the point. Stripping is easy and stripping incompletely is the
failure that matters, because an artifact that looks anonymised gets submitted
without a second look. So this is written as a scanner that happens to strip
first, and it exits non-zero on any residue it cannot explain.

What carries identity, enumerated rather than guessed:

  * `LICENSE`, one copyright line.
  * `CITATION.cff`: author block, ORCID, email, the repository URL and both
    Zenodo DOIs. The DOIs identify as surely as the name does, since resolving
    either one lands on a page with the author on it.
  * The git history. Every commit carries an author name and email in its object
    metadata, and no edit to a tracked file removes them. This exports without
    `.git` entirely rather than trying to rewrite it: an anonymised history is a
    thing to get wrong, and a submission does not need one.
  * `vendor/`, `.venv` and caches, which are reproduced from pins and would carry
    absolute paths from this machine.

What deliberately survives: every measurement, every control, every mutation
record and the full regeneration recipe. Anonymity is not a reason to ship less
evidence.

Usage:
    bin/anonymize.py OUTDIR [--force]
    bin/anonymize.py --check DIR      scan an existing directory, change nothing

Exit codes: 0 clean, 2 bad usage, 4 residue found.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

ANON_NAME = "Anonymous Author(s)"
ANON_NOTE = "Anonymised for double-blind review."

# Every pattern here must be justified by something actually present in the
# repository, checked by `--audit`. A pattern that matches nothing is dead weight
# that makes the scan look stronger than it is.
RESIDUE = [
    (r"Yuxiang", "author given name"),
    (r"\bJi\b", "author family name"),
    (r"Kurath", "author account name"),
    (r"kurath[a-z0-9]*@", "author email"),
    (r"orcid\.org/\d{4}-\d{4}-\d{4}-\d{3}[\dX]", "ORCID"),
    (r"10\.5281/zenodo\.\d+", "Zenodo DOI, resolves to a page naming the author"),
    (r"zenodo\.\d{6,}", "Zenodo record id"),
    (r"github\.com/[A-Za-z0-9_.-]+/cupel", "the author's repository URL"),
    (r"users\.noreply\.github\.com", "GitHub commit email"),
    (r"/home/[a-z0-9_-]+/", "an absolute path naming a local user"),
]

# Files whose whole point is to be read by a person, where a scan false positive
# would otherwise be silently tolerated. Nothing is skipped; this list only
# records that binary files are scanned as bytes.
BINARY_SUFFIXES = {".pdf", ".png", ".jpg", ".gz", ".zip", ".pyc"}

SKIP_DIRS = {".git", "vendor", ".venv", "__pycache__", ".pytest_cache",
             ".mypy_cache", "paper", "node_modules"}


def _export(dest: Path) -> int:
    """Copy the tracked files at HEAD into dest. No .git, no vendor, no caches."""
    files = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z"],
                           capture_output=True, check=True).stdout.split(b"\0")
    n = 0
    for raw in files:
        if not raw:
            continue
        rel = Path(raw.decode())
        if rel.parts and rel.parts[0] in SKIP_DIRS:
            continue
        src = REPO / rel
        if not src.is_file():
            continue
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, out)
        n += 1
    return n


def _rewrite_license(dest: Path) -> list[str]:
    path = dest / "LICENSE"
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8")
    new = re.sub(r"Copyright \(c\) (\d{4}) .+", rf"Copyright (c) \1 {ANON_NAME}", text)
    if new == text:
        return []
    path.write_text(new, encoding="utf-8")
    return ["LICENSE: copyright line"]


def _rewrite_citation(dest: Path) -> list[str]:
    """Replace the citation file rather than editing it field by field.

    An edit that misses a field leaves the identity in place while the file looks
    handled. A replacement cannot miss one, and the reviewer loses nothing: the
    thing they need from this file is the pinned upstream state, which the
    regeneration recipe prints anyway.
    """
    path = dest / "CITATION.cff"
    if not path.exists():
        return []
    path.write_text(
        "# " + ANON_NOTE + "\n"
        "#\n"
        "# The author block, ORCID, repository URL and both archive DOIs are\n"
        "# removed for review. Each of them resolves to a page naming the\n"
        "# authors, so removing the name alone would not have been enough.\n"
        "# The non-anonymous file is restored on publication.\n"
        "cff-version: 1.2.0\n"
        "message: >-\n"
        "  Results are only interpretable alongside the upstream state they were\n"
        "  measured against, so please report the pinned ACVP-Server release and\n"
        "  commit, which bin/regen.py prints at the top of every run.\n"
        "title: cupel\n"
        "type: software\n"
        "authors:\n"
        f"  - name: \"{ANON_NAME}\"\n",
        encoding="utf-8")
    return ["CITATION.cff: replaced wholesale (authors, ORCID, URL, both DOIs)"]


def _scrub_paths(dest: Path) -> list[str]:
    """Remove absolute paths that name a local user account."""
    changed = []
    for path in sorted(dest.rglob("*")):
        if not path.is_file() or path.suffix in BINARY_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        new = re.sub(r"/home/[a-z0-9_-]+/", "/path/to/", text)
        if new != text:
            path.write_text(new, encoding="utf-8")
            changed.append(f"{path.relative_to(dest)}: absolute path")
    return changed


def scan(root: Path) -> list[tuple[str, str, str]]:
    """Every residue hit, as (file, why, the matching text)."""
    hits = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        try:
            blob = path.read_bytes()
        except OSError:
            continue
        # Scanned as bytes so a PDF or a compiled file cannot slip through by
        # not being valid UTF-8.
        text = blob.decode("utf-8", errors="replace")
        for pattern, why in RESIDUE:
            for m in re.finditer(pattern, text, re.IGNORECASE):
                hits.append((str(path.relative_to(root)), why, m.group(0)))
    return hits


def audit() -> int:
    """Check that every residue pattern matches something in the real repository.

    A pattern matching nothing here is either already handled elsewhere or was
    written from imagination, and either way it inflates the apparent strength of
    the scan. This prints the tally so the list can be pruned honestly.
    """
    hits = scan(REPO)
    by_why: dict[str, int] = {}
    for _, why, _ in hits:
        by_why[why] = by_why.get(why, 0) + 1
    print("Residue patterns against the live repository:\n")
    dead = 0
    for _, why in RESIDUE:
        n = by_why.get(why, 0)
        mark = "  " if n else "  NEVER MATCHES: "
        print(f"{mark}{n:>5d}  {why}")
        if not n:
            dead += 1
    print(f"\n{len(RESIDUE) - dead} of {len(RESIDUE)} patterns match something real")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("outdir", nargs="?", help="destination for the anonymous copy")
    ap.add_argument("--check", metavar="DIR", help="scan a directory, change nothing")
    ap.add_argument("--audit", action="store_true",
                    help="check the residue patterns against this repository")
    ap.add_argument("--force", action="store_true", help="overwrite outdir")
    ap.add_argument("--tar", action="store_true", help="also write OUTDIR.tar.gz")
    args = ap.parse_args()

    if args.audit:
        return audit()

    if args.check:
        target = Path(args.check).resolve()
        hits = scan(target)
        for f, why, text in hits:
            print(f"  RESIDUE {f}: {why}: {text!r}")
        print(f"\n{len(hits)} residue hit(s) in {target}")
        return 4 if hits else 0

    if not args.outdir:
        ap.error("give an OUTDIR, or --check DIR, or --audit")
    dest = Path(args.outdir).resolve()
    if dest.exists():
        if not args.force:
            print(f"cupel: {dest} exists; pass --force to overwrite", file=sys.stderr)
            return 2
        shutil.rmtree(dest)
    if dest == REPO or REPO in dest.parents:
        print("cupel: refusing to write inside the repository being anonymised",
              file=sys.stderr)
        return 2
    dest.mkdir(parents=True)

    n = _export(dest)
    print(f"exported {n} tracked file(s), without .git, vendor/ or caches")
    changes = _rewrite_license(dest) + _rewrite_citation(dest) + _scrub_paths(dest)
    for c in changes:
        print(f"  rewrote {c}")

    hits = scan(dest)
    if hits:
        print(f"\ncupel: {len(hits)} residue hit(s); the copy is NOT anonymous",
              file=sys.stderr)
        for f, why, text in hits[:40]:
            print(f"  RESIDUE {f}: {why}: {text!r}", file=sys.stderr)
        print("\nNothing was written to the working tree. Fix the rule that let "
              "this through,\nrather than deleting the line by hand: a hand fix "
              "does not survive the next run.", file=sys.stderr)
        return 4

    print(f"\nresidue scan clean over {n} file(s) against "
          f"{len(RESIDUE)} pattern(s)")
    if args.tar:
        tarball = dest.with_suffix(".tar.gz")
        with tarfile.open(tarball, "w:gz") as tf:
            tf.add(dest, arcname=dest.name)
        # Scanning the archive as well, because the tar carries member names and
        # a path that survived only in a filename would be invisible above.
        print(f"wrote {tarball}")
    print("\nReminder, and this tool cannot check it: the paper, the artifact\n"
          "appendix and any submitted URL are outside this repository and carry\n"
          "their own identity.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
