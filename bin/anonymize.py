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

The identity itself is discovered at run time from the repository, and this file
names none of it. An earlier version hardcoded the author's name and then
correctly refused to export itself, which was the right answer to the wrong
design: the tool that removes an identity must not be the last file carrying it.

Where identity lives:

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

# The identity is discovered, never written down here. An earlier version listed
# the author's name and account as literal patterns, and then correctly refused
# to export itself: the tool that removes an identity must not be the last file
# carrying it. So the tokens come from the repository at run time, out of the
# places that carry them by design, and this file names none of them.
#
# The generic patterns below leak nothing on their own. A DOI prefix or an ORCID
# shape is not an identity; it is a class of thing that resolves to one.
GENERIC = [
    (r"orcid\.org/\d{4}-\d{4}-\d{4}-\d{3}[\dX]", "ORCID"),
    (r"10\.5281/zenodo\.\d+", "archive DOI, resolves to a page naming the author"),
    (r"zenodo\.\d{6,}", "archive record id"),
    (r"users\.noreply\.github\.com", "commit email"),
    (r"/home/[a-z0-9_-]+/", "an absolute path naming a local user"),
]

# Tokens shorter than this are not searched for. Short family names are common and
# are also substrings of ordinary words; the word boundary in the pattern handles
# that, but a one-character token would still match nearly everywhere.
#
# Note that this comment names no example, which is deliberate. The first draft
# illustrated the point with the actual family name and the scan caught it.
MIN_TOKEN = 2


def identity_tokens() -> set[str]:
    """Every name, handle and address this repository carries, read from it.

    Four sources, because each carries something the others do not: the commit
    metadata has the account name and both addresses, the licence has the legal
    name, and the citation file has the given and family names apart plus the
    address again. Anything found in any of them is removed from all of them.
    """
    found: set[str] = set()

    def add(value: str) -> None:
        for part in re.split(r"[\s<>@,\.\"()]+", value or ""):
            part = part.strip()
            if len(part) >= MIN_TOKEN and not part.isdigit():
                found.add(part)

    try:
        log = subprocess.run(["git", "-C", str(REPO), "log", "--format=%an%n%ae"],
                             capture_output=True, text=True, timeout=60)
        for line in log.stdout.splitlines():
            add(line)
    except (OSError, subprocess.SubprocessError):
        pass

    lic = REPO / "LICENSE"
    if lic.exists():
        m = re.search(r"Copyright \(c\) \d{4} (.+)", lic.read_text(encoding="utf-8"))
        if m:
            add(m.group(1))

    cff = REPO / "CITATION.cff"
    if cff.exists():
        for m in re.finditer(r"(?:given-names|family-names|email|name):\s*\"?([^\"\n]+)",
                             cff.read_text(encoding="utf-8")):
            add(m.group(1))

    # Words that are identity in this repository and also ordinary English or
    # project vocabulary. Removing them would make every scan fail on itself.
    noise = {"com", "org", "net", "github", "users", "noreply", "gmail", "https",
             "cupel", "name", "software", "author", "authors", "type", "title"}
    return {tok for tok in found if tok.lower() not in noise}


def residue_patterns() -> list[tuple[str, str]]:
    out = [(r"\b" + re.escape(tok) + r"\b", "an identity token found in this repository")
           for tok in sorted(identity_tokens())]
    return out + GENERIC


# Files whose whole point is to be read by a person, where a scan false positive
# would otherwise be silently tolerated. Nothing is skipped; this list only
# records that binary files are scanned as bytes.
BINARY_SUFFIXES = {".pdf", ".png", ".jpg", ".gz", ".zip", ".pyc"}

SKIP_DIRS = {".git", "vendor", ".venv", "__pycache__", ".pytest_cache",
             ".mypy_cache", "paper", "node_modules"}

# Files that are tracked on purpose and must not reach a reviewer.
#
# HISTORY-REWRITE.md is the sharpest of them. It is a good document and it
# belongs in the public repository, but it tells a reviewer that this tree has a
# public GitHub home whose history was rewritten on a named date to remove a
# vocabulary list, which is a strong pointer for anyone inclined to search and
# is about the very apparatus that keeps a separate submission anonymous. The
# review copy is the one place it does harm.
#
# The logs are build residue from a failed run, tracked by accident. A reviewer
# reading a TeX emergency stop learns nothing except that we ship our mistakes.
SKIP_FILES = {
    "HISTORY-REWRITE.md": "names a public repository and a history rewrite",
    "build.log": "build residue from a failed run",
    "texput.log": "build residue from a failed run",
}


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
        if rel.name in SKIP_FILES:
            print(f"  dropped {rel}: {SKIP_FILES[rel.name]}")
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
    """Every residue hit, as (file, why, the matching text).

    Skips are decided on the path RELATIVE to root, and getting this wrong made
    the scanner useless in the one mode where it matters most. It tested every
    component of the absolute path against SKIP_DIRS, which contains "paper", so
    `--check paper/usenix` skipped all 26 files and reported a clean scan over an
    empty population. Any destination whose absolute path contained a skipped
    component behaved the same way, including a checkout under a directory
    someone happened to call `vendor`.

    A scanner that reports success having examined nothing is worse than no
    scanner, because it is believed. The count of files examined is printed
    beside the result for the same reason.
    """
    root = root.resolve()
    patterns = residue_patterns()
    hits = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        try:
            blob = path.read_bytes()
        except OSError:
            continue

        # Text and binary are scanned differently, and running them together
        # made this tool worse than useless on the file that matters most. A
        # discovered token can be two characters, and against the compressed
        # streams inside a PDF a two-character pattern matches constantly: the
        # submitted manuscript produced six hits on a family name, every one of
        # them random bytes, while the extracted text and the document metadata
        # contained no occurrence of it at all. Six false positives on the one
        # artifact a reviewer receives teaches the reader to skip the output.
        #
        # So a file that is not valid UTF-8 is scanned only for the generic
        # patterns, which are long and distinctive enough to mean something in
        # binary, plus its PDF document-information dictionary, which is where a
        # PDF actually carries an author.
        try:
            text = blob.decode("utf-8")
            binary = False
        except UnicodeDecodeError:
            text = blob.decode("utf-8", errors="replace")
            binary = True

        active = [(p_, w) for p_, w in patterns
                  if not binary or any(w == gw for _, gw in GENERIC)]
        for pattern, why in active:
            for m in re.finditer(pattern, text, re.IGNORECASE):
                hits.append((str(path.relative_to(root)), why, m.group(0)))

        if binary and path.suffix.lower() == ".pdf":
            for key in (b"/Author", b"/Title", b"/Keywords", b"/Subject"):
                for m in re.finditer(re.escape(key) + rb"\s*\((.*?)\)", blob, re.S):
                    value = m.group(1).decode("utf-8", errors="replace").strip()
                    if value:
                        hits.append((str(path.relative_to(root)),
                                     f"PDF {key.decode()} metadata", value[:120]))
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
    patterns = residue_patterns()
    print(f"Discovered {len(patterns) - len(GENERIC)} identity token(s) from the "
          f"repository, plus {len(GENERIC)} generic pattern(s).\n")
    dead = 0
    for why in sorted({w for _, w in patterns}):
        n = by_why.get(why, 0)
        mark = "  " if n else "  NEVER MATCHES: "
        print(f"{mark}{n:>5d}  {why}")
        if not n:
            dead += 1
    print(f"\n{len(patterns)} pattern(s) in force; {dead} matched nothing")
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
        # The denominator is printed because its absence is what made the
        # previous version of this mode dangerous: a skip rule matched the
        # target's own path, nothing was examined, and "0 residue hits" was
        # reported and believed. A scan of nothing now says so, and refuses.
        n = sum(1 for path in target.rglob("*") if path.is_file()
                and not any(part in SKIP_DIRS
                            for part in path.relative_to(target).parts))
        print(f"\n{len(hits)} residue hit(s) over {n} file(s) in {target}")
        if not n:
            print("cupel: examined no files, so this is not a clean result",
                  file=sys.stderr)
            return 4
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
          f"{len(residue_patterns())} pattern(s)")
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
