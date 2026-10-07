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
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

ANON_NAME = "Anonymous Author(s)"
ANON_NOTE = "Anonymised for double-blind review."

# The name the review copy carries. It matches \toolname in the manuscript's
# anonymous identity block, so the artifact and the paper agree on what the tool
# is called, and it appears nowhere in the public repository, so searching it
# finds nothing that leads back to an account.
ANON_PROJECT = "acvpmeter"

# One fixed timestamp for every exported file. Chosen for having no relation to
# this project: mtimes carried through export gave a full working-hours profile,
# and the tracked build logs put a local UTC offset beside it, which turns that
# profile into local wall-clock time.
FIXED_MTIME = 1000000000


def project_name() -> str:
    """The package name, discovered from `src/` and written down nowhere here.

    The public name is identity in the sense that matters: one search of it lands
    on the repository and, from there, on the archive record that carries a legal
    name. So this file must not contain it, for the same reason it does not
    contain the author's name. An earlier version of this tool hardcoded that and
    then correctly refused to export itself.

    Exactly one package is expected. Guessing between several would be a silent
    choice about what gets renamed, and a partial rename is the failure this
    whole file exists to prevent.
    """
    src = REPO / "src"
    names = sorted(p.name for p in src.iterdir()
                   if p.is_dir() and (p / "__init__.py").is_file()) if src.is_dir() else []
    if len(names) != 1:
        raise SystemExit(
            f"anonymize: expected exactly one package under {src}, found {names}. "
            f"Refusing to guess which one to rename.")
    return names[0]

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
    # The trailing slash used to be required, so `/home/<user>` at the end of a
    # sentence, `~<user>/` and a Windows path all passed. A home path is worth
    # catching in every form it is written in, since each one names the account.
    (r"/home/[a-z0-9_-]+", "an absolute path naming a local user"),
    (r"~[a-z0-9_-]+/", "a home shortcut naming a local user"),
    (r"[A-Za-z]:\\+Users\\+[A-Za-z0-9_-]+", "a Windows path naming a local user"),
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
             "name", "software", "author", "authors", "type", "title"}
    return {tok for tok in found if tok.lower() not in noise}


def residue_patterns() -> list[tuple[str, str]]:
    out = [(r"\b" + re.escape(tok) + r"\b", "an identity token found in this repository")
           for tok in sorted(identity_tokens())]
    # The project name used to sit in the `noise` set above, which forbade the
    # scanner from ever reporting it, and it survived 191 times across 49 exported
    # files including the package directory and the README's first line. One
    # search of it reaches the public repository and the archive record behind it,
    # which is the same distance as the author's name and was the only one of the
    # two the scan was told to ignore.
    #
    # No word boundary on the right: the name also occurs as `<name>_community`,
    # `<name>-driver` and an upper-case environment-variable prefix, and a
    # boundary would have passed every one of those.
    out.append((r"\b" + re.escape(project_name()),
                "the public project name, which searches to the repository and "
                "to the archive record naming the author"))
    return out + GENERIC


# Files whose whole point is to be read by a person, where a scan false positive
# would otherwise be silently tolerated. Nothing is skipped; this list only
# records that binary files are scanned as bytes.
BINARY_SUFFIXES = {".pdf", ".png", ".jpg", ".gz", ".zip", ".pyc"}

SKIP_DIRS = {".git", "vendor", ".venv", "__pycache__", ".pytest_cache",
             ".mypy_cache", "paper", "node_modules",
             # CI configuration is infrastructure and not evidence, and this
             # repository's carries its own history in comments: a banned term
             # reaching the public history, a force-push, a rewrite, a recreated
             # repository. HISTORY-REWRITE.md was dropped below for saying
             # exactly that, and dropping it while shipping the workflow that
             # narrates the same events was a distinction with no effect.
             ".github"}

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

    # The vocabulary firewall, and everything that explains it.
    #
    # This is the sharpest thing in the tree and it shipped for months. The
    # scanner's own docstring states that its purpose is to keep this work from
    # citing "a separate body of work", that the forbidden terms are unsalted
    # sha256 over short natural-language strings, and that an audit recovered
    # half of them from an ordinary word list in about a second. The digests
    # themselves shipped beside it in `data/namecheck.toml`.
    #
    # So the review copy handed a reviewer the existence of a concealed second
    # project, the admission that the terms naming it are cheap to recover, and
    # the file to recover them from. The other project is itself an anonymous
    # submission, and linking two anonymous submissions is the exact harm the
    # firewall exists to prevent. It stays in the public repository, where it
    # does its job; the review copy is the one place it is the leak.
    "namecheck.py": "states that a separate body of work exists and must not be cited",
    "namecheck.toml": "the forbidden terms, as digests its own tool calls cheap to reverse",
    "test_namecheck.py": "exercises the firewall and describes what it protects",
    "CONTRIBUTING.md": "its vocabulary section explains the firewall and why it exists",

    # The anonymiser is a map of the anonymisation. It names where identity
    # lives in this repository, what was stripped from the copy the reader is
    # holding, and that an earlier version of itself leaked. A reviewer needs
    # none of it to reproduce a result, and it tells anyone inclined to look
    # exactly where to start.
    "anonymize.py": "describes where identity lives and what was removed from this copy",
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
        f"title: {ANON_PROJECT}\n"
        "type: software\n"
        "authors:\n"
        f"  - name: \"{ANON_NAME}\"\n",
        encoding="utf-8")
    return ["CITATION.cff: replaced wholesale (authors, ORCID, URL, both DOIs)"]


def _scrub_paths(dest: Path) -> list[str]:
    """Remove absolute paths that name a local user account."""
    # The placeholders are bracketed so they do not match the patterns that
    # produced them. Writing `~user/` here made this file fail its own scan, which
    # is the correct behaviour from the scanner and the wrong text to leave for
    # it to find.
    subs = [(r"/home/[a-z0-9_-]+", "/path/to"),
            (r"~[a-z0-9_-]+/", "~<user>/"),
            (r"[A-Za-z]:\\+Users\\+[A-Za-z0-9_-]+", r"C:\\Users\\<user>")]
    changed = []
    for path in sorted(dest.rglob("*")):
        if not path.is_file() or path.suffix in BINARY_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        new = text
        for pattern, replacement in subs:
            new = re.sub(pattern, replacement, new)
        if new != text:
            path.write_text(new, encoding="utf-8")
            changed.append(f"{path.relative_to(dest)}: absolute path")
    return changed


# Where a defect was found, without saying who found it.
#
# Eight comments recorded that a defect was caught by artifact evaluation. That
# provenance is a real strength of this tree and it stays in the public
# repository. In a review copy it reads as an Artifact Evaluation Committee
# having seen this work before, which tells a double-blind reviewer they are
# holding a resubmission. The defect and the fix survive here; only the
# attribution goes.
#
# Written out one at a time rather than matched by pattern, because each sentence
# joins differently and a clause cut by regex leaves prose worse than the
# disclosure it removed. One case keeps its attribution in substance: the witness
# values were confirmed by someone other than us, and "corroboration by a third
# party" is the claim being made, so only the occasion is dropped.
#
# Applied before the package rename, so these read in the source repository's
# spelling. Each must match exactly once: a comment reworded upstream fails the
# export rather than quietly shipping with its attribution intact.
PROVENANCE_SUBS = [
    ("src/cupel/cli/main.py",
     "release's rows. Artifact evaluation found exactly that: the README recipe",
     "release's rows. That is what happened: the README recipe"),
    ("src/cupel/cli/main.py",
     "reproduce, which is the project's own rule broken at a gate. Found by\n"
     "    artifact evaluation.",
     "reproduce, which is the project's own rule broken at a gate."),
    ("data/pins.toml",
     "# instructions. Found by artifact evaluation.",
     "# instructions."),
    ("bin/selfcheck.py",
     "file with one release's rows. Artifact evaluation found it by following the\n"
     "    README recipe: `clauses disposition` truncated derivation_d3.jsonl,",
     "file with one release's rows. The README recipe did exactly that:\n"
     "    `clauses disposition` truncated derivation_d3.jsonl,"),
    ("tests/unit/test_predicates.py",
     "Artifact evaluation observed that the suite covered utilities and the vocabulary\n"
     "firewall and nothing that produces a number in the paper.",
     "The suite once covered utilities and tooling and nothing that produces a\n"
     "number in the paper."),
    ("README.md",
     "Artifact evaluation found this undocumented: the order had to be reconstructed",
     "This went undocumented: the order had to be reconstructed"),
    ("witness/PROVENANCE.toml",
     "# regenerates it from committed data. Artifact evaluation found that two of the",
     "# regenerates it from committed data. Two of the"),
    ("witness/PROVENANCE.toml",
     "verifier rejecting and the mutant accepting, were independently confirmed during\n"
     "artifact evaluation by decoding the committed signature and by linking a",
     "verifier rejecting and the mutant accepting, were independently confirmed by\n"
     "decoding the committed signature and by linking a"),
]


def _strip_provenance(dest: Path) -> list[str]:
    """Remove the attribution from comments that record who caught a defect."""
    changed = []
    for rel, old, new in PROVENANCE_SUBS:
        path = dest / rel
        if not path.exists():
            raise SystemExit(f"anonymize: {rel} is not in the export, so its "
                             f"provenance rewrite cannot be applied")
        text = path.read_text(encoding="utf-8")
        n = text.count(old)
        if n != 1:
            raise SystemExit(
                f"anonymize: expected exactly one match in {rel} for "
                f"{old[:56]!r}, found {n}. The comment was reworded upstream; "
                f"update the rewrite rather than dropping it, or the review copy "
                f"ships the attribution.")
        path.write_text(text.replace(old, new), encoding="utf-8")
        changed.append(f"{rel}: attribution stripped from a provenance comment")
    return changed


def _rename_project(dest: Path, old: str, new: str) -> list[str]:
    """Rename the package throughout the export, in contents and in path names.

    Both halves are required and the second is the one that gets forgotten. A
    rewrite of file contents alone leaves `src/<old>/` standing in the directory
    listing, which is the first thing a reviewer sees and is enough on its own.

    Case is preserved rather than flattened, because the name occurs as an
    upper-case environment-variable prefix as well as in prose and in imports,
    and a flattened rename would produce a tree that does not run.

    Paths are renamed deepest first, so renaming a parent cannot invalidate a
    child path that has not been visited yet.
    """
    def swap(text: str) -> str:
        def repl(m: re.Match) -> str:
            s = m.group(0)
            if s.isupper():
                return new.upper()
            if s[0].isupper():
                return new.capitalize()
            return new
        return re.sub(re.escape(old), repl, text, flags=re.IGNORECASE)

    changed = []
    for path in sorted(dest.rglob("*")):
        if not path.is_file() or path.suffix in BINARY_SUFFIXES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        renamed = swap(text)
        if renamed != text:
            path.write_text(renamed, encoding="utf-8")
            changed.append(f"{path.relative_to(dest)}: project name in contents")

    for path in sorted(dest.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        if old.lower() in path.name.lower():
            target = path.with_name(swap(path.name))
            path.rename(target)
            changed.append(f"{path.relative_to(dest)}: renamed to {target.name}")
    return changed


def _normalise_metadata(dest: Path) -> list[str]:
    """One timestamp and two modes for everything, so the tree carries no habits.

    `shutil.copy2` preserved every mtime, which gave a working-hours profile over
    the whole export. That is not an identity by itself, and beside a UTC offset
    it becomes local wall-clock time for the person who made the commits.
    """
    n = 0
    for path in sorted(dest.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        executable = path.is_dir() or (path.stat().st_mode & 0o111)
        path.chmod(0o755 if executable else 0o644)
        os.utime(path, (FIXED_MTIME, FIXED_MTIME))
        n += 1
    os.utime(dest, (FIXED_MTIME, FIXED_MTIME))
    return [f"normalised mtime and mode on {n} path(s)"]


# An upstream tracker number, excluding an HTML numeric entity: `&#8220;` is a
# left quotation mark and matched this until the lookbehind was added.
TRACKER_ID = re.compile(r"(?<!&)#(\d{2,5})\b")


def declared_identifiers() -> set[str]:
    """Tracker numbers `data/priorart.toml` accounts for, each with a reporter.

    Every row there names who filed the thing it cites, and all of them are third
    parties. A number in the tree that this does not cover is therefore either a
    filing of ours or an undeclared citation, and both want a human to look.
    """
    path = REPO / "data" / "priorart.toml"
    if not path.exists():
        return set()
    return set(TRACKER_ID.findall(path.read_text(encoding="utf-8")))


def _redact_experiment_trackers(dest: Path) -> list[str]:
    """Withhold undeclared tracker numbers in the review-window notes.

    The notes under experiments/ record the upstream state at the time each
    fill was registered, and that record names our own filings and the pull
    request implementing one of them. The scan below exists so that a human
    looks at every such number; for these files the human looked, and the
    right export is the note with the number withheld. The repository keeps
    the note as registered. Scoped to experiments/ so that a number anywhere
    else still stops the export.
    """
    declared = declared_identifiers()
    changes = []
    base = dest / "experiments"
    if not base.is_dir():
        return changes
    for path in sorted(base.rglob("*.md")):
        text = path.read_text(encoding="utf-8")
        new = TRACKER_ID.sub(lambda m: m.group(0) if m.group(1) in declared else "#[withheld]", text)
        if new != text:
            path.write_text(new, encoding="utf-8")
            changes.append(f"rewrote {path.relative_to(dest)}: undeclared tracker number withheld")
    return changes


def undeclared_identifiers(root: Path, files: list[Path]) -> list[tuple[str, str, str]]:
    """Tracker numbers no declared input explains.

    This closes a gap that a residue scan structurally cannot see. An issue
    number is not identity: it is a public integer, and the project's own
    reasoning is that citing someone else's costs nothing. Ours is different,
    because the tracker prints the filing account in the issue header, and the
    tree also ships the repository slug, so the two compose into a URL that ends
    on an account and then on a name.

    That is what happened. A comment in the prior-art generator used one of our
    own filings as its worked example for escaping a LaTeX hash, and it was the
    only occurrence in the export, unexplained by any data file. The manuscript
    gate greps for exactly that number, and it was scoped to the rendered PDF, so
    nothing looked at the artifact.

    Allowlist rather than blocklist, deliberately. A blocklist would have to name
    our filings in a file that ships, which is the leak again. This asks instead
    which numbers a declared input accounts for, and reports the rest.
    """
    declared = declared_identifiers()
    out = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for m in TRACKER_ID.finditer(text):
            if m.group(1) not in declared:
                out.append((str(path.relative_to(root)),
                            "an upstream tracker number data/priorart.toml does "
                            "not declare, so nothing here says who filed it",
                            m.group(0)))
    return out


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
    hits: list[tuple[str, str, str]] = []
    scanned: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue

        # The path is scanned as well as the contents. Nothing here ever looked
        # at a name, so a package directory carrying the project name, or a file
        # named after its author, was invisible to a scan that reported clean:
        # the contents rewrite would pass and `src/<name>/` would ship anyway.
        for pattern, why in patterns:
            for m in re.finditer(pattern, str(rel), re.IGNORECASE):
                hits.append((str(rel), why + ", in the path", m.group(0)))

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
        scanned.append(path)
    return hits + undeclared_identifiers(root, scanned)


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
    ap.add_argument("--zip", action="store_true",
                    help="also write OUTDIR.zip, which is what the archival hosts take")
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

    # This guard runs BEFORE the delete, which is the only order that makes it a
    # guard. It used to run after, so `anonymize.py <the repo> --force` deleted
    # the repository and then printed its refusal to touch it.
    if dest == REPO or REPO in dest.parents or dest in REPO.parents:
        print("anonymize: refusing to write inside or above the repository "
              "being anonymised", file=sys.stderr)
        return 2
    if dest.exists():
        if not args.force:
            print(f"anonymize: {dest} exists; pass --force to overwrite",
                  file=sys.stderr)
            return 2
        shutil.rmtree(dest)
    dest.mkdir(parents=True)

    n = _export(dest)
    print(f"exported {n} tracked file(s), without .git, vendor/ or caches")
    # Order matters. The rename runs after the two file rewrites, so the citation
    # file it writes is renamed too, and before the metadata pass, so the files it
    # touches still get one timestamp.
    changes = (_rewrite_license(dest) + _rewrite_citation(dest) + _scrub_paths(dest)
               + _strip_provenance(dest)
               + _redact_experiment_trackers(dest)
               + _rename_project(dest, project_name(), ANON_PROJECT)
               + _normalise_metadata(dest))
    print(f"  {len(changes)} rewrite(s); showing the first 12")
    for c in changes[:12]:
        print(f"  rewrote {c}")

    hits = scan(dest)
    if hits:
        print(f"\nanonymize: {len(hits)} residue hit(s); the copy is NOT anonymous",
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
        # Appending rather than replacing a suffix: `with_suffix` treats
        # everything after the last dot as one, so an outdir named `mirror.v2`
        # became `mirror.tar.gz` and silently overwrote a different archive.
        tarball = dest.parent / (dest.name + ".tar.gz")

        def _member(ti: tarfile.TarInfo) -> tarfile.TarInfo:
            """Zero every per-member field that names this machine.

            The archive used to carry `uname` and `gname` for the local account
            on all 183 members, so the tarball named the user even though the
            files inside it did not.
            """
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            ti.mtime = FIXED_MTIME
            return ti

        with tarfile.open(tarball, "w:gz") as tf:
            tf.add(dest, arcname=ANON_PROJECT, filter=_member)
        print(f"wrote {tarball}")

    if args.zip:
        # Figshare and the other permanent hosts take a zip, so the archive that
        # carries the second review URL is built here rather than by hand beside
        # this tool. Hand-building it would put the one artefact a reviewer
        # downloads outside the residue gate, which is the failure this file
        # exists to prevent.
        #
        # ZipInfo does not carry a user name the way tar does, and it defaults to
        # the file mtime, so every member is stamped with the same fixed time as
        # the tree. `date_time` has no timezone field, which is why the timezone
        # cannot leak here even though it could through the tarball.
        zipname = dest.parent / (dest.name + ".zip")
        stamp = time.gmtime(FIXED_MTIME)[:6]
        n_members = 0
        with zipfile.ZipFile(zipname, "w", zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(dest.rglob("*")):
                if not path.is_file():
                    continue
                arc = Path(ANON_PROJECT) / path.relative_to(dest)
                info = zipfile.ZipInfo(str(arc), date_time=stamp)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = 0o644 << 16
                zf.writestr(info, path.read_bytes())
                n_members += 1
        size = zipname.stat().st_size
        print(f"wrote {zipname} ({n_members} members, {size / 1_000_000:.1f} MB)")
    # The Open Science appendix states the review copy's size and file count, and
    # a reviewer checks them against what they received. Those two numbers moved
    # the moment this file's skip list grew, and the paper said 148 files and
    # 20 MB against an export of 145 and 18. Printed here so the drift is visible
    # at the moment it is caused.
    total = sum(p.stat().st_size for p in dest.rglob("*") if p.is_file())
    print(f"\nOpen Science appendix must say: {n} files, about "
          f"{total / 1_000_000:.0f} MB. Check it against the manuscript.")
    print("\nReminder, and this tool cannot check it: the paper, the artifact\n"
          "appendix and any submitted URL are outside this repository and carry\n"
          "their own identity.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
