#!/usr/bin/env python3
"""Resolve upstream ACVP-Server tags into pin blocks, for a human to check.

The three pins this project started with were transcribed by hand. That was
survivable for three and is not for eleven: `commit` is verified by every fetch,
because the content hash would not match otherwise, but `committed` and `subject`
are verified by nothing at all. A wrong date or a wrong subject line is invisible
to every control in the repository and would sit in the paper's own timeline.

So this asks upstream. For each tag it resolves the tag object, the commit it
points at, that commit's author date, and its subject line, and prints a
`[[acvp_server.releases]]` block.

It deliberately does not edit `data/pins.toml`. The pin file is the root of trust
for everything downstream, and a tool that rewrites it unattended is a tool that
can quietly repoint an experiment. Read the output, check it against the upstream
release page, and paste it.

Usage:
    bin/resolve_releases.py v1.1.0.36 v1.1.0.37 v1.1.0.38
    bin/resolve_releases.py --list            print the tags upstream publishes
    bin/resolve_releases.py --since 2024-10   resolve every tag published since

Network: one or two GETs per tag against api.github.com, unauthenticated, paced.
Set GITHUB_TOKEN to raise the rate limit if you hit it.

Exit codes: 0 ok, 2 bad usage, 4 a tag did not resolve.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = "https://api.github.com/repos/{repo}"
REPO = "usnistgov/ACVP-Server"

# Unauthenticated api.github.com allows 60 requests an hour, which is ample for a
# dozen tags and unforgiving if a loop runs away. The pacing is here so a mistake
# costs time instead of an hour-long block.
_MIN_INTERVAL_S = 0.5
_last = 0.0


def _get(url: str) -> object:
    global _last
    gap = time.monotonic() - _last
    if gap < _MIN_INTERVAL_S:
        time.sleep(_MIN_INTERVAL_S - gap)
    _last = time.monotonic()
    headers = {"User-Agent": "cupel", "Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def list_tags(repo: str) -> list[tuple[str, str]]:
    """Every published release, newest first, as (tag, published date)."""
    out = []
    for page in (1, 2):
        rows = _get(f"{API.format(repo=repo)}/releases?per_page=100&page={page}")
        if not rows:
            break
        for r in rows:
            out.append((r["tag_name"], (r.get("published_at") or "")[:10]))
    return out


def resolve(repo: str, tag: str) -> dict:
    """The commit a tag names, with its date and subject, read from upstream."""
    ref = _get(f"{API.format(repo=repo)}/commits/{tag}")
    sha = ref["sha"]
    commit = ref["commit"]
    # The author date, not the committer date: a rebase or a re-tag moves the
    # committer date and the paper's timeline should follow when the work was
    # done. Both are recorded upstream; this picks one and says which.
    when = commit["author"]["date"]
    subject = (commit["message"] or "").strip().splitlines()[0] if commit.get("message") else ""
    return {"tag": tag, "commit": sha, "committed": when, "subject": subject}


def _toml_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def render(rec: dict) -> str:
    """One pin block. `id` keeps the rYYYY-MM-DD convention so that lexical order
    and chronological order agree, which three separate places in this codebase
    quietly rely on."""
    day = rec["committed"][:10]
    return (
        "[[acvp_server.releases]]\n"
        f'id = "r{day}"\n'
        f'tag = "{_toml_escape(rec["tag"])}"\n'
        f'commit = "{rec["commit"]}"\n'
        f'committed = "{rec["committed"]}"\n'
        f'subject = "{_toml_escape(rec["subject"])}"\n'
        'note = ""\n'
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tags", nargs="*", help="tag names to resolve")
    ap.add_argument("--repo", default=REPO)
    ap.add_argument("--list", action="store_true", help="print published tags and dates")
    ap.add_argument("--since", metavar="YYYY-MM",
                    help="resolve every published tag from this month onward")
    args = ap.parse_args()

    try:
        if args.list:
            for tag, when in list_tags(args.repo):
                print(f"  {when}  {tag}")
            return 0

        tags = list(args.tags)
        if args.since:
            tags += [t for t, when in list_tags(args.repo) if when and when[:7] >= args.since]
        if not tags:
            ap.error("name at least one tag, or pass --since or --list")

        # Oldest first, so the emitted blocks are in the order the file keeps.
        resolved = sorted((resolve(args.repo, t) for t in dict.fromkeys(tags)),
                          key=lambda r: r["committed"])
    except urllib.error.HTTPError as exc:
        print(f"resolve_releases: {exc.code} from upstream: {exc.url}", file=sys.stderr)
        if exc.code == 403:
            print("  Rate limited. Set GITHUB_TOKEN and retry.", file=sys.stderr)
        return 4
    except (urllib.error.URLError, KeyError, IndexError) as exc:
        print(f"resolve_releases: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 4

    for rec in resolved:
        print(render(rec))

    ids = [f"r{r['committed'][:10]}" for r in resolved]
    if len(set(ids)) != len(ids):
        print("# WARNING: two tags resolve to the same day, so their ids collide.\n"
              "# Give one of them a distinguishing id by hand.", file=sys.stderr)
    print(f"# {len(resolved)} block(s). Nothing was written: check each against the\n"
          f"# upstream release page before pasting into data/pins.toml.",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
