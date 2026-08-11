"""The vector lock: what was fetched, from where, and what it hashed to.

`data/vectors/lock.toml` is committed; the blobs it names are not. Together with
data/pins.toml it makes a run reproducible from committed inputs alone, and it
makes upstream tampering visible: a pinned commit that returns different bytes
fails loudly instead of quietly changing a measurement.
"""

from __future__ import annotations


from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import fetch as fetchmod
from . import pins as pinsmod

LOCK = pinsmod.REPO / "data" / "vectors" / "lock.toml"


@dataclass(frozen=True)
class Entry:
    release: str
    commit: str
    path: str
    digest: str
    n_bytes: int
    fetched_utc: str

    @property
    def key(self) -> tuple[str, str]:
        return (self.release, self.path)


class EntryMap(dict):
    """The lock, in memory, remembering where it came from.

    A plain dict would do for the reading, and the reason this exists is the
    writing. Every command loads the lock, fetches, and saves at the end, so any
    exception in between discarded the whole invocation's downloads: the bytes
    sat in the content-addressed cache with nothing recording which
    (release, path) they answered, so the next run paid for them again. Survivable
    at three releases, not at eleven, where a single absent path mid-sweep throws
    away hundreds of megabytes.

    Every map handed out by `load` registers here, and `main` flushes them all in
    a finally. Saving on the way out is safe because an entry is added only after
    its digest is verified, so a partial lock is a smaller true lock and never a
    wrong one.
    """

    def __init__(self, path: Path):
        super().__init__()
        self.path = path
        # Paths upstream does not have at a given release. Recorded because the
        # series needs it: the vector directory set grew from five to ten, and a
        # clause whose directory did not exist at a release is NOT_PRESENT, which
        # is a different fact from measured and empty. Kept in the lock rather
        # than a sibling file because the lock is already the record of what
        # upstream held at each pin, and absence is part of that record.
        self.absent: set[tuple[str, str]] = set()


_OPEN: list[EntryMap] = []


def save_all() -> int:
    """Write every lock loaded in this process. Returns how many files were written."""
    written = 0
    for entries in _OPEN:
        try:
            save(entries, entries.path)
            written += 1
        except OSError:
            # A failure to save must not mask the error that is already on its
            # way out of main().
            pass
    return written


def load(path: str | Path = LOCK) -> dict[tuple[str, str], Entry]:
    import tomllib

    p = Path(path)
    out = EntryMap(p)
    _OPEN.append(out)
    if not p.exists():
        return out
    data = tomllib.loads(p.read_text(encoding="utf-8"))
    for row in data.get("absent", []):
        out.absent.add((row["release"], row["path"]))
    for row in data.get("entry", []):
        e = Entry(
            release=row["release"],
            commit=row["commit"],
            path=row["path"],
            digest=row["sha256"],
            n_bytes=row["bytes"],
            fetched_utc=row.get("fetched_utc", ""),
        )
        out[e.key] = e
    return out


def _toml_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def save(entries: dict[tuple[str, str], Entry], path: str | Path = LOCK) -> int:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Fetched upstream files, by pinned release. Generated, do not hand-edit.",
        "#",
        "# Blobs themselves are never committed. This file plus data/pins.toml",
        "# reproduces them, and the recorded hash proves what was run even if",
        "# upstream force-pushes or edits a file in place.",
        "#",
        "# Regenerate with:  python -m cupel vectors fetch --release all",
        "#",
        "# An [[absent]] block records a path upstream does not have at that",
        "# release. That is data, not a failure: the vector directory set grew",
        "# from five to ten across the pinned series.",
        "",
    ]
    for release, path in sorted(getattr(entries, "absent", ())):
        lines += [
            "[[absent]]",
            f'release = "{_toml_escape(release)}"',
            f'path    = "{_toml_escape(path)}"',
            "",
        ]
    for key in sorted(entries):
        e = entries[key]
        lines += [
            "[[entry]]",
            f'release     = "{_toml_escape(e.release)}"',
            f'commit      = "{e.commit}"',
            f'path        = "{_toml_escape(e.path)}"',
            f'sha256      = "{e.digest}"',
            f"bytes       = {e.n_bytes}",
            f'fetched_utc = "{e.fetched_utc}"',
            "",
        ]
    p.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return len(entries)


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ensure_optional(release_id: str, path: str, entries: dict,
                    repo: str | None = None) -> bytes | None:
    """Like `ensure`, but returns None when upstream has no such path.

    For callers that iterate the vector directories over a series of releases,
    where an absent directory is the expected answer and not an error. The
    absence is recorded on the entry map so it survives into the lock and can be
    read back by the analysis, which needs to tell NOT_PRESENT from ABSENT.
    """
    key = (release_id, path)
    if key in getattr(entries, "absent", ()):
        return None
    try:
        return ensure(release_id, path, entries, repo)
    except fetchmod.NotPresent:
        if hasattr(entries, "absent"):
            entries.absent.add(key)
        return None


def ensure(release_id: str, path: str, entries: dict, repo: str | None = None) -> bytes:
    """Fetch one pinned file, verifying against the lock and recording it if new."""
    rel = pinsmod.release(release_id)
    repo = repo or pinsmod.acvp_repo()
    key = (release_id, path)
    known = entries.get(key)
    blob, data = fetchmod.fetch(repo, rel.commit, path, expect=known.digest if known else None)
    if known is None:
        entries[key] = Entry(
            release=release_id,
            commit=rel.commit,
            path=path,
            digest=blob.digest,
            n_bytes=blob.n_bytes,
            fetched_utc=now_utc(),
        )
    return data


def ensure_source(key: str, repo: str, commit: str, path: str, entries: dict) -> bytes:
    """Fetch a pinned file from a repository other than ACVP-Server.

    The clause denominator is derived from cryptol-specs, which is pinned the
    same way and must be hash-verified the same way. `key` names the pseudo
    release the entry is filed under, so one lock covers every upstream source.
    """
    lookup = (key, path)
    known = entries.get(lookup)
    blob, data = fetchmod.fetch(repo, commit, path, expect=known.digest if known else None)
    if known is None:
        entries[lookup] = Entry(
            release=key, commit=commit, path=path,
            digest=blob.digest, n_bytes=blob.n_bytes, fetched_utc=now_utc(),
        )
    return data
