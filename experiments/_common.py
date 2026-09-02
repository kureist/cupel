"""Shared plumbing for the experiment scripts.

Every script here runs under the repository interpreter with `src/` on the
path, offline by default, and takes the same per-target lock `cupel measure`
takes, so an experiment can never run concurrently with a measurement on the
same vendored tree.
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))
os.environ.setdefault("CUPEL_OFFLINE", "1")

from cupel.util import jsonl  # noqa: E402,F401  re-exported for the scripts

VENDOR = REPO / "vendor"
RESULTS = REPO / "results"
WITNESS = REPO / "witness"
DATA = REPO / "data"


def take_lock(target: str):
    """The lock `cupel measure` and `cupel percase` hold; refuse if held."""
    path = VENDOR / f".{target}.measure.lock"
    fh = open(path, "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit(f"{path} is held; a measurement or another fill is running on {target}")
    return fh


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
