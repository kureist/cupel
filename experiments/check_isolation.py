#!/usr/bin/env python3
"""Fail if an experiment has touched anything it must not.

Three checks: the canonical directories are clean in git; no file under
experiments/ carries an em-dash; no script under experiments/ imports the
canonical writers (a fill that reaches for cmd_matrix or the differential
merge is one step from rewriting results/).

Exit 0 clean, 1 otherwise.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HERE = REPO / "experiments"
CANONICAL = ["results", "witness", "data"]
FORBIDDEN_IMPORTS = re.compile(
    r"from cupel\.cli\.main import|import cupel\.cli\.main|cmd_matrix\(|cmd_differential\(")


def main() -> int:
    problems = []
    dirty = subprocess.run(["git", "status", "--porcelain", "--", *CANONICAL],
                           cwd=REPO, capture_output=True, text=True).stdout.strip()
    if dirty:
        problems.append("canonical directories are not clean:\n" + dirty)
    for path in HERE.rglob("*"):
        if not path.is_file() or ".git" in path.parts:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if "\u2014" in text or "\u2013" in text:
            problems.append(f"{path.relative_to(REPO)}: em-dash or en-dash")
        if path.suffix == ".py" and FORBIDDEN_IMPORTS.search(text):
            problems.append(f"{path.relative_to(REPO)}: imports a canonical writer")
    if problems:
        print("check_isolation: FAILED", file=sys.stderr)
        for p in problems:
            print("  " + p, file=sys.stderr)
        return 1
    print("check_isolation: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
