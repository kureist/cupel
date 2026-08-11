"""Corpus census: what is actually in the mandated vector set.

This is the first table of the paper and it is deliberately dumb: it counts,
it does not interpret. Two counts are kept separate on purpose.

  n_expected_fail    cases carrying testPassed = false
  n_labelled_negative cases whose `reason` is not a valid-case label

They are not the same. ML-KEM `decapsulation` cases carry a `reason` of
"modified ciphertext" but no `testPassed` at all, because the expected answer is
the implicit-rejection shared secret rather than a rejection. Collapsing the two
would either hide 45 negative cases or invent 45 expectations: 15 in
ML-KEM-encapDecap-FIPS203 and 30 in the tr1 set.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from . import lock as lockmod
from . import pins as pinsmod

# A case is a positive control when its label says so. NIST spells these out
# per algorithm rather than using a flag, so the prefixes are matched rather
# than guessed, and a label whose classification contradicts the case's own
# expectation is reported instead of assumed.
VALID_LABEL_PREFIXES = (
    "valid signature and message",
    "valid decapsulation",
    "valid encapsulation key",
)

# The upstream vocabulary changed at v1.1.0.38. Before it, a positive control in
# the ML-KEM decapsulation and ML-DSA verification sets was labelled "no
# modification"; after it, "valid decapsulation" and the rest. Missing this
# counted 99 valid cases per release as negative at the two oldest pins, which
# more than doubled the negative count the paper quotes as the start of its
# series, and it went unnoticed because no check compared a label's
# classification against what the case itself declares.
#
# Exact rather than prefix, because "no modification" is a complete label and a
# prefix match on it would swallow anything upstream later builds on those two
# words. `derive_disposition.py` already carried this fact for the enum
# derivation and this module did not: one repository believing two things about
# the same string is what the SER-3 control now refuses.
VALID_LABEL_EXACT = frozenset({"no modification"})


def is_valid_label(reason: str) -> bool:
    return (reason in VALID_LABEL_EXACT
            or any(reason.startswith(p) for p in VALID_LABEL_PREFIXES))


@dataclass
class DirCensus:
    release: str
    dir: str
    algorithm: str
    mode: str
    n_groups: int = 0
    n_cases: int = 0
    n_expected_fail: int = 0
    n_expected_pass: int = 0
    n_no_expectation: int = 0
    n_labelled_negative: int = 0
    n_unlabelled: int = 0
    reasons: dict[str, int] = field(default_factory=dict)
    unknown_labels: list[str] = field(default_factory=list)
    functions: dict[str, int] = field(default_factory=dict)
    param_sets: list[str] = field(default_factory=list)

    @property
    def n_negative(self) -> int:
        """The count Table 1 quotes. Labelled-negative is the honest denominator
        for coverage questions, since it counts cases meant to be rejected
        whether or not the schema gives them a testPassed."""
        return self.n_labelled_negative

    def as_record(self) -> dict:
        return {
            "schema": "census/1",
            "release": self.release,
            "dir": self.dir,
            "algorithm": self.algorithm,
            "mode": self.mode,
            "n_groups": self.n_groups,
            "n_cases": self.n_cases,
            "n_negative": self.n_negative,
            "n_expected_fail": self.n_expected_fail,
            "n_expected_pass": self.n_expected_pass,
            "n_no_expectation": self.n_no_expectation,
            "n_labelled_negative": self.n_labelled_negative,
            "n_unlabelled": self.n_unlabelled,
            "n_distinct_reasons": len(self.reasons),
            "functions": self.functions,
            "param_sets": sorted(self.param_sets),
            "unknown_labels": sorted(set(self.unknown_labels)),
        }


def census_dir(release_id: str, vdir: pinsmod.VectorDir,
               entries: dict) -> DirCensus | None:
    """Count one vector directory at one pinned release, or None if upstream
    has no such directory there.

    None is a real answer over a series spanning two years: the two `-tr1`
    directories first appear at v1.1.0.43 and are absent at the eight releases
    before it. Counting an absent directory as zero cases would put a zero into
    the census that reads as an empty vector set rather than as no vector set.
    """
    ip_path = pinsmod.vector_path(vdir.dir, pinsmod.REASON_FILE)
    raw = lockmod.ensure_optional(release_id, ip_path, entries)
    if raw is None:
        return None
    doc = json.loads(raw)

    c = DirCensus(release=release_id, dir=vdir.dir, algorithm=vdir.algorithm, mode=vdir.mode)
    param_sets: set[str] = set()
    for group in doc.get("testGroups", []):
        c.n_groups += 1
        fn = group.get("function")
        if fn:
            c.functions[fn] = c.functions.get(fn, 0) + len(group.get("tests", []))
        ps = group.get("parameterSet")
        if ps:
            param_sets.add(ps)
        for test in group.get("tests", []):
            c.n_cases += 1

            passed = test.get("testPassed")
            if passed is True:
                c.n_expected_pass += 1
            elif passed is False:
                c.n_expected_fail += 1
            else:
                c.n_no_expectation += 1

            reason = test.get("reason")
            if reason is None:
                c.n_unlabelled += 1
            else:
                c.reasons[reason] = c.reasons.get(reason, 0) + 1
                valid = is_valid_label(reason)
                if not valid:
                    c.n_labelled_negative += 1
                # The safeguard this dataclass declared and nothing wrote. A
                # case carries both a label and its own expected outcome, so
                # the two can be compared, and disagreement means our reading of
                # the label is wrong rather than the corpus being strange. This
                # is what would have caught "no modification" the day it
                # appeared: 99 cases per release labelled negative by us and
                # marked testPassed by upstream.
                if passed is not None and valid != bool(passed):
                    c.unknown_labels.append(reason)
    c.param_sets = sorted(param_sets)
    return c


def run(release_id: str, entries: dict) -> tuple[list[DirCensus], list[dict]]:
    """Census every pinned vector directory at one release."""
    # Directories upstream does not have at this release drop out rather than
    # appearing as zero. `vectors fetch` records which, in data/vectors/lock.toml.
    censuses = [c for c in (census_dir(release_id, vd, entries)
                            for vd in pinsmod.vector_dirs()) if c is not None]
    histogram = []
    for c in censuses:
        for reason, n in sorted(c.reasons.items()):
            histogram.append(
                {
                    "schema": "reason/1",
                    "release": release_id,
                    "algorithm": c.algorithm,
                    "dir": c.dir,
                    "mode": c.mode,
                    "reason": reason,
                    "n": n,
                    "is_valid_label": is_valid_label(reason),
                }
            )
    return censuses, histogram
