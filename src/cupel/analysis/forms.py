"""Which sub-form of a violation the corpus actually contains.

The violation matrix records whether a case violates a clause. That is the right
grain for asking whether an omitted check is detectable, and the wrong grain for
asking whether a *mis-stated* check is.

Most guards have more than one way to fail. FIPS 204 Algorithm 21 requires hint
indices within a polynomial to increase strictly, so an encoding can fail by
repeating an index or by decreasing. One comparison rejects both, and relaxing it
from `>=` to `>` stops rejecting only the repeats. A corpus containing decreases
and no repeats therefore cannot distinguish the two implementations, while the
matrix reports the clause as violated either way and gives no hint of the gap.

This module decomposes a violation into the forms that a single-character edit
could separate. It answers one question and only one: if a mutant relaxes the
guard to accept form X, does any case in the corpus have form X. It says nothing
about whether such a case would then be rejected by some later check, which is
the backstop question the mutation itself answers.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..predicates import mldsa as mldsa_p


@dataclass
class Form:
    """One case, one clause, and which sub-forms of the violation it carries."""
    release: str
    algorithm: str
    param_set: str
    vdir: str
    tc_id: int
    reason: str
    clause_id: str
    forms: tuple[str, ...]

    def as_record(self) -> dict:
        return {
            "schema": "violation-form/1",
            "release": self.release,
            "algorithm": self.algorithm,
            "param_set": self.param_set,
            "vdir": self.vdir,
            "tc_id": self.tc_id,
            "reason": self.reason,
            "clause_id": self.clause_id,
            "forms": list(self.forms),
        }


def hint_ordering_forms(case: dict, group: dict, release: str, vdir: str) -> list[Form]:
    """Split an Algorithm 21 ordering violation into repeats and decreases.

    Returns nothing when the tally clause governs the case instead, matching the
    predicate: a signature whose per-polynomial limits are themselves malformed
    never reaches the ordering comparison.
    """
    sig_hex = case.get("signature")
    if not sig_hex:
        return []
    p = mldsa_p.params_of(group)
    sig = bytes.fromhex(sig_hex)
    if len(sig) != p.sig_bytes:
        return []
    y = mldsa_p.hint_region(sig, p)

    found: set[str] = set()
    index = 0
    for i in range(p.k):
        limit = y[p.omega + i]
        if limit < index or limit > p.omega:
            return []
        for j in range(index + 1, limit):
            if y[j] == y[j - 1]:
                found.add("repeated_index")
            elif y[j] < y[j - 1]:
                found.add("decreasing_index")
        index = limit
    if not found:
        return []
    return [Form(release, "ML-DSA", group.get("parameterSet", ""), vdir,
                 case.get("tcId", -1), case.get("reason", ""),
                 "fips204.alg21.hint-ordering", tuple(sorted(found)))]


def summarise(rows: list[Form]) -> list[dict]:
    """Per release, clause and form: how many cases carry it.

    A form with no cases is the finding, so the summary enumerates the forms the
    decomposition knows about rather than only those observed. An empty count is
    reported as a zero here and not as absence, because the denominator is known:
    every case that violates the clause was examined.
    """
    known = {"fips204.alg21.hint-ordering": ("repeated_index", "decreasing_index")}
    by: dict[tuple, list[Form]] = {}
    for r in rows:
        by.setdefault((r.release, r.clause_id), []).append(r)
    out = []
    for (release, clause), rs in sorted(by.items()):
        for form in known.get(clause, ()):
            carrying = [r for r in rs if form in r.forms]
            out.append({
                "schema": "violation-form-summary/1",
                "release": release,
                "clause_id": clause,
                "form": form,
                "n_violating_cases": len(rs),
                "n_carrying_form": len(carrying),
                "param_sets": sorted({r.param_set for r in carrying}),
                # The reason labels are worth carrying because they name the
                # generator's own intent, and a form present under one label and
                # absent under another is a fact about the generator rather than
                # about the standard.
                "reasons": sorted({r.reason for r in carrying}),
                "form_absent": not carrying,
            })
    return out
