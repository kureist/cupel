"""How close the VALID cases come to each clause boundary.

The violation matrix answers one direction: does any case violate this clause,
so that removing its enforcement changes a verdict. That direction can only ever
reveal a suite failing to reject.

It cannot reveal a suite failing to ACCEPT. An implementation that is wrongly
strict, refusing inputs the standard permits, is invisible to it: no negative
case exercises the mistake, and no positive case comes near enough to the
boundary to be refused. That is the defect class of ACVP-Server issue #436,
where an implementation mishandled a polynomial carrying zero hints and passed
every ACVP test because the corpus contains no such signature.

This module measures the other side. For each valid case and each clause with a
numeric or structural boundary, it records how far the case sits from that
boundary. A clause whose valid population never approaches its boundary is one
where an over-strict implementation cannot be caught, and the matching
`strengthen_predicate` mutation should survive.

Nothing here decides anything on its own. As with the violation matrix, the
mutation is the oracle and this only says where a mutation is worth spending.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..predicates import mldsa as mldsa_p
from ..predicates import mlkem as mlkem_p
# Reuse the divergence module's decoder rather than writing a second one: it
# already decodes without the reduction modulo q, which is the property that
# matters, and a duplicate would be a second thing to keep correct.
from .divergence import K_BY_PARAM_SET, Q, decode12


@dataclass
class Margin:
    """One valid case measured against one clause boundary.

    `distance` is in the clause's own units and is not comparable across
    clauses. `at_boundary` is the only cross-clause judgement, and it is
    deliberately conservative: a case is at the boundary when an implementation
    off by one in the strict direction would refuse it.
    """
    release: str
    algorithm: str
    param_set: str
    vdir: str
    tc_id: int
    clause_id: str
    quantity: str
    value: int
    boundary: int
    distance: int
    at_boundary: bool

    def as_record(self) -> dict:
        return {
            "schema": "margin/1",
            "release": self.release,
            "algorithm": self.algorithm,
            "param_set": self.param_set,
            "vdir": self.vdir,
            "tc_id": self.tc_id,
            "clause_id": self.clause_id,
            "quantity": self.quantity,
            "value": self.value,
            "boundary": self.boundary,
            "distance": self.distance,
            "at_boundary": self.at_boundary,
        }


def _hint_counts(sig: bytes, p) -> list[int]:
    """Per-polynomial hint counts, from the cumulative tally FIPS 204 packs."""
    y = mldsa_p.hint_region(sig, p)
    cumulative = list(y[p.omega: p.omega + p.k])
    counts, prev = [], 0
    for c in cumulative:
        counts.append(c - prev)
        prev = c
    return counts


def mldsa_margins(case: dict, group: dict, release: str, vdir: str) -> list[Margin]:
    """Boundaries a valid ML-DSA signature could be refused at by a strict verifier."""
    sig_hex = case.get("signature")
    if not sig_hex:
        return []
    p = mldsa_p.params_of(group)
    sig = bytes.fromhex(sig_hex)
    if len(sig) != p.sig_bytes:
        return []
    ps, tc = group.get("parameterSet", ""), case.get("tcId", -1)
    out = []

    # Algorithm 8: the verifier accepts only while ||z||inf < gamma1 - beta, so
    # a verifier one unit stricter refuses a case whose peak equals bound - 1.
    bound = p.gamma1 - p.beta
    peak = max(abs(c) for c in mldsa_p.decode_z(sig, p))
    out.append(Margin(release, "ML-DSA", ps, vdir, tc,
                      "fips204.alg08.z-inf-norm", "max |z|",
                      peak, bound, bound - peak, peak >= bound - 1))

    # Algorithm 21: the weight bound is omega. A verifier stricter by one
    # refuses a signature carrying exactly omega hints.
    counts = _hint_counts(sig, p)
    total = sum(counts)
    out.append(Margin(release, "ML-DSA", ps, vdir, tc,
                      "fips204.alg21.hint-weight", "total hints",
                      total, p.omega, p.omega - total, total >= p.omega))

    # Algorithm 21 again, structurally rather than numerically. A polynomial
    # with no hints at all is permitted and is the case issue #436 reports an
    # implementation mishandling. `distance` is the smallest per-polynomial
    # count, so zero means the corpus does reach it.
    fewest = min(counts) if counts else 0
    out.append(Margin(release, "ML-DSA", ps, vdir, tc,
                      "fips204.alg21.hint-decode", "fewest hints in any polynomial",
                      fewest, 0, fewest, fewest == 0))
    return out


def mlkem_margins(case: dict, group: dict, release: str, vdir: str) -> list[Margin]:
    """Boundaries a valid ML-KEM encapsulation key could be refused at.

    Gated on the function under test, through the same predicate the battery
    uses. A decapsulation case carries an `ek` field too, and keying on the
    field's presence rather than on what is being tested counted those cases into
    a census of the Section 7.2 encapsulation key check, which is not the check
    those groups exercise. That is the identical mistake the battery made once
    and it is fixed the same way, by asking the module that already knows.
    """
    ek_hex = case.get("ek")
    ps = group.get("parameterSet", "")
    if not ek_hex or ps not in K_BY_PARAM_SET:
        return []
    if not mlkem_p._applies(group, mlkem_p.EK_FUNCTIONS):
        return []
    k = K_BY_PARAM_SET[ps]
    ek = bytes.fromhex(ek_hex)
    if len(ek) != 384 * k + 32:
        return []
    coeffs = decode12(ek[: 384 * k])
    peak = max(coeffs)
    # Section 7.2 admits coefficients up to q - 1. A check written with the
    # wrong comparison refuses a key whose largest coefficient is exactly that.
    return [Margin(release, "ML-KEM", ps, vdir, case.get("tcId", -1),
                   "fips203.s7.2.ek-modulus", "max coefficient",
                   peak, Q - 1, (Q - 1) - peak, peak >= Q - 1)]


def summarise(rows: list[Margin]) -> list[dict]:
    """Per release, clause, parameter set and directory: is the boundary reached?

    Keyed on the directory as well, because the directories answer different
    questions and pooling them answers neither. Only a verification directory
    puts a verifier under test: in signature generation the module produces a
    signature and the server compares it, so an over-strict verifier is never
    consulted. Pooling the two inflates the population roughly tenfold and can
    report a boundary as reached on the strength of cases that could not have
    caught anything.
    """
    by: dict[tuple, list[Margin]] = {}
    for r in rows:
        by.setdefault((r.release, r.clause_id, r.param_set, r.vdir), []).append(r)
    out = []
    for (release, clause, ps, vdir), rs in sorted(by.items()):
        reached = [r for r in rs if r.at_boundary]
        out.append({
            "schema": "margin-summary/1",
            "release": release,
            "clause_id": clause,
            "param_set": ps,
            "vdir": vdir,
            # Whether this directory's cases can bear on an over-strict
            # verifier at all. Signature generation cannot.
            "tests_a_verifier": "sigVer" in vdir or "encapDecap" in vdir,
            "quantity": rs[0].quantity,
            "boundary": rs[0].boundary,
            "n_valid_cases": len(rs),
            "n_at_boundary": len(reached),
            "closest_distance": min(r.distance for r in rs),
            # An empty boundary is the finding: no valid case would be refused
            # by an implementation one step stricter, so the corpus cannot
            # detect one.
            "boundary_unreached": not reached,
        })
    return out
