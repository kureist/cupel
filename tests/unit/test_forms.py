"""Splitting an ordering violation into the forms a one-character edit separates.

The count this produces is the registered ground for the wrong-operator mutant's
prediction, so a decomposition that miscounts would make a prediction look
confirmed that never was. The two forms must not be conflated in either
direction: a decrease reported as a repeat would claim the corpus can catch a
fault it cannot, and a repeat reported as a decrease would claim the opposite.
"""

from cupel.analysis.forms import Form, hint_ordering_forms, summarise
from cupel.predicates import mldsa as mldsa_p


def _sig(indices_per_poly: list[list[int]]) -> tuple[dict, dict]:
    """A signature whose hint region encodes exactly these indices."""
    group = {"parameterSet": "ML-DSA-44"}
    p = mldsa_p.params_of(group)
    sig = bytearray(p.sig_bytes)
    start = p.c_tilde_bytes + p.z_bytes
    at, tally = 0, []
    for indices in indices_per_poly:
        for v in indices:
            sig[start + at] = v
            at += 1
        tally.append(at)
    sig[start + p.omega: start + p.omega + p.k] = bytes(tally)
    return {"signature": bytes(sig).hex(), "tcId": 1, "reason": "test"}, group


def _forms(indices_per_poly):
    case, group = _sig(indices_per_poly)
    out = hint_ordering_forms(case, group, "r1", "ML-DSA-sigVer-FIPS204")
    return out[0].forms if out else ()


class TestDecomposition:
    def test_strictly_increasing_indices_carry_no_form(self):
        assert _forms([[1, 5, 9], [2, 4], [], []]) == ()

    def test_a_repeat_is_a_repeat(self):
        assert _forms([[3, 3, 7], [], [], []]) == ("repeated_index",)

    def test_a_decrease_is_a_decrease(self):
        assert _forms([[9, 4], [], [], []]) == ("decreasing_index",)

    def test_both_forms_in_one_signature_are_both_reported(self):
        assert _forms([[3, 3], [9, 4], [], []]) == ("decreasing_index", "repeated_index")

    def test_the_boundary_between_polynomials_is_not_a_comparison(self):
        """Indices reset per polynomial, so the last of one and the first of the
        next are unrelated and comparing them would invent violations."""
        assert _forms([[9], [4], [], []]) == ()


class TestSummary:
    def _rows(self, *form_tuples):
        return [Form("r1", "ML-DSA", "ML-DSA-44", "ML-DSA-sigVer-FIPS204", i,
                     "modified signature - hint", "fips204.alg21.hint-ordering", f)
                for i, f in enumerate(form_tuples)]

    def test_a_form_no_case_carries_is_reported_as_zero_not_omitted(self):
        """The absent form is the finding, so it must appear with a count."""
        out = {r["form"]: r for r in summarise(self._rows(("decreasing_index",)))}
        assert set(out) == {"repeated_index", "decreasing_index"}
        assert out["repeated_index"]["n_carrying_form"] == 0
        assert out["repeated_index"]["form_absent"] is True

    def test_the_denominator_is_every_violating_case(self):
        out = summarise(self._rows(("decreasing_index",), ("repeated_index",),
                                   ("decreasing_index",)))
        assert {r["n_violating_cases"] for r in out} == {3}
        by = {r["form"]: r["n_carrying_form"] for r in out}
        assert by == {"decreasing_index": 2, "repeated_index": 1}
