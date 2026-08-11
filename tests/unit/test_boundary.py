"""The valid-side census, which decides where a strengthening mutation is worth spending.

Two things here are worth pinning in a test rather than trusting.

The hint counts are recovered from the cumulative tally FIPS 204 packs into the
signature, so a per-polynomial count is a difference between adjacent entries. An
off-by-one in that arithmetic moves the reported minimum, and the reported minimum
is the number behind the claim that no valid case carries an empty polynomial.

The summary is scoped on the vector directory. Pooling signature generation with
signature verification inflates the population roughly tenfold and can report a
boundary as reached on the strength of cases that never put a verifier under
test. That error was made here and changed the answer at two parameter sets, so
it gets a test naming it.
"""

from cupel.analysis.boundary import (Margin, _hint_counts, mlkem_margins,
                                     summarise)
from cupel.predicates import mldsa as mldsa_p


def _margin(**kw):
    base = dict(release="r1", algorithm="ML-DSA", param_set="ML-DSA-44",
                vdir="ML-DSA-sigVer-FIPS204", tc_id=1, clause_id="c",
                quantity="q", value=0, boundary=10, distance=10, at_boundary=False)
    base.update(kw)
    return Margin(**base)


class TestHintCountsFromCumulativeTally:
    """Recovering per-polynomial counts from the packed cumulative tally.

    Built against a real parameter set rather than a stub, because the offset of
    the hint region is derived from the encoded sizes and a stub that gets those
    wrong would test arithmetic the measurement never performs.
    """

    @staticmethod
    def _sig_with_tally(tally: list[int]) -> tuple[bytes, object]:
        p = mldsa_p.params_of({"parameterSet": "ML-DSA-44"})
        sig = bytearray(p.sig_bytes)
        start = p.c_tilde_bytes + p.z_bytes
        sig[start + p.omega: start + p.omega + p.k] = bytes(tally)
        return bytes(sig), p

    def test_differences_not_the_tally_itself(self):
        # Cumulative 2, 2, 5, 5 means the second and fourth polynomials carry no
        # hints, which is exactly the case ACVP-Server issue #436 reports an
        # implementation mishandling. Reading the tally directly would report a
        # minimum of 2 and hide it.
        sig, p = self._sig_with_tally([2, 2, 5, 5])
        counts = _hint_counts(sig, p)
        assert counts == [2, 0, 3, 0]
        assert min(counts) == 0

    def test_a_full_weight_signature_sums_to_omega(self):
        """The last cumulative entry is the total, so a signature at the weight
        bound must sum to omega and not to omega plus a leftover."""
        sig, p = self._sig_with_tally([1, 4, 40, 80])
        assert sum(_hint_counts(sig, p)) == p.omega == 80


class TestDirectoryScoping:
    def test_generation_and_verification_are_not_pooled(self):
        """The bug this scoping fixes, stated as the property it must hold.

        A signature generation case sitting at the boundary must not make the
        verification directory's boundary look reached: the module produces the
        signature there and the server compares it, so a verifier made one step
        stricter is never consulted.
        """
        rows = [
            _margin(vdir="ML-DSA-sigGen-FIPS204", at_boundary=True, distance=0),
            _margin(vdir="ML-DSA-sigVer-FIPS204", at_boundary=False, distance=6),
        ]
        out = {r["vdir"]: r for r in summarise(rows)}
        assert out["ML-DSA-sigVer-FIPS204"]["boundary_unreached"] is True
        assert out["ML-DSA-sigVer-FIPS204"]["closest_distance"] == 6

    def test_generation_is_flagged_as_not_testing_a_verifier(self):
        out = summarise([_margin(vdir="ML-DSA-sigGen-FIPS204", at_boundary=True)])
        assert out[0]["tests_a_verifier"] is False

    def test_verification_and_encapdecap_do_test_a_verifier(self):
        rows = [_margin(vdir="ML-DSA-sigVer-FIPS204"),
                _margin(vdir="ML-KEM-encapDecap-FIPS203", algorithm="ML-KEM")]
        assert all(r["tests_a_verifier"] for r in summarise(rows))

    def test_parameter_sets_are_kept_apart(self):
        """A boundary reached at one parameter set says nothing about another."""
        rows = [_margin(param_set="ML-DSA-44", at_boundary=True, distance=0),
                _margin(param_set="ML-DSA-87", at_boundary=False, distance=2)]
        out = {r["param_set"]: r["boundary_unreached"] for r in summarise(rows)}
        assert out == {"ML-DSA-44": False, "ML-DSA-87": True}


class TestUnreachedIsTheFinding:
    def test_no_case_at_the_boundary_reports_unreached(self):
        rows = [_margin(distance=6), _margin(tc_id=2, distance=2)]
        out = summarise(rows)[0]
        assert out["boundary_unreached"] is True
        assert out["n_at_boundary"] == 0
        assert out["closest_distance"] == 2
        assert out["n_valid_cases"] == 2

    def test_one_case_at_the_boundary_is_enough_to_reach_it(self):
        rows = [_margin(distance=6), _margin(tc_id=2, distance=0, at_boundary=True)]
        out = summarise(rows)[0]
        assert out["boundary_unreached"] is False
        assert out["n_at_boundary"] == 1


class TestMlkemApplicability:
    """The census must ask what is under test, not which field is present.

    A decapsulation case carries an `ek` too. Counting it into a census of the
    Section 7.2 encapsulation key check inflated the population from 30 to 40 and
    45 per cell, and it is the same mistake the predicate battery made once, in
    the same place, for the same reason.
    """

    @staticmethod
    def _case(function):
        k = 2
        return ({"ek": bytes(384 * k + 32).hex(), "tcId": 1},
                {"parameterSet": "ML-KEM-512", "function": function})

    def test_the_key_check_is_measured(self):
        case, group = self._case("encapsulationKeyCheck")
        assert len(mlkem_margins(case, group, "r1", "ML-KEM-encapDecap-FIPS203")) == 1

    def test_encapsulation_is_measured(self):
        """Section 7.2 says Encaps shall not be run with an unchecked key, so a
        case whose function is encapsulation is one where the check was owed."""
        case, group = self._case("encapsulation")
        assert len(mlkem_margins(case, group, "r1", "ML-KEM-encapDecap-FIPS203")) == 1

    def test_decapsulation_is_not_measured(self):
        case, group = self._case("decapsulation")
        assert mlkem_margins(case, group, "r1", "ML-KEM-encapDecap-FIPS203") == []

    def test_the_decapsulation_key_check_is_not_measured(self):
        """That group exercises the Section 7.3 check, which is a different clause."""
        case, group = self._case("decapsulationKeyCheck")
        assert mlkem_margins(case, group, "r1", "ML-KEM-encapDecap-FIPS203") == []
