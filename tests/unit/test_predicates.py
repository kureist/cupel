"""The predicate battery must fire when it should and stay silent when it should not.

Artifact evaluation observed that the suite covered utilities and the vocabulary
firewall and nothing that produces a number in the paper. A predicate that
silently stops firing is caught by control PC-1 only if it becomes too eager;
the opposite failure, a predicate that never fires, would manufacture exactly the
empty columns this project reports as findings.

Two of these tests encode bugs that were actually shipped: applicability once
keyed on field presence rather than on the function under test, which credited a
clause with 30 violations from cases that could not exercise it; and the ML-KEM
coefficient decoder must not reduce modulo q, since the reduction is the thing
being tested for.
"""

import pytest

from cupel.analysis.divergence import Q, decode12
from cupel.predicates import mlkem as mlkem_p


def _ek(param_set: str) -> tuple[dict, dict]:
    """A structurally valid encapsulation key of the right length, all zeros."""
    k = {"ML-KEM-512": 2, "ML-KEM-768": 3, "ML-KEM-1024": 4}[param_set]
    ek = bytes(384 * k + 32)
    group = {"function": "encapsulationKeyCheck", "parameterSet": param_set}
    return {"ek": ek.hex(), "tcId": 1}, group


def _run(case, group, clause_id):
    for pred in mlkem_p.PREDICATES:
        if getattr(pred, "clause_id", None) == clause_id:
            return pred.fn(case, group)
    raise AssertionError(f"no predicate for {clause_id}")


class TestApplicability:
    """A clause applies to the function under test, not to whichever field is present."""

    def test_length_clause_applies_under_the_key_check(self):
        case, group = _ek("ML-KEM-512")
        assert _run(case, group, "fips203.s7.2.ek-length") is False

    def test_length_clause_applies_under_encapsulation_too(self):
        """Deliberate, and worth pinning because it is a modelling choice.

        FIPS 203 section 7.2 says ML-KEM.Encaps shall not be run with a key
        that has not been checked, so a case whose function is encapsulation is
        one where the check was owed. The clause therefore applies there and
        this must report satisfied rather than inapplicable. Written first as an
        assertion that it returns None, which failed and sent me to the standard.
        """
        case, group = _ek("ML-KEM-512")
        group["function"] = "encapsulation"
        assert _run(case, group, "fips203.s7.2.ek-length") is False

    def test_length_clause_is_inapplicable_where_no_key_check_is_owed(self):
        case, group = _ek("ML-KEM-512")
        group["function"] = "decapsulation"
        assert _run(case, group, "fips203.s7.2.ek-length") is None

    def test_absent_field_is_inapplicable(self):
        _, group = _ek("ML-KEM-512")
        assert _run({"tcId": 2}, group, "fips203.s7.2.ek-length") is None


class TestLengthPredicateFires:
    @pytest.mark.parametrize("param_set", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"])
    def test_truncation_violates(self, param_set):
        case, group = _ek(param_set)
        case["ek"] = bytes.fromhex(case["ek"])[:-1].hex()
        assert _run(case, group, "fips203.s7.2.ek-length") is True

    @pytest.mark.parametrize("param_set", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"])
    def test_extension_violates(self, param_set):
        case, group = _ek(param_set)
        case["ek"] = (bytes.fromhex(case["ek"]) + b"\x00").hex()
        assert _run(case, group, "fips203.s7.2.ek-length") is True

    def test_a_truncated_key_violates_length_and_nothing_else(self):
        """The isolation property the witness construction depends on."""
        case, group = _ek("ML-KEM-512")
        case["ek"] = bytes.fromhex(case["ek"])[:-1].hex()
        fired = [getattr(p, "clause_id", "?") for p in mlkem_p.PREDICATES
                 if p.fn(case, group) is True]
        assert fired == ["fips203.s7.2.ek-length"]


class TestModulusDecoder:
    def test_decodes_without_reducing(self):
        """q + 1 must survive decoding as q + 1.

        Reducing here would turn the one out-of-range coefficient the generator
        plants into 1 and erase the violation, which is the whole measurement.
        """
        # Two 12-bit values packed little-endian into three bytes: q+1, then 0.
        word = (Q + 1) & 0xFFF
        packed = bytes([word & 0xFF, (word >> 8) & 0x0F, 0])
        assert decode12(packed) == [Q + 1, 0]

    def test_rejects_a_body_that_is_not_whole_words(self):
        with pytest.raises(ValueError):
            decode12(b"\x00\x00")
