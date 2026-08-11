"""Which flip counts as a kill, which voids the run, and why it depends on direction.

An inversion here is invisible downstream. A strict mutant read under the
permissive rule reports MALFORMED_MUTANT on exactly the runs where it worked,
and a permissive mutant read under the strict rule reports KILLED on a mutant
that broke a valid case. Both produce a well-formed record and a wrong paper.
"""

import pytest

from cupel.runner.percase import CaseOutcome, compare


def _case(tc_id, expected, observed):
    return CaseOutcome(tc_id=tc_id, param_set="ML-DSA-44", reason="r",
                       expected_pass=expected, observed_pass=observed)


def _flip(expected, before, after, direction):
    return compare([_case(1, expected, before)], [_case(1, expected, after)],
                   direction)


class TestPermissive:
    """A mutant that accepts more than the standard."""

    def test_a_negative_case_turning_acceptable_is_the_kill(self):
        rep = _flip(expected=False, before=False, after=True, direction="permissive")
        assert rep.verdict == "KILLED"
        assert len(rep.kill_witnesses) == 1

    def test_a_valid_case_turning_unacceptable_voids_the_run(self):
        """Loosening a check cannot narrow acceptance, so this mutant is not
        doing what its record says and its verdict is not evidence."""
        rep = _flip(expected=True, before=True, after=False, direction="permissive")
        assert rep.verdict == "MALFORMED_MUTANT"
        assert "narrowed acceptance" in rep.voiding_witnesses[0]["note"]

    def test_no_flip_is_a_survival(self):
        rep = _flip(expected=False, before=False, after=False, direction="permissive")
        assert rep.verdict == "SURVIVED"
        assert rep.n_cases == 1


class TestStrict:
    """A mutant that accepts less than the standard. Every reading inverts."""

    def test_a_valid_case_turning_unacceptable_is_the_kill(self):
        """The same flip the permissive rule voids on. This is the whole point
        of carrying the direction."""
        rep = _flip(expected=True, before=True, after=False, direction="strict")
        assert rep.verdict == "KILLED"
        assert len(rep.kill_witnesses) == 1

    def test_a_negative_case_turning_acceptable_voids_the_run(self):
        rep = _flip(expected=False, before=False, after=True, direction="strict")
        assert rep.verdict == "MALFORMED_MUTANT"
        assert "widened acceptance" in rep.voiding_witnesses[0]["note"]

    def test_no_valid_case_near_the_boundary_is_a_survival(self):
        rep = _flip(expected=True, before=True, after=True, direction="strict")
        assert rep.verdict == "SURVIVED"


class TestGuards:
    def test_a_case_with_no_expected_result_witnesses_nothing(self):
        rep = _flip(expected=None, before=True, after=False, direction="permissive")
        assert rep.verdict == "MALFORMED_MUTANT"
        assert rep.voiding_witnesses[0]["note"] == "no expected result"

    def test_an_unknown_direction_is_refused(self):
        with pytest.raises(ValueError):
            _flip(expected=False, before=False, after=True, direction="neutralize")

    def test_a_case_missing_after_the_mutation_is_not_a_flip(self):
        """The mutant may fail to produce a decision for some case. That is not
        evidence either way, and inventing a flip from an absence would be."""
        rep = compare([_case(1, False, False)], [], "permissive")
        assert rep.verdict == "SURVIVED"

    def test_the_record_carries_the_direction_it_was_scored_under(self):
        rep = _flip(expected=True, before=True, after=False, direction="strict")
        assert rep.as_record()["direction"] == "strict"
