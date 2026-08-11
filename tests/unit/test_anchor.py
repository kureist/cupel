"""The anchor engine, which decides what every mutation verdict is a verdict about.

This is the one component where a silent failure is indistinguishable from a
finding. If an anchor matches text the record did not intend, the run measures
some other edit and reports it under this clause's name. If a restore is partial,
the next mutation is measured on top of the previous one. Neither shows up as an
error anywhere downstream: both produce a clean-looking verdict.

The occurrence count is the guard against the first, and it is declared in the
record rather than inferred, so that upstream growing a second copy of the anchored
text is a refusal rather than a double edit.
"""

from dataclasses import replace

import pytest

from cupel.mutate.anchor import AnchorMismatch, Edit, Mutation, apply, check, restore


def _mut(tmp_path, anchor, replacement, occurrences=1, name="f.py"):
    (tmp_path / name).write_text("alpha\nif x < y:\n    pass\nomega\n", encoding="utf-8")
    return Mutation(
        mutation_id="test.mutation",
        clause_id="test.clause",
        target="test-target",
        target_commit="0" * 40,
        state="active",
        cls="neutralize_predicate",
        intent="exercise the engine, not a standard",
        kill_mode="whole_corpus",
        edits=(Edit(path=name, anchor=anchor, replacement=replacement,
                    occurrences=occurrences),),
        is_sentinel=False,
        prediction="SURVIVES. This record is a fixture and is never run.",
        positive_must_pass=True,
    )


class TestOccurrenceCount:
    def test_a_matching_anchor_passes(self, tmp_path):
        m = _mut(tmp_path, "if x < y:", "if False:")
        assert check(m, tmp_path) == []

    def test_an_absent_anchor_is_reported(self, tmp_path):
        m = _mut(tmp_path, "if x <= y:", "if False:")
        assert "expected 1" in check(m, tmp_path)[0]

    def test_a_second_copy_upstream_is_a_refusal_not_a_double_edit(self, tmp_path):
        """The failure this count exists for.

        If upstream grows a second copy of the anchored text, replacing both is
        a larger edit than the record describes and the verdict would be about
        something nobody registered a prediction for.
        """
        m = _mut(tmp_path, "alpha", "beta")
        (tmp_path / "f.py").write_text("alpha\nalpha\n", encoding="utf-8")
        assert "occurs 2 times" in check(m, tmp_path)[0]
        with pytest.raises(AnchorMismatch):
            apply(m, tmp_path)

    def test_a_missing_file_is_reported_rather_than_raised(self, tmp_path):
        m = _mut(tmp_path, "alpha", "beta")
        (tmp_path / "f.py").unlink()
        assert "missing from the target tree" in check(m, tmp_path)[0]


class TestApplyAndRestore:
    def test_apply_then_restore_is_byte_identical(self, tmp_path):
        m = _mut(tmp_path, "if x < y:", "if x <= y:")
        before = (tmp_path / "f.py").read_bytes()
        originals = apply(m, tmp_path)
        assert (tmp_path / "f.py").read_bytes() != before
        restore(originals, tmp_path)
        assert (tmp_path / "f.py").read_bytes() == before

    def test_a_refused_apply_leaves_the_tree_untouched(self, tmp_path):
        """A mutation whose anchors do not all match must edit nothing.

        `check` runs over every edit before any write, so a record whose second
        edit has drifted cannot leave the first one applied.
        """
        m = _mut(tmp_path, "alpha", "beta")
        m = replace(m, edits=m.edits + (
            Edit(path="f.py", anchor="not present", replacement="x", occurrences=1),))
        before = (tmp_path / "f.py").read_bytes()
        with pytest.raises(AnchorMismatch):
            apply(m, tmp_path)
        assert (tmp_path / "f.py").read_bytes() == before
