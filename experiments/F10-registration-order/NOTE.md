# F10: registration order, from git history

Run 2026-09-02 on branch `revision` (100 first-parent commits). Regenerate with
`python experiments/F10-registration-order/chronology.py`; the self-test is
`--self-test`. Outputs: `out/chronology.jsonl` (one row per measured cell),
`out/cross_lineage.jsonl` (one row per record), `out/summary.json`.

## What the history establishes

**Within a lineage, no verdict was committed before its prediction.** Of 199
measured cells, 166 carry a prose prediction committed before the verdict and
33 carry both in the same commit; none carries a verdict before the prose. The
33 same-commit cells are the first three-pin runs of five batches (`f3ee8a9`,
`4a2e3a1`, `ef0a058`, `cf09f3d` and `664e156`), where record and verdict landed
together and git cannot order them. The tightest ordered margin is 1.9 minutes
(`d7975a9` registers the native norm-bound strengthening mutant, `4b43904` two
minutes later carries its nine verdicts), which is what "registered before
running it" looks like in a history and no more than that.

**No prediction text was rewritten after its first registration**: 0 of 18
records. The rule "record a failed prediction without editing it" (`54cc63a`)
holds mechanically.

**The `[postcondition.expected]` tables are not the same evidence as the
prose.** PRED-1 scores the tables. For the eight pins added in the series
expansion, `0f55fed` (2026-08-11 13:19:36) registered every table row 12 and
72 minutes before the verdicts (`a00431d`, `7401ac9`): 111 cells table-first.
For the three baseline commit pins, the tables were transcribed after the
verdicts existed, when the table mechanism was introduced (`ad7f77e`,
`5611870`, `4fc1ff2`): 34 cells table-after, though every one of them has its
prose prediction before or with the verdict. Twelve cells have table and
verdict in one commit. The 42 cells with no table row are the 27 community
rows (the differential has no expected tables by design), the 11 cells PRED-1
already reports as never predicted, and the 4 voided Python cells at the two
oldest pins.

**Across lineages, blindness holds in one direction only.** Six of eight native
ML-DSA records were registered 15.8 to 17.7 hours before any Python verdict for
their clause existed (`commitment-hash`, `z-inf-norm:neutralize`, the producer
witness, `hint-ordering:neutralize`, `hint-trailing-zeros`, `hint-weight`). Two
were not: `z-inf-norm:strengthen` came 7.6 h after the Python strengthening
verdict, and `hint-ordering:wrong-operator` came 36.4 h after the Python
wrong-operator verdict (`664e156`, "Reproduce the CVE shape on the production C
substrate", which is a replication by its own title). Every Python record with
a native counterpart was registered 15.4 to 17.4 hours after the native verdict
for its clause: the Python lineage was a replication arm throughout, and the
`hint-trailing-zeros` record says so in its prose ("that is the pattern
mldsa-native shows"). The three ML-KEM records and the Python `hint-decode`
strengthening mutant have no counterpart on the other lineage.

## What this answers, and what it does not

The reviewer's question was whether the Python predictions were blind of the
native verdicts. They were not, and the paper should say that the second
lineage tests replication of a registered pattern rather than an independent
guess; the independent guesses are the six native records, and those are the
ones the paper's blind-prediction language may keep. The abstract's
"predictions are registered before each run" is true of every cell in the
within-lineage sense and true of PRED-1's table only for the eight expansion
pins.

## Limits

- The repository history was rewritten on 2026-08-11 (`HISTORY-REWRITE.md`);
  every hash before that date is new. Author and committer dates are identical
  on all 100 commits and are the author's own clock. No commit is signed.
- The chronology is therefore internal evidence of order. The only external
  anchor is the Zenodo deposit (`95402ce`); the review copy excludes git
  history, so an artifact evaluator cannot run this script from the mirror.
- The clause identifiers `alg15` were renamed `alg21` in `a04f789`; records are
  keyed on the normalised id. `92f277a` renamed two other identifiers
  (`dk-embedded-ek-modulus`, `s3.6.2.sig-length`) that carry no mutation record.

## Promotion

Nothing to promote into canonical files. For a revision: one sentence in the
methods on what registration means per lineage, and the abstract's absolute
narrowed to what the table evidence supports.
