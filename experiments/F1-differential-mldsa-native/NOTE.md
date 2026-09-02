# F1: the community corpus against the mldsa-native mutants

Run 2026-09-02 on branch `revision`, `vendor/mldsa-native` at its pin
(`41c00dac`), corpus `data/corpora/wp_mldsa_{44,65,87}.json` digest-verified by
`cmd_differential`. Regenerate with
`MAKEFLAGS=-j16 CUPEL_OFFLINE=1 python -m cupel differential --target mldsa-native
--out experiments/F1-differential-mldsa-native/out/differential.jsonl`, then
`python experiments/F1-differential-mldsa-native/report.py`. The first attempt
(`out/run-attempt1-nameerror.log`) replayed everything and failed on a missing
import while writing; it is kept because it is the same run.

## Result, against the registered predictions

Every prediction in `PREDICTIONS.md` held. 21 rows, 20 KILLED, 1 SURVIVED, 0
MALFORMED. The sentinel is killed at all three sets (40, 57, 76 cases). Both
norm-bound mutants, both ordering mutants and the trailing-zeros mutant are
killed at all three sets. **`hint-weight:neutralize` survives at ML-DSA-44 and
is killed at 65 and 87 by exactly one case each**, tcId 160 and 173, "omega+1
hints encoded so the extra hint overlaps limits[0]", the case and the mechanism
the prediction named.

Four native mutants that the ACVP series never kills at any usable state are
killed by the community set on the same substrate in the same run:
`z-inf-norm:neutralize`, `z-inf-norm:strengthen`, `hint-ordering:wrong-operator`
and `hint-weight:neutralize` (the last at two of three sets). That is the
equivalence objection closed on the native lineage by measurement, which §8 of
the submitted paper claimed by wording and Appendix K.4 declined to claim.

## Cross-arm comparison

Eighteen (clause, operator, set) cells exist on both lineages. Seventeen agree
on the verdict. The one disagreement is hint-weight at ML-DSA-44: the Python
mutant is killed by tcId 137 ("hint limit goes backwards"), the native mutant
survives, and no other case in the 44 corpus reaches the clause. Two
killer-count differences inside agreeing cells have the same two causes:

- The Python arm counts the "hint limit goes backwards" case (tcId 137, 150,
  163) as a kill at every set; the native arm never does. The Python decoder
  keeps Algorithm 21's running `index`, so with the `y[omega+i] < index` guard
  removed a zeroed tally leaves the row empty and the signature decodes as
  before. `mldsa-native` derives `old_hint_count` from the previous tally byte
  (`mldsa/src/packing.c:152-153`), so the next row re-reads from index 0 and the
  ordering check refuses it. Same clause, same operator, different decoder
  structure, opposite verdict on that input.
- The Python arm counts one "long public key" case per set (tcId 65, 70, 63)
  as a sentinel kill; the native arm cannot. The C harness refuses a wrong-length
  key before the library runs (`harness_refused`, 12 cases per file: 4 key
  lengths, 3 signature lengths, 5 contexts), so the case never reaches the
  mutant. The Python verifier accepts a long key once the commitment check is
  gone, which says its `pk_decode` reads a prefix and never checks the length.

Neither difference is a defect in either arm; both are the API boundary the
paper's SUB-03 describes, now visible as a measured cross-lineage difference.

## Checks

- Baseline agreement (`out/baseline_agreement.json`): on the pristine build the
  631 cases split into 227 accepted (all declared valid), 368 rejected by the
  library (all declared invalid), 36 refused by the harness (all declared
  invalid); zero disagreements with Wycheproof's own `result` field outside the
  refusals. The differential does not score against `result`; this proves the
  driver is wired to the right interface.
- Planted error (`out/planted_wrong_set.jsonl`): the 44 file replayed as
  ML-DSA-65 gives 180 refusals and 0 acceptances, so a refusal cannot read as an
  acceptance.
- The sentinel died everywhere, the vendored tree was restored and rebuilt, and
  `check_isolation.py`, `bin/selfcheck.py` and `bin/regen.py --headline` are
  unchanged on the canonical files.

## Promotion

`python -m cupel differential --target mldsa-native` without `--out` merges
these 21 rows into `results/differential.jsonl` (48 rows). That moves
`nDiffMutants`, `nDiffNonSentinel`, `nDiffSurvivors`, `nDiffClauses` and the
generated Table 4, and DIF-1's note. The paper's "eight ML-DSA mutants"
sentences are cued to `nDiffMldsaMutants`, which keys on the Python arm and
stays; the C arm needs its own sentence, and the hint-weight decoder difference
needs a paragraph. A shepherded accept admits none of this; it is resubmission
text.
