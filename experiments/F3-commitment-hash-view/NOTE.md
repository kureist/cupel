# F3: the matrix with the commitment hash as a column

Run 2026-09-02 on branch `revision`, `vendor/py-acvp-pqc` at its pin, offline.
`run_ctilde.py` flattens every ML-DSA sigGen and sigVer case at all eleven pins
(7,830 cases; this note said 8,010 until 2026-10-07, an addition error, while the
per-pin output files always held 7,830 rows) and runs `ctilde_vendored.py` under the substrate's own
interpreter, one process per pin, 24 seconds wall. `build_view.py` binds the
resulting table into a `Predicate` for `fips204.alg08.commitment-hash`, extends
`vm.BATTERIES["ML-DSA"]` in memory, replicates `cmd_matrix` release by release
and writes `out/violation_matrix.ext.jsonl`, `out/columns.ext.jsonl`,
`out/misattribution.ext.jsonl` and `out/checks.json`. Nothing in `src/` or
`results/` changed.

## Checks, all passed before any column was read

- PC-1 equivalent: 6,462 valid sigVer and sigGen cases, zero violated, zero
  not applicable, with the internal framing at the two oldest pins.
- Positive: all 648 cases labelled "modified message" or "modified signature -
  commitment" are violated; `no-predicate` drops from 648 to 0, `attributed`
  rises from 324 to 972, `misattributed` stays 324.
- Planted: flipping one c-tilde byte on nine valid cases makes all nine
  violate; corrupting the external framing's domain byte makes the same nine
  valid cases violate, so a framing error would have failed PC-1.
- Oracle consistency: at every non-voided pin and for both hint clauses, the
  extended status agrees with the non-voided verdicts (COVERED where some
  mutant was KILLED, MASKED where every mutant SURVIVED), 18 pairs, zero
  disagreements.
- Every existing column keeps its `n_violating`; hint-weight stays ABSENT.

## Result, against the registered predictions

Predictions 1, 3, 4, 5, 6, 7, 8, 9 and 10 held. Prediction 2 held on every
count and missed on one sentence, and the miss is the finding.

| pin | commitment-hash | hint-ordering | hint-trailing-zeros |
|---|---|---|---|
| r2024-10-07, r2024-11-05 | COVERED 36 / 27 of 45 | co-violated 5 | co-violated 4 |
| r2025-02-21 | COVERED 144 / 107 | MASKED 17 / 0 | MASKED 20 / 0 |
| r2025-04-24 | COVERED 141 / 103 | COVERED 27 / 2 | COVERED 14 / 1 |
| r2025-07-22 to r2026-04-16 | COVERED 142 / 107 | COVERED 17 / 1 | COVERED 20 / 1 |
| r2026-07-20 to r2026-07-28 | COVERED 141 / 103 | COVERED 19 / 2 | COVERED 22 / 1 |
| r2026-07-31 | COVERED 143 / 108 | COVERED 16 / 1 | MASKED 20 / 0 |

(violating / isolated.) With the commitment hash modelled, MASKED occurs for
ML-DSA: both hint clauses at r2025-02-21 and trailing-zeros at the newest pin.
The commitment column is COVERED at every pin and is the clause the 36
"modified signature - z" cases per pin actually violate; they stay
misattributed, now with the rejecting clause named.

## The finding: what covered trailing-zeros in the middle pins

Prediction 2 said the misattributed rows would name the commitment hash
"instead of nothing". Seven of them name `fips204.alg21.hint-trailing-zeros`
instead, and did so in the frozen `results/violation_matrix.jsonl` already: one
"modified signature - z" case per pin from r2025-04-24 to r2026-07-28, always
ML-DSA-44 (tcId 22 at r2025-04-24, tcId 1 at r2025-07-22, r2025-11-03 and
r2026-04-16, tcId 103 at the three July pins). Its flipped bit does not land in
z at all; it lands in the hint region's zero padding, so the case violates
only the trailing-zeros clause and the lenient decoder recovers the original
hint and the original c-tilde.

That one case is the whole of trailing-zeros' isolated coverage at those
seven pins (isolated 1 in the table above), and the frozen per-case records at
r2026-07-24 and r2026-07-28 show it is the only case that kills the Python
trailing-zeros mutant there (tcId 103, "modified signature - z"). At r2026-07-31
the case is gone (the fix for #462 moved the flip into z proper), the column
goes MASKED, and both lineages' trailing-zeros mutants SURVIVE, which the
submitted paper reports as two of its three newest-pin survivors. So the
clause was never covered by a case built to cover it. It was covered, for
seven pins, by a mislabelled z case whose flip happened to fall in the hint
padding, and the upstream fix that corrected the label's mechanism removed the
coverage. The ordering clause's single isolated case per pin from r2025-07-22
on is a "modified signature - hint" case whose hint set is unchanged, the swap
the note in PREDICTIONS.md anticipated.

## What this changes in the paper

The masking story in §4 gains its ML-DSA instances: with the commitment hash
as a column, MASKED appears at two pins, and the newest-pin trailing-zeros
survivors have a mechanism, a lost accidental killer, rather than a bare
regression. The 36 "modified signature - z" misattributions per pin split as
35 whose flip stays under the z bound and 1 whose flip is in the hint padding,
which sharpens the sentence that says the flipped bit never crosses the bound.
None of this moves a submitted number; the commitment column is a second view
under `experiments/` until promotion, when `src/cupel/predicates/mldsa.py`
would gain the predicate and `results/` would be regenerated with it.
