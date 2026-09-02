# experiments/

Evidence gathered after the USENIX Security '27 Cycle 1 submission (final PDF
2026-08-22, artifact frozen 2026-08-28) and before the decision on 2026-12-03.

## Rules

1. Nothing under this directory is read by `bin/regen.py`, `bin/selfcheck.py`,
   `bin/table_appendix.py` or the paper build. The canonical `results/`,
   `witness/` and `data/` stay byte-identical to the submission (tag
   `sec27-c1-submitted`) until a deliberate promotion.
2. Each fill commits its `PREDICTIONS.md` before its `out/` directory exists.
   A prediction written after the run is a description, not a prediction.
3. Each fill ends with `python experiments/check_isolation.py`, then
   `python bin/selfcheck.py` and `python bin/regen.py --headline`, and a clean
   `git status` under the canonical directories.
4. Every script that applies a mutation restores it in a `finally` and
   rebuilds, and takes the same lock `cupel measure` takes.
5. No em-dashes anywhere here; `check_isolation.py` refuses one.

## Index

| fill | question | status | outputs |
|---|---|---|---|
| F10 | were predictions registered before verdicts, within and across lineages? | done 2026-09-02: within a lineage always (166 before, 33 same commit, 0 after); the baseline pins' expected tables were transcribed after their verdicts (34 cells); Python registrations postdate native verdicts throughout | `F10-registration-order/out/` |
| F1 | does the community corpus kill the mldsa-native mutants as it kills the Python ones? | done 2026-09-02: 20 of 21 rows killed, sentinel dead everywhere, zero malformed; hint-weight survives at ML-DSA-44 where the Python arm died, a decoder-structure difference; four native mutants the ACVP series never kills are killed by the community set | `F1-differential-mldsa-native/out/` |
| F7 | why does the Python sentinel survive at the two oldest pins? | done 2026-09-02: the vendored harness dispatches on `signatureInterface`, absent before v1.1.0.38, so it skips all 45 sigVer cases and exits 0 at both pins on both builds; the control pin kills the sentinel; `n_cases_replayed` is the census figure, not the run's | `F7-voided-sentinels/out/` |
| F2 | do the nine rejected hint-weight candidates separate the native mutant, and what witness exists? | done 2026-09-02: `validated.jsonl` regenerated 18 of 18; the nine candidates are rejected by the mutant too (zero witnesses); five corpus signatures with an empty hint row give five Python witnesses at ML-DSA-65 and 87 and none on the native decoder | `F2-hint-weight-witness/out/` |
| F3 | what does the matrix look like with the commitment hash as a column? | done 2026-09-02: MASKED appears for ML-DSA (both hint clauses at r2025-02-21, trailing-zeros at the newest pin), the column is COVERED everywhere and agrees with the verdicts at all 18 non-voided pairs; trailing-zeros' coverage at seven middle pins was one mislabelled z case with its flip in the hint padding, gone at r2026-07-31 | `F3-commitment-hash-view/out/` |
| F4 | what does the live Demo server issue, and does the paper's oracle hold on it? | done 2026-09-03: both sample sets match the published v1.1.0.43 files group for group and count for count; the hotfix build is live (standard-length modulus negatives, the z flip inside z); zero norm-bound violations after the fix; sentinel killed and both norm-bound mutants surviving on the live set on both ML-DSA substrates; ML-KEM modulus and hash mutants killed; one hint-weight violation, the first at any state | `F4-demo-server/out/` |

## Promotion

Promotion moves an experiment's outputs into the canonical files through the
regular commands (`cupel differential` without `--out`, `cupel matrix`, the
witness constructor in `src/cupel/analysis/witness.py`) and regenerates every
dependent surface. It is a reject-path or extension action; shepherding admits
text changes only. The per-fill NOTE.md records what promotion would move.
