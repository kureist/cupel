# F7: why the Python sentinel survives at the two oldest pins, predictions first

Question: at r2024-10-07 and r2024-11-05 every py-acvp-pqc verdict is recorded
SURVIVED with `harness_returncode 0`, including the commitment-hash sentinel,
and MUT-5 voids both states without a cause. What is the cause?

Registered 2026-09-02 before `reproduce.py` was run. The claimed mechanism was
read from the vectors and the substrate's loader, not observed.

1. At those two pins the ML-DSA sigVer vector files carry 3 groups and 45
   cases with no `signatureInterface`, `preHash` or `externalMu` group fields
   (those arrived upstream at v1.1.0.38 = r2025-02-21), and the public key sits
   on the group rather than the case.
2. `vendor/py-acvp-pqc/test_mldsa.py::mldsa_test_sigver` dispatches on those
   fields and takes no branch when they are absent, so every case counts as a
   skip; the same holds for `mldsa_test_siggen`. The whole-corpus driver sums
   failure counts and exits 0.
3. Therefore at both pins the pristine build and the commitment-hash sentinel
   both exit 0 with zero sigVer cases dispatched and 45 skipped; the baseline
   "passed" vacuously, and only the sentinel caught it.
4. At the control pin r2025-02-21 the same procedure dispatches every sigVer
   case, and the sentinel exits non-zero. If the control does not show that,
   the reproduction proves nothing.
5. `n_cases_replayed` in `results/verdicts.jsonl` (180 at those pins) is the
   census count of the target's directories, not an observation, which is why
   the record could not see this.
