# F7: why the Python sentinel survives at the two oldest pins

Run 2026-09-02 on branch `revision`, `vendor/py-acvp-pqc` at its pin, with
`CUPEL_OFFLINE=1 python3 experiments/F7-voided-sentinels/reproduce.py`. The
script exports the pinned sigVer corpus at r2024-10-07, r2024-11-05 and the
control r2025-02-21, runs the whole-corpus driver (`cupel_driver.py`) and the
per-case driver (`cupel_percase.py`) on the pristine tree and with the
commitment-hash sentinel applied, and restores the tree in a `finally`. The
first complete run parsed the driver's skip tally with the wrong pattern and
recorded 0 where the driver printed 45 (`out/run-attempt3-skip-parse.log`);
the pattern was corrected to the driver's own `SKIP=` summary line and the run
repeated. `out/evidence.jsonl` and `out/stdout/` are from the repeated run.

## Result, against the registered predictions

Both predictions held.

| pin | build | whole-corpus driver | per-case driver |
|---|---|---|---|
| r2024-10-07 | pristine | exit 0, PASS 0, FAIL 0, SKIP 45 | 0 cases, 45 skipped |
| r2024-10-07 | sentinel | exit 0, PASS 0, FAIL 0, SKIP 45 | 0 cases, 45 skipped |
| r2024-11-05 | pristine | exit 0, PASS 0, FAIL 0, SKIP 45 | 0 cases, 45 skipped |
| r2024-11-05 | sentinel | exit 0, PASS 0, FAIL 0, SKIP 45 | 0 cases, 45 skipped |
| r2025-02-21 | pristine | exit 0, PASS 180, FAIL 0 | 180 cases, 0 mismatches |
| r2025-02-21 | sentinel | exit 1, PASS 73, FAIL 107 | 180 cases, 107 mismatches |

At the two oldest pins the sigVer file holds 3 groups and 45 cases, no group
carries `signatureInterface`, and the public key sits on the group rather than
the case. At the control it holds 12 groups and 180 cases with both fields
where the vendored harness expects them. The control is the planted check: the
same sentinel, the same drivers, and it dies.

## The cause

`test_mldsa.py` in the vendored tree dispatches verification on the group's
`signatureInterface`. The releases before v1.1.0.38 have no such field, so no
branch runs, every case is counted as a skip, and the driver exits 0 with a
FAIL count of 0. `cmd_measure` reads exit 0 as "nothing killed" and records
SURVIVED for every mutant at that pin, the sentinel included. The row's
`n_cases_replayed` is 180, which is the census figure the measure command copies
in (`src/cupel/cli/main.py`, the census read near line 815), not what the
substrate did: the sigVer file at that pin holds 45 cases and the driver
dispatched none of them. MUT-5 then voids the release with the reason "a
declared sentinel survived at this release", which is the symptom.

So the two voided states are not a property of the pins or of the sentinel.
They are a harness that refuses an older vector format by skipping it silently,
seen through a measurement that counts cases from the census instead of from
the run.

## The durable fix, for promotion time and not before

1. The whole-corpus driver already prints `ML-DSA SigVer cupel: SKIP= n` when
   it skips; the per-case driver already prints `n_skipped`. `native.RunResult`
   gains `dispatched` and `skipped`, parsed from those lines.
2. `cmd_measure` records `n_cases_dispatched` beside `n_cases_replayed`. The
   two numbers are different quantities and the row should carry both.
3. A driver that dispatches zero cases exits 6. `cmd_measure` maps exit 6 to a
   state of its own (a vacuous baseline), never to SURVIVED, so a sentinel
   cannot "survive" a run that never reached it.
4. MUT-5 keeps voiding the release, with `voided_reason` stating the cause:
   the baseline dispatched 0 of 45 sigVer cases because the pin predates
   `signatureInterface`.

Do not drop the two releases from the series. `nPins` would fall from 11 to 9
and every per-pin count in the paper would move; the voiding already keeps
them out of every kill count. The change is to the reason, not the rows.

## What this changes in the paper

No number. The submitted text says the two states are voided without a cause;
the revision can state the cause in one sentence and cite this directory. The
response pack carries it as a one-line factual correction.
