# F2: the hint-weight clause, three ways

Run 2026-09-02 on branch `revision`, both vendored trees at their pins,
`CUPEL_OFFLINE=1` throughout. Three scripts, in the order registered in
`PREDICTIONS.md`:

- `replay_recorded.py` (F2a) regenerates the 18 mldsa-native rows of
  `witness/validated.jsonl` through `cupel.analysis.validate.run`, its first
  importer;
- `replay_mutant.py` (F2b) replays the nine rejected hint-weight candidates,
  with the nine sig-length candidates beside them, on the pristine binaries and
  under `mldsa-native:fips204.alg21.hint-weight:neutralize`;
- `construct_backwards.py` with `py_verify_helper.py` (F2c) builds the witness
  from the corpus and replays it on both lineages, pristine and mutant.

Every mutation is applied in a `try` and restored in a `finally`; the native
binaries are rebuilt after restoring and their digests checked against the
pristine ones. Every prediction in `PREDICTIONS.md` held.

## F2a: the recorded file is regenerable

`out/validated.diff.json`: 18 recorded, 18 regenerated, 0 differences on the
recorded key set. Nine hint-weight candidates come back REJECTED_BY_LIBRARY
(exit 250) and nine sig-length candidates NOT_REPRESENTABLE, the harness
refusing the length before the library sees the bytes. `witness/PROVENANCE.toml`
declares the file hand-recorded; at promotion it can cite this script.

## F2b: the nine candidates do not separate the mutant

`out/mutant_replay.jsonl`: every source case is accepted by the pristine build
and by the mutant (the vacuity guard, exit 0 both ways); every hint-weight
candidate is rejected by both (exit 250); every sig-length candidate is refused
by the harness under both. Zero witnesses, as registered. The reason is the
decoder's structure: with the tally guard removed, `mldsa-native` still derives
the row's starting index from the previous tally byte, so the omega+1 hint that
the candidate plants is read as an out-of-order index and the ordering check
refuses it. `isolates_clause=true` on those nine rows is the battery's
applicability convention (the other hint predicates return None once the tally
guard fires), not a claim that the implementation separates the clause. The
revision text must say so.

## F2c: the witness that exists

At r2026-07-31 the three ML-DSA files hold six valid signatures with an empty
hint row (`out/empty_row_census.jsonl`). Five are usable: an empty row i with
i >= 1 has the same tally byte as row i-1, and zeroing it makes the tally go
backwards. They are exactly the registered five, all in
`ML-DSA-sigGen-FIPS204-tr1`: ML-DSA-65 tcId 440 (row 2), 467 (row 3), 647 (row
1) and ML-DSA-87 tcId 348 (row 3), 518 (row 4). The sixth, ML-DSA-65
`ML-DSA-sigGen-FIPS204` tcId 322, has row 0 empty; its tally is already 0 and
the construction is a no-op there. None exists for ML-DSA-44.

The battery scores every source as violating nothing and every built case as
violating exactly `fips204.alg21.hint-weight` (`out/backwards_cases.jsonl`).

`out/witness_backwards.jsonl`, one flat `witness/1` row per case per target:

| target | source pristine / mutant | case pristine / mutant | witnesses |
|---|---|---|---|
| py-acvp-pqc | accept / accept | reject / accept | 5 of 5 |
| mldsa-native | accept / accept | reject / reject | 0 of 5 |

The Python decoder keeps Algorithm 21's running index; with the
`y[omega+i] < index` guard gone the zeroed row is an empty range and the
signature decodes as the original, so the mutant accepts what the pristine
verifier rejects. The C decoder re-reads the row from the previous tally and its
ordering check refuses the result under both builds. Same clause, same
operator, five witnesses on one lineage and none on the other, which is the
decoder-structure difference F1 measured from the other side (Wycheproof tcId
137/150/163 kill the Python mutant and never the native one).

The interfaces matter here. cupel's own per-case path for C targets drives only
the external pure door (`runner/percase.py::run_sigver` skips pre-hash and
internal groups on purpose). Two of the five sources are internal
(`sigVerInternal`), two are pre-hashed with SHAKE-256
(`sigVerPreHashShake256`), one is external pure (`sigVer`); the script builds
each command as mldsa-native's own client does, and the sources' acceptance
under both builds is the check that each door is the right one.

## What this changes in the paper

The submitted K.4 leaves hint-weight without an isolating witness on either
lineage. Now: five corpus-derived witnesses on the Python lineage at ML-DSA-65
and ML-DSA-87; on the native lineage the non-equivalence at 65 and 87 rests on
F1's community cases, and ML-DSA-44 has none on either lineage (no empty-row
signature exists for it at any pin; a self-signed one is the open item). The
nine `validated.jsonl` rows stay what they are, with their meaning stated
correctly. A shepherded accept admits the correction of meaning; the witnesses
are revision text.
