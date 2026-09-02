# F2: the hint-weight candidates, the mutant, and the witness that exists

Registered 2026-09-02 before any of the three scripts ran. The mechanism
claims were read from `vendor/mldsa-native/mldsa/src/packing.c` and
`vendor/py-acvp-pqc/fips204.py` at their pins.

## F2a, regenerating the recorded validation

1. Replaying the 18 mldsa-native candidates in `witness/direct.jsonl` through
   `cupel.analysis.validate.run` against the pristine ACVP binaries reproduces
   the 18 recorded rows of `witness/validated.jsonl` exactly on their recorded
   key set: 9 `REJECTED_BY_LIBRARY` for `fips204.alg21.hint-weight` and 9
   `NOT_REPRESENTABLE` for `fips204.s3.6.2.sig-length`.

## F2b, the nine candidates through the mutant

2. Each candidate's unperturbed source case is ACCEPTED by the pristine binary
   (the vacuity guard) and the candidate is REJECTED (exit 250).
3. With `mldsa-native:fips204.alg21.hint-weight:neutralize` applied and the
   binaries rebuilt, **all nine candidates are still REJECTED**. Setting the
   last tally byte to omega+1 makes `mld_sig_unpack_hints` iterate
   `j = old_hint_count .. omega` over zero-padded slots and the row-0 tally byte
   and read them as indices; the ordering check at `packing.c:175` fires on the
   first zero, or the changed hint moves the commitment hash. The recorded
   `isolates_clause = true` is the battery's applicability convention (the
   ordering and trailing-zero predicates return None once the tally guard
   fires), not a fact about the implementation. So these nine are not
   non-equivalence witnesses, and the experiment records that.
4. The mutant still ACCEPTS every unperturbed source (the mutant is not
   degenerate), and the sig-length candidate is still refused by the harness
   under the mutant (acceptance is not universal).

## F2c, the witness that exists

5. At r2026-07-31 the corpus holds exactly five valid ML-DSA signatures with an
   empty hint row, all in `ML-DSA-sigGen-FIPS204-tr1`: ML-DSA-65 tcId 440, 467,
   647 and ML-DSA-87 tcId 348, 518; none for ML-DSA-44 at any pin.
6. Zeroing that row's tally byte yields a case the battery scores as violating
   exactly `fips204.alg21.hint-weight` (isolating), because Algorithm 21's
   running index makes a lower tally a weight-order violation and nothing else.
7. On py-acvp-pqc the pristine verifier REJECTS all five and the hint-weight
   mutant ACCEPTS all five: with the `y[omega+i] < index` guard removed the row
   stays empty and the signature decodes as the original. Five non-equivalence
   witnesses on the Python lineage.
8. On mldsa-native both pristine and mutant REJECT all five, because the C
   decoder derives `old_hint_count` from the previous tally byte and the next
   row then re-reads from index 0, which the ordering check refuses. Zero
   witnesses on the native lineage from this construction; the native
   non-equivalence for 65 and 87 rests on F1's Wycheproof tcId 160 and 173.
