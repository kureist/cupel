# F1: the community corpus against the mldsa-native mutants, predictions first

Question: does the Wycheproof ML-DSA corpus (631 cases, pinned in
`data/corpora/PINS.toml`) kill the seven mldsa-native mutants as it killed the
eight py-acvp-pqc mutants, on the same corpus in one run?

Registered 2026-09-02 before the driver was run. The mechanism claims come from
reading `vendor/mldsa-native/mldsa/src/packing.c` at the pin, not from a run.

1. The sentinel `fips204.alg08.commitment-hash:neutralize` is KILLED at all
   three parameter sets. If it survives anywhere the run is void.
2. `z-inf-norm:neutralize` and `z-inf-norm:strengthen` are KILLED at all three
   sets, the first by the `InfinityNormViolation` cases and the second by valid
   `BoundaryCondition` cases at the bound.
3. `hint-ordering:neutralize` and `hint-ordering:wrong-operator` are KILLED at
   all three sets by the repeated-hint cases.
4. `hint-trailing-zeros:neutralize` is KILLED at all three sets by the
   non-zero-padding cases.
5. `hint-weight:neutralize` SURVIVES at ML-DSA-44 and is KILLED at ML-DSA-65 and
   ML-DSA-87, by one case each (the "omega+1 hints encoded so the extra hint
   overlaps limits[0]" cases). Reason: with the tally guard removed, the C
   decoder reads the slot at `packed_hints[omega]` as an index and it equals
   the row-0 tally, so the extra hint decodes consistently; the 44 corpus
   carries only the backwards-tally shape, which the C decoder refuses by
   ordering because it derives `old_hint_count` from the previous tally byte.
   The py-acvp-pqc arm was KILLED at all three. This is the risky prediction
   and the cross-lineage disagreement it implies is the finding either way.
6. Zero MALFORMED rows: no mutant accepts a case the pristine build accepts
   and rejects it, or the reverse in the wrong direction.
7. The harness refuses, before the library runs, every case whose public key
   or signature is the wrong length and every case whose context exceeds 255
   bytes; those refusals are identical on pristine and mutant builds and never
   flip.
8. Planted check: the ML-DSA-44 file replayed as ML-DSA-65 yields refusals on
   every case and zero acceptances, so a refusal can never read as an
   acceptance.
