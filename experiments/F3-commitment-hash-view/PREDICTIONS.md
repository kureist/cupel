# F3 predictions, registered before any script exists

Question: what does the violation matrix look like when the commitment hash is
a battery column? The submitted battery has no predicate for
`fips204.alg08.commitment-hash`, so MASKED cannot occur for ML-DSA and the 648
cases whose labels name that clause are scored `no-predicate`. This fill adds
the column in memory, never in `src/`, and regenerates the three matrix files
under `experiments/` as a second view.

## Premises, verified before registration and not outcomes

- The predicate recomputes c-tilde exactly as the substrate's own
  `ML_DSA.verify_internal` does (`vendor/py-acvp-pqc/fips204.py:351-405`):
  A from rho, tr = H(pk, 64), mu = H(tr || M', 64), c from c-tilde,
  w'approx = NTT^-1(A z - c t1 2^d), w1' = UseHint(h, w'approx),
  c-tilde' = H(mu || w1Encode(w1'), lambda/4). The clause is violated when
  c-tilde' differs from the c-tilde carried in the signature. The z norm is
  not part of this predicate; it has its own column.
- M' follows the interface as `py_acvp_pqc_percase._observe` dispatches it:
  external pure `00 || len(ctx) || ctx || M`; pre-hash `hash_ml_dsa_pad`
  (`01 || len(ctx) || ctx || OID || PH(M)`); external-mu uses the case's `mu`
  directly; internal uses the message as M'. The two oldest pins carry no
  `signatureInterface`; a valid case there (r2024-10-07 sigVer tcId 1)
  verifies under the internal framing and fails under the external empty-context
  one, so the internal framing is what those pins mean.
- The hint is decoded leniently: Algorithm 21 with its three structural
  guards removed and the running index kept, which is the union of the three
  Python hint mutants. A hint region the lenient decoder cannot read (an index
  past the region) makes the predicate not applicable, never violated.
- Cases without a public key are not applicable. At the two oldest pins the
  sigVer file carries the key on the group (45 cases each) and the sigGen file
  carries none, so only sigVer is applicable there.
- Baseline, from the frozen `results/`: at r2026-07-31 hint-ordering is
  COVERED 16 violating / 16 isolated, hint-trailing-zeros COVERED 20 / 20,
  hint-weight ABSENT; the non-voided verdicts there are ordering KILLED on the
  native lineage and trailing-zeros SURVIVED on both; at r2025-02-21 every
  hint mutant SURVIVED on both lineages; from r2025-04-24 to r2026-07-28
  ordering (native neutralize) and trailing-zeros (both lineages) are KILLED.
  Misattribution holds 648 `no-predicate` rows (36 "modified message" and 36
  "modified signature - commitment" at each of nine mapped releases) and 324
  `misattributed` rows, the "modified signature - z" cases whose flipped bit
  never crosses the z bound.

## Predictions

1. PC-1 equivalent: the predicate is False on every valid-labelled sigVer case
   and every applicable sigGen case at all eleven pins, with the internal
   framing at the two oldest.
2. Positive check: the predicate is True on every "modified message" and every
   "modified signature - commitment" case. All 648 `no-predicate` rows become
   `attributed`. The 324 `misattributed` rows stay misattributed, and their
   `violated` list now names `fips204.alg08.commitment-hash` instead of nothing.
3. The commitment-hash column is COVERED at all eleven pins. At r2026-07-31 it
   has at least 108 isolated cases (36 message, 36 commitment, 36 modified-z)
   and its co-violators are the hint clauses only.
4. At r2026-07-31 hint-ordering stays COVERED with fewer than 16 isolated
   (some ordering cases change the hint set, so c-tilde' moves too), and
   hint-trailing-zeros goes MASKED, every one of its 20 cases co-violating the
   commitment hash. That is the only statement consistent with trailing-zeros
   surviving on both lineages there while the column reads COVERED today.
5. At r2025-02-21 both hint clauses go MASKED.
6. From r2025-04-24 to r2026-07-28 both hint clauses stay COVERED.
7. Oracle consistency, per non-voided release and per hint clause: COVERED in
   the extended view pairs with at least one non-voided KILLED verdict for the
   clause on some lineage; MASKED pairs with none. A disagreement is recorded
   as a finding and not tidied.
8. Planted errors: flipping one byte of a valid case's c-tilde makes the
   predicate True; corrupting the external framing's domain byte makes it True
   on valid external cases, so the PC-1 equivalent would have refused the
   column. Both must fail as planted before any column is quoted.
9. hint-weight stays ABSENT and z-inf-norm keeps its counts at every pin; the
   new column changes no existing column's `n_violating`, only `n_isolated`
   and `co_violated_with`.
10. `results/`, `witness/` and `data/` stay byte-identical; `bin/selfcheck.py`
    and `bin/regen.py --headline` are unchanged.

## What a miss would mean

A PC-1 miss is a framing or decode error in the predicate, not a corpus fact,
and the column is not quoted until it is found. A miss on 4 or 7 says the
lenient decoder does not model what the two verifiers do with a malformed
hint, which is itself a result about the oracle and goes into the note as
such.
