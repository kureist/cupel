# F4: what the live Demo server issues, and whether the oracle holds on it

Run 2026-09-02 18:34 to 19:40 UTC (2026-09-03 local), against
`https://demo.acvts.nist.gov` with the certificate issued 2026-09-02 and an
8-digit HMAC-SHA256 TOTP. `acvts_client.py` logs every request and response
under `out/log/` with tokens redacted; the pulled sets are under
`out/sessions/`; `compare.py` writes `out/compare.json`; `replay.py` writes
`out/replay/<target>.jsonl`. Test sessions 765275 (ML-KEM encapDecap) and
765285 (ML-DSA sigVer), both `isSample`, one algorithm each; session 765276
was created and abandoned because its token, which the server returns only in
the create response, was not kept. All three expire on 2026-10-02. Nothing was
posted anywhere.

## Result, against the registered predictions

Every prediction held except a single case under prediction 3.

1. Both registrations were accepted unchanged; one vector set each.
2. Structure: identical to the published v1.1.0.43 sample files, group for
   group and count for count. ML-DSA sigVer 12 groups, 180 cases, 144
   negative; ML-KEM encapDecap 12 groups, 165 cases, 30 negative. Not fewer,
   as the protocol permits for samples: the same.
3. ML-DSA negatives: 36 of 144 violate a hint structure clause (ordering 14,
   trailing zeros 21, weight 1); the other 108 violate nothing in the paper's
   battery and every one of the 144 fails the recomputed commitment hash.
   Zero violate the norm bound, zero the signature length. The miss: one case
   violates hint-weight (ML-DSA-44, internal interface, tcId 114, tallies
   17, 39, 62, 81 against omega 80), the first hint-weight violation at any
   measured state; the published pins have the column ABSENT everywhere.
4. Baselines: py-acvp-pqc 180 of 180, mldsa-native 45 of 45 (external pure
   groups), mlkem-native 165 of 165 agree with the server's expected results;
   no valid case violates any clause.
5. On the live ML-DSA set, py-acvp-pqc: commitment-hash sentinel KILLED;
   z-norm neutralize and wrong-constant SURVIVED; trailing-zeros, hint-weight,
   hint-ordering wrong-operator and hint-decode strengthen SURVIVED; z-norm
   strengthen KILLED (one valid case rejected). mldsa-native: sentinel KILLED,
   z-norm neutralize and producer SURVIVED, strengthen KILLED, ordering
   neutralize and wrong-operator SURVIVED, trailing-zeros and hint-weight
   SURVIVED. The conditional in the prediction resolved to SURVIVED: none of
   the 4 ordering cases in the external pure groups keeps its commitment
   hash, and none of the 35 hint cases anywhere in the set does, so both hint
   clauses are MASKED on the live set in the extended view.
6. ML-KEM: every encapsulationKeyCheck negative has the standard key length
   (800, 1184, 1568 bytes) and ek-modulus is COVERED 15 of 15 isolated;
   dk-hash COVERED 15 of 15; the three length clauses and the embedded-ek
   modulus ABSENT. On mlkem-native: ek-modulus neutralize KILLED, dk-hash
   neutralize KILLED, ek-modulus strengthen KILLED (15 valid keys rejected).
7. Build: the 12 August hotfix is what the Demo runs. Live generation gives
   standard-length modulus negatives (the pre-hotfix manipulator could not),
   and the hint violations sit at one quarter of the negatives, not the half
   the pre-hotfix flip in the hint block would add.

## What this says

- The published sample files are what the server issues: same generator, same
  group plan, same counts, same clause coverage. The sampling assumption the
  review questioned holds at this state, for these two algorithms.
- After the code fix, the norm-bound gap is unchanged on the live server. The
  moved flip changes one coefficient of z by a low power of two, the modified
  signature is still rejected by the commitment hash, and the z-norm mutants
  survive on the server's own vectors exactly as they did on every published
  pin. The paper's "the gap survived the fix" now has a live-server statement.
- One hint-weight case appeared. The hint modification lands at random, and
  this draw pushed a tally one past omega. Coverage of that clause is a matter
  of chance per draw, which is a stronger form of the paper's point about
  coverage moving under ordinary maintenance: it moves between two draws of
  the same generator at the same commit.

## Limits

A sample session is one random draw; nothing here is a pinned file, so the
twelfth-pin candidate F11 (the hotfix commit through `vectors fetch`) still
stands for the reproducible record. The server exposes no build identifier;
the build inference rests on predictions 3 and 6. Prompts carry no reason
labels, so misattribution cannot be scored on the live set. The C ML-DSA path
covers the external pure interface only, as in the paper.

## Added 2026-10-07: why the tightened norm check died on the live draw

Item 5 above records the tightened norm check as KILLED on both lineages with one
valid case rejected, and did not say which case or why. It is ML-DSA-87, group 5,
tcId 73, an external pure case whose largest response coefficient sits exactly one
unit inside the bound (distance 1 from gamma1 - beta). At every published state the
nearest valid verification case sits at least 19 units away
(`results/boundary_margins.jsonl`). So the strict norm verdict, like the hint-weight
violation, moved with one random draw. `bin/experiment_tables.py` recomputes the
distance from the pulled session as `nDemoClosestValidMargin`.
