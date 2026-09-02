# F4 predictions, registered before the first vector set is requested

Registered 2026-09-02 UTC (2026-09-03 local), after one login and one session
listing and before any test session was created.

## Premises, verified before registration and not outcomes

- Access: certificate issued 2026-09-02 by the NIST CVP Demo CA, matching the
  4096-bit key generated on 2026-09-02; login by TLS client certificate plus an
  8-digit HMAC-SHA256 TOTP over 30-second steps (the parameters of libacvp's
  `app/totp/totp.c` and `include/acvp/acvp.h`). One login succeeded and
  `GET /testSessions` listed zero sessions. `GET /acvp/v1/` returns 404, so the
  server exposes no build identifier and the build is inferred from the vectors.
- Upstream at registration: v1.1.0.43 "including hotfix patches" (commit
  975de31e, 2026-08-12) is the newest release; PR #472 is unmerged; #460 is
  closed, #462, #468 and #470 are open. The hotfix moves the ML-DSA "modified
  signature - z" bit flip from index 2λ+1 to Count − (2λ+1) of the signature's
  bit array, and fixes the ML-KEM manipulator's accumulation so the modified
  encapsulation key keeps its standard length.
- Sessions are requested with `isSample: true`, one algorithm per session, using
  the server's own registration examples with `vsId` and `isSample` removed.
  The protocol says sample sets may contain fewer cases. Prompts carry no
  `reason` label (verified on the published v1.1.0.43 files), so shapes are
  inferred from the battery, the F3 commitment predicate, and `testPassed`.
- Everything the server returns is written under `out/`; nothing under
  `results/`, `witness/` or `data/` changes.

## Predictions

1. Both registrations are accepted unchanged and each session yields exactly
   one vector set.
2. Structure matches the published sample files: ML-DSA sigVer has 12 groups
   (three parameter sets, the interface and pre-hash combinations of the
   published file) with per-group counts equal to or fewer than the published
   15; ML-KEM encapDecap has 12 groups (three sets, four functions) with
   per-group counts equal to or fewer than the published ones (165 total).
3. ML-DSA negatives split, by the battery: about a quarter violate a hint
   structure clause (ordering or trailing zeros); the rest violate only the
   commitment hash in the extended view. Zero cases violate the z-norm bound
   and zero violate the signature length, because the moved flip changes one
   coefficient of z by a low power of two and the corpus never sits within that
   distance of the bound. Hint-weight is ABSENT.
4. Every `testPassed: true` case is accepted and every `testPassed: false`
   case rejected by the pristine substrates (baseline agreement 100 percent),
   and no valid case violates any clause (the PC-1 equivalent).
5. Replaying the Demo sigVer set on py-acvp-pqc: the commitment-hash sentinel
   is KILLED; z-norm neutralize and wrong-constant SURVIVE; trailing-zeros
   neutralize SURVIVES (masked by the commitment hash, as F3 found at the
   newest pin); hint-weight neutralize SURVIVES; hint-ordering wrong-operator
   SURVIVES. On mldsa-native (external pure interface only): the sentinel is
   KILLED, z-norm SURVIVES, trailing-zeros SURVIVES, and ordering neutralize is
   KILLED if and only if the set contains an ordering case whose hint set is
   unchanged (one of sixteen at the newest pin; a smaller sample may hold none).
6. ML-KEM: every encapsulationKeyCheck negative has the standard key length for
   its set and at least one 12-bit coefficient at or above q, so ek-modulus is
   COVERED; decapsulationKeyCheck negatives violate dk-hash, COVERED; the three
   length clauses are ABSENT. On mlkem-native, ek-modulus neutralize and dk-hash
   neutralize are KILLED; the length mutants have nothing to reach.
7. The build inference: predictions 3 and 6 together identify the hotfix build.
   If instead a "modified signature - z" case shows a hint-block flip (a
   trailing-zeros or ordering violation on a case with an otherwise unchanged z)
   at a rate near a quarter of the negatives, the Demo runs the pre-hotfix code.

## What a miss would mean

A miss on 3 (norm-bound violations appear) means the hotfix does produce a
large z and the paper's "the gap survived the fix" needs the live-server
statement corrected. A miss on 5 (the z-norm mutant killed) means a case
violates the norm bound alone, which no published pin has shown. A miss on 2
in the direction of more cases than the published files says the sample files
are a subset of what the server issues, which is the sampling question the
review raised, answered in the other direction.
