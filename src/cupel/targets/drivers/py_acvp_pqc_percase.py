"""Emit one accept-or-reject record per ML-DSA verification case.

Copied into the vendored tree as `cupel_percase.py` by `targets.native.build`,
for the same reason as the whole-corpus driver: nothing committed may depend on
an edit made inside `vendor/`.

Why this exists. The whole-corpus driver answers "did the mutant break the run",
which cannot tell a kill from a degeneracy. Deleting a check can only widen
acceptance, so a check-deletion mutant that breaks a case the standard calls
valid is malformed and its verdict is not evidence of coverage. Distinguishing
the two needs the per-case decision, and the substrate's own tester returns only
a count.

The dispatch below is a copy of the one in `test_mldsa.mldsa_test_sigver`, which
is a drift risk: if upstream changes how a group is routed, a copy silently
routes some cases through the wrong door and every verdict computed from it is
wrong in a way that looks like a finding. So the copy is checked rather than
trusted. After classifying every case, this driver recomputes the substrate's own
total and refuses to emit anything if the two disagree.

Output is JSON Lines on stdout, one object per case, with a single `summary`
object last. The substrate prints its own progress to stdout, so every line this
driver emits is prefixed and the reader takes only prefixed lines.
"""

import io
import json
import sys
from contextlib import redirect_stdout

PREFIX = "cupel-percase: "
FAILED_IMPORT = 3
DISPATCH_DISAGREES = 4


def _observe(dsa, x):
    """The implementation's accept-or-reject decision, or None if not dispatched."""
    if x["preHash"]:
        return dsa.hash_ml_dsa_verify(
            pk=bytes.fromhex(x["pk"]), m=bytes.fromhex(x["message"]),
            sig=bytes.fromhex(x["signature"]), ctx=bytes.fromhex(x["context"]),
            ph=x["hashAlg"], param=x["parameterSet"])
    if x["externalMu"]:
        return dsa.verify_internal(
            pk=bytes.fromhex(x["pk"]), mp=None, sig=bytes.fromhex(x["signature"]),
            param=x["parameterSet"], mu=bytes.fromhex(x["mu"]))
    if x["signatureInterface"] == "external":
        return dsa.verify(
            pk=bytes.fromhex(x["pk"]), m=bytes.fromhex(x["message"]),
            sig=bytes.fromhex(x["signature"]), ctx=bytes.fromhex(x["context"]),
            param=x["parameterSet"])
    if x["signatureInterface"] == "internal":
        return dsa.verify_internal(
            pk=bytes.fromhex(x["pk"]), mp=bytes.fromhex(x["message"]),
            sig=bytes.fromhex(x["signature"]), param=x["parameterSet"])
    return None


def main() -> int:
    try:
        from fips204 import ML_DSA
        import test_mldsa as harness
    except Exception as exc:                      # noqa: BLE001
        print(f"{PREFIX}import failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return FAILED_IMPORT

    dsa = ML_DSA()
    records, mismatches, skipped = [], 0, 0
    for x in harness.sigver_kat:
        try:
            observed = _observe(dsa, x)
        except Exception as exc:                  # noqa: BLE001
            # A mutant that raises on some input has rejected it as far as any
            # caller can tell, and recording that is more honest than dropping
            # the case. The exception is carried so a reader can see it was not
            # an ordinary refusal.
            observed, note = False, f"{type(exc).__name__}: {exc}"
        else:
            note = None
        if observed is None:
            skipped += 1
            continue
        expected = x["testPassed"]
        if observed != expected:
            mismatches += 1
        records.append({
            "tc_id": x["tcId"], "param_set": x["parameterSet"],
            "reason": x.get("reason"), "expected_pass": expected,
            "observed_pass": bool(observed), "raised": note,
        })

    # The equivalence check. `mldsa_test_sigver` returns its own mismatch count
    # over the same list, so a dispatch that has drifted from the copy above
    # produces a different number and this refuses rather than emitting records
    # that would look perfectly well formed.
    with redirect_stdout(io.StringIO()):
        theirs = harness.mldsa_test_sigver(harness.sigver_kat, dsa, "cupel")
    if theirs != mismatches:
        print(f"{PREFIX}dispatch disagrees with the substrate: this driver counts "
              f"{mismatches} mismatches, test_mldsa counts {theirs}. The copied "
              f"dispatch has drifted; do not trust these records.", file=sys.stderr)
        return DISPATCH_DISAGREES

    for r in records:
        print(PREFIX + json.dumps(r, sort_keys=True))
    print(PREFIX + json.dumps({
        "summary": True, "n_cases": len(records), "n_skipped": skipped,
        "n_mismatches": mismatches,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
