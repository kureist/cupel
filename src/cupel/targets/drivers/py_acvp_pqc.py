"""Replay the exported ACVP corpus against py-acvp-pqc and exit non-zero on any failure.

Copied into the vendored tree as `cupel_driver.py` by `targets.native.build`.
It lives here, in cupel, rather than in the substrate, for the same reason the
mutation records do: `vendor/` is reproduced from a pin and nothing committed may
depend on an edit made inside it.

Why a driver at all. The substrate's own `test_mldsa()` prints a total and
returns None, so it cannot serve as an oracle. The three per-function testers it
wraps do return fail counts, so this sums them and turns the result into the exit
code cupel's harness contract requires: zero if and only if every replayed case
matched its expected result.

The substrate loads its corpus at import time from a fixed relative path, so the
corpus must already be exported before this runs. `export_corpus` does that.
"""

import sys

FAILED_IMPORT = 3


def main() -> int:
    try:
        from fips204 import ML_DSA
        import test_mldsa as harness
    except Exception as exc:                      # noqa: BLE001
        # A mutation that breaks the module at import time is a malformed
        # mutant, not a killed one, and the distinction matters: reporting it
        # as KILLED would credit the corpus with detecting something no vector
        # ever saw.
        print(f"cupel-driver: import failed: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return FAILED_IMPORT

    dsa = ML_DSA()
    fail = 0
    fail += harness.mldsa_test_keygen(harness.keygen_kat, dsa, "cupel")
    fail += harness.mldsa_test_siggen(harness.siggen_kat, dsa, "cupel")
    fail += harness.mldsa_test_sigver(harness.sigver_kat, dsa, "cupel")
    print(f"cupel-driver: TOTAL FAIL = {fail}")
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
