"""Replay the pinned ML-DSA community corpus through the compiled substrate.

The Python arm of the differential imports its substrate and calls it. This arm
cannot: `mldsa-native` is C and the entry point is a binary. It drives the
substrate's ACVP harness binary one case per invocation and reports the same
record shape as the other two drivers, so `cmd_differential` does not care
which arm produced it.

WHICH BINARY. The tree carries two verifiers with the same argv grammar. The
Wycheproof one (`test/wycheproof/wycheproof_mldsa.c`) prints `decode_error=1`
and exits 0 when an argument cannot be decoded, so a wrong-length key would read
as an acceptance to any caller that trusts the exit status; it is also not built
by `make acvp`. The ACVP one (`test/acvp/acvp_mldsa.c`) exits 1 with a usage
line on the same input, is already built, and is the binary the per-case replay
drives, so a differential on it differs from the published-vector replay in its
input and in nothing else.

WHAT COUNTS AS WHAT. Exit 0 is an acceptance. Exit 1 with the usage line on
stderr is the harness refusing to construct the input at all (a key or signature
of the wrong length, a context over 255 bytes), which is a decision the library
never saw and is recorded as `harness_refused`. Any other non-zero exit is the
library rejecting. Keeping the three apart matters for the same reason it does
on the ML-KEM arm: SUB-03 says the C API discharges length checks in its type,
and a refusal must not be read as a runtime check firing.

Output is JSON Lines on stdout, one object per case, prefixed so the reader can
ignore anything the substrate prints. A `summary` object comes last.
"""

import json
import subprocess
import sys
from pathlib import Path

PREFIX = "cupel-community: "
BAD_INPUT = 4
NO_BINARY = 5

LEVEL = {"ML-DSA-44": "44", "ML-DSA-65": "65", "ML-DSA-87": "87"}
USAGE = "sigVer message=HEX context=HEX signature=HEX pk=HEX"


def _binary(tree: Path, param_set: str) -> Path:
    lvl = LEVEL.get(param_set)
    if lvl is None:
        print(f"{PREFIX}unknown parameter set {param_set}", file=sys.stderr)
        raise SystemExit(BAD_INPUT)
    return tree / "test" / "build" / f"mldsa{lvl}" / "bin" / f"acvp_mldsa{lvl}"


def _sigver(binary: Path, pk: str, case: dict) -> tuple[bool, str | None]:
    """The substrate's decision on one case: (accepted, why not)."""
    proc = subprocess.run(
        [str(binary), "sigVer", f"message={case.get('msg', '')}",
         f"context={case.get('ctx', '')}", f"signature={case.get('sig', '')}",
         f"pk={pk}"],
        capture_output=True, text=True, timeout=300)
    if proc.returncode == 0:
        return True, None
    if proc.returncode == 1 and (USAGE in proc.stderr or "Argument " in proc.stderr):
        return False, "harness_refused"
    return False, f"exit{proc.returncode}"


def main() -> int:
    if len(sys.argv) != 3:
        print(f"{PREFIX}usage: cupel_community.py <file.json> <param-set>",
              file=sys.stderr)
        return BAD_INPUT
    path, param = sys.argv[1], sys.argv[2]

    tree = Path(__file__).resolve().parent
    binary = _binary(tree, param)
    if not binary.exists():
        print(f"{PREFIX}{binary} not built; run `make acvp` in the tree",
              file=sys.stderr)
        return NO_BINARY

    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)

    n = 0
    for group in doc.get("testGroups", []):
        # Wycheproof's ML-DSA groups carry no parameterSet; the set is the
        # file's, given on the command line, and the filter below only bites
        # if a future file adds the field.
        if group.get("parameterSet") not in (param, None):
            continue
        pk = group.get("publicKey") or group.get("pk") or ""
        for case in group.get("tests", []):
            if not case.get("sig"):
                continue
            accepted, raised = _sigver(binary, pk, case)
            n += 1
            print(PREFIX + json.dumps({
                "tc_id": case.get("tcId"),
                "param_set": param,
                "accepted": accepted,
                "raised": raised,
                "declared": case.get("result"),
                "flags": sorted(case.get("flags", [])),
                "comment": case.get("comment", ""),
            }))
    print(PREFIX + json.dumps({"summary": True, "n_cases": n,
                               "param_set": param, "file": path}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
