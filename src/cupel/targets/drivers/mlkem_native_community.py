"""Replay the pinned ML-KEM community corpus through the compiled substrate.

The ML-DSA half of the differential drives an interpreted substrate, so its
driver imports the library and calls it. The ML-KEM half cannot: `mlkem-native`
is C, and the only entry point is a binary. This drives that binary, one case per
invocation, and reports the same shape of record so `cmd_differential` does not
care which arm produced it.

WHY NOT THE SUBSTRATE'S OWN CLIENT. `mlkem-native` ships `test/wycheproof/`,
which does most of this already, and it was tempting to shell out to that. Two
things stop it. It fetches its vectors over the network at run time from a commit
it pins itself, so a differential run would compare against a corpus this project
neither chose nor recorded, and control DIF-1 exists precisely to refuse that. And
it asserts rather than reports: it stops at the first case whose outcome differs
from the expectation, which is the correct behaviour for a conformance suite and
useless here, because the whole measurement is the set of cases whose outcome
differs between two builds. We reuse its binary, which is the tested part, and
replace the parts that would make the result unciteable.

WHAT COUNTS AS ACCEPTANCE. The binary prints `K=<hex>` when decapsulation
returned a shared secret, `decode_error=1` when an input could not be decoded to
the fixed-size buffers the API takes, and exits non-zero when the library
returned an error. All three are decisions and the first is the only acceptance.
Recording the three separately rather than collapsing to a boolean keeps a
length-rejection distinguishable from a check-rejection, which matters because
SUB-03 says the C API discharges the length checks in its type: those cases can
never reach a runtime check and must not be read as one firing.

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

LEVEL = {"ML-KEM-512": "512", "ML-KEM-768": "768", "ML-KEM-1024": "1024"}


def _binary(tree: Path, param_set: str) -> Path:
    lvl = LEVEL.get(param_set)
    if lvl is None:
        print(f"{PREFIX}unknown parameter set {param_set}", file=sys.stderr)
        raise SystemExit(BAD_INPUT)
    return tree / "test" / "build" / f"mlkem{lvl}" / "bin" / f"wycheproof_mlkem{lvl}"


def _decaps(binary: Path, dk_hex: str, c_hex: str) -> tuple[bool, str | None]:
    """The substrate's accept-or-reject decision on one case.

    A non-zero exit is a rejection by the library, a `decode_error` is a
    rejection by the decoder, and neither is an acceptance. Returning the reason
    alongside keeps them apart in the record.
    """
    proc = subprocess.run(
        [str(binary), "decaps", f"dk={dk_hex}", f"c={c_hex}"],
        capture_output=True, text=True, timeout=300)
    if proc.returncode != 0:
        return False, f"exit{proc.returncode}"
    out = dict(
        line.split("=", 1) for line in proc.stdout.strip().splitlines()
        if "=" in line)
    if "decode_error" in out:
        return False, "decode_error"
    return "K" in out, None


def main() -> int:
    if len(sys.argv) != 3:
        print(f"{PREFIX}usage: cupel_community.py <file.json> <param-set>",
              file=sys.stderr)
        return BAD_INPUT
    path, param = sys.argv[1], sys.argv[2]

    tree = Path(__file__).resolve().parent
    binary = _binary(tree, param)
    if not binary.exists():
        print(f"{PREFIX}{binary} not built; run `make wycheproof` in the tree",
              file=sys.stderr)
        return NO_BINARY

    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)

    n = 0
    for group in doc.get("testGroups", []):
        if group.get("parameterSet") not in (param, None):
            continue
        for case in group.get("tests", []):
            dk, ct = case.get("dk"), case.get("c")
            if not dk or not ct:
                continue
            accepted, raised = _decaps(binary, dk, ct)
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
