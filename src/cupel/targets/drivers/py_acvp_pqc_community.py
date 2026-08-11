"""Replay a Wycheproof vector file through the substrate, one record per case.

Copied into the vendored tree by `targets.native.build`, for the same reason as
the other two drivers: nothing committed may depend on an edit made inside
`vendor/`.

Why this exists. Every other measurement in this project asks whether the ACVP
corpus can distinguish a mutant from the pristine build, and answers by finding
no case that does. An absence is a weak thing to build on: it is consistent with
the corpus being adequate and our mutant being equivalent, and the paper spends a
section saying so. Running the same mutant against a second corpus built outside
the validation programme turns the absence into a difference. A mutant that
survives one corpus and dies against the other is one the first corpus cannot
detect, on the same substrate, in the same run, with the equivalent-mutant
objection closed by the kill itself.

Wycheproof's schema is not ACVP's. A verify group carries one public key and its
cases carry `msg`, `sig`, an optional `ctx`, and a `result` of "valid" or
"invalid". That is enough to call the same entry point the ACVP driver calls, so
the two measurements differ in their input and in nothing else.

Two things this deliberately does not do. It does not score a case against
Wycheproof's own `result` field, because the question is whether the pristine
build and the mutant disagree, and a corpus that disagrees with the substrate on
some case is a fact about neither. And it does not pool parameter sets: a hint
condition is per parameter set and a kill in one is not a kill in another.

Output is JSON Lines on stdout, one object per case, prefixed so the reader can
ignore anything the substrate prints. A `summary` object comes last.
"""

import json
import sys

PREFIX = "cupel-community: "
FAILED_IMPORT = 3
BAD_INPUT = 4


def _verify(dsa, param, pk_hex, case):
    """The substrate's accept-or-reject decision on one Wycheproof case.

    An exception is a decision: a verifier that raises on malformed input has
    rejected it, and several of these vectors exist precisely to see whether a
    decoder walks off the end of a buffer. Recording the exception type rather
    than collapsing it to False keeps a crash distinguishable from a refusal,
    because those are different findings about an implementation even though
    both are non-acceptance.
    """
    try:
        return bool(dsa.verify(
            pk=bytes.fromhex(pk_hex),
            m=bytes.fromhex(case.get("msg", "")),
            sig=bytes.fromhex(case.get("sig", "")),
            ctx=bytes.fromhex(case.get("ctx", "")),
            param=param)), None
    except Exception as exc:  # noqa: BLE001 - the type is the record
        return False, type(exc).__name__


def main() -> int:
    try:
        from fips204 import ML_DSA
    except Exception as exc:  # noqa: BLE001
        print(f"{PREFIX}import failed: {exc}", file=sys.stderr)
        return FAILED_IMPORT

    if len(sys.argv) != 3:
        print(f"{PREFIX}usage: cupel_community.py <file.json> <param-set>",
              file=sys.stderr)
        return BAD_INPUT
    path, param = sys.argv[1], sys.argv[2]

    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)

    dsa = ML_DSA()
    n = 0
    for group in doc.get("testGroups", []):
        pk = group.get("publicKey") or group.get("pk")
        if not pk:
            continue
        for case in group.get("tests", []):
            accepted, raised = _verify(dsa, param, pk, case)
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
