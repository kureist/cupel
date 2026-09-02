#!/usr/bin/env python3
"""Recompute c-tilde for ML-DSA cases with the substrate's own arithmetic.

Runs under vendor/py-acvp-pqc/.venv/bin/python with the vendored tree as the
working directory, so `fips204.ML_DSA` and its pycryptodome hashes are the
substrate's, not ours. Reads a JSON list of cases, writes one JSON line per
case with `ct_equal`: True when the recomputed c-tilde' equals the c-tilde the
signature carries, False when it differs, None when the case is not applicable
(wrong signature length, no readable hint, pad refused).

The steps are `ML_DSA.verify_internal` (fips204.py:351-405) minus the z-norm
term, with the hint decoded leniently: Algorithm 21 with its three structural
guards removed and the running index kept, the union of the three Python hint
mutants. Message framing follows the interface as `_observe` dispatches it.

    ctilde_vendored.py CASES.json OUT.jsonl [--plant flip-ct|corrupt-framing]
"""

import json
import os
import sys

sys.path.insert(0, os.getcwd())
from fips204 import ML_DSA  # noqa: E402

PLANT = sys.argv[4] if len(sys.argv) > 4 and sys.argv[3] == "--plant" else None
DSAS = {}
A_CACHE = {}
T_CACHE = {}


def dsa_for(param):
    if param not in DSAS:
        DSAS[param] = ML_DSA(param)
    return DSAS[param]


def lenient_hint_unpack(dsa, y):
    """Algorithm 21 without the backwards, omega, ordering and trailing guards."""
    idx = 0
    h = [[0] * 256 for _ in range(dsa.k)]
    for i in range(dsa.k):
        while idx < y[dsa.omega + i]:
            h[i][y[idx]] = 1
            idx += 1
    return h


def framing(dsa, x):
    if x["framing"] == "mu":
        return None, bytes.fromhex(x["mu"])
    m = bytes.fromhex(x["message"])
    ctx = bytes.fromhex(x.get("context") or "")
    if x["framing"] == "external":
        mp = dsa.integer_to_bytes(0, 1) + dsa.integer_to_bytes(len(ctx), 1) + ctx + m
        if PLANT == "corrupt-framing":
            mp = bytes([2]) + mp[1:]
    elif x["framing"] == "prehash":
        mp = dsa.hash_ml_dsa_pad(m, ctx, x["hashAlg"])
        if mp is None:
            return "pad refused", None
    else:
        mp = m
    return None, mp


def ct_equal(x):
    dsa = dsa_for(x["param"])
    pk = bytes.fromhex(x["pk"])
    sig = bytes.fromhex(x["signature"])
    bl = 32 * (1 + int(dsa.gam1 - 1).bit_length())
    cl = dsa.lam // 4
    if len(sig) != cl + bl * dsa.ell + dsa.omega + dsa.k:
        return None, "signature length"
    note, mp_or_mu = framing(dsa, x)
    if note:
        return None, note
    ct = sig[0:cl]
    z = [dsa.bit_unpack(sig[cl + bl * i: cl + bl * (i + 1)], dsa.gam1 - 1, dsa.gam1)
         for i in range(dsa.ell)]
    y = sig[cl + bl * dsa.ell: cl + bl * dsa.ell + dsa.omega + dsa.k]
    try:
        h = lenient_hint_unpack(dsa, y)
    except IndexError:
        return None, "hint index past the region"
    if x["framing"] == "mu":
        mu = mp_or_mu
    else:
        tr = dsa.h(pk, 64)
        mu = dsa.h(tr + mp_or_mu, 64)
    key = (x["param"], x["pk"])
    if key not in T_CACHE:
        rho, t1 = dsa.pk_decode(pk)
        akey = (x["param"], rho)
        if akey not in A_CACHE:
            A_CACHE[akey] = dsa.expand_a(rho)
        T_CACHE[key] = (akey, [dsa.ntt([v << dsa.d for v in t1i]) for t1i in t1])
    akey, th = T_CACHE[key]
    ah = A_CACHE[akey]
    c = dsa.sample_in_ball(ct)
    zh = [dsa.ntt(zi) for zi in z]
    wp = dsa.matrix_vector_ntt(ah, zh)
    ch = dsa.ntt(c)
    cth = [dsa.mul_ntt(ch, thi) for thi in th]
    wp = [dsa.ntt_inverse(dsa.sub(wp[i], cth[i])) for i in range(dsa.k)]
    w1p = dsa.use_hint(h, wp)
    ctp = dsa.h(mu + dsa.w1_encode(w1p), dsa.lam // 4)
    if PLANT == "flip-ct":
        ct = bytes([ct[0] ^ 1]) + ct[1:]
    return ct == ctp, None


def main():
    cases = json.load(open(sys.argv[1], encoding="utf-8"))
    with open(sys.argv[2], "w", encoding="utf-8") as out:
        for x in cases:
            eq, note = ct_equal(x)
            out.write(json.dumps({"dir": x["dir"], "tgId": x["tgId"], "tcId": x["tcId"],
                                  "param": x["param"], "framing": x["framing"],
                                  "reason": x.get("reason"), "expected_pass": x.get("expected_pass"),
                                  "ct_equal": eq, "note": note}, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
