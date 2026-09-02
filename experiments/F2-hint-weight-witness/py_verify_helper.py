#!/usr/bin/env python3
"""Verify ML-DSA cases on py-acvp-pqc exactly as the shipped per-case driver does.

Runs under the substrate's own interpreter with the vendored tree as the working
directory, imports `_observe` from the installed per-case driver
(`cupel_percase.py`, the copy of `py_acvp_pqc_percase.py` that cupel installs)
and prints its decision for every case read from stdin, one JSON object per line
in and out. Stdlib only on this side; the substrate's dependencies come from its
own venv.
"""

import json
import os
import sys

sys.path.insert(0, os.getcwd())
from fips204 import ML_DSA  # noqa: E402
from cupel_percase import _observe  # noqa: E402

dsa = ML_DSA()
for line in sys.stdin:
    if not line.strip():
        continue
    x = json.loads(line)
    try:
        decision = _observe(dsa, x)
        out = {"decision": None if decision is None else bool(decision)}
    except Exception as exc:  # the decision is the exception, recorded as such
        out = {"decision": "raised", "raised": f"{type(exc).__name__}: {exc}"[:200]}
    out["tcId"] = x.get("tcId")
    print(json.dumps(out), flush=True)
