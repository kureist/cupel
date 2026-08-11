"""Per-case verdicts, so a kill can be told apart from a degeneracy.

The upstream harness reports one pass or fail for a whole vector file. That is
enough to say a mutant died and not enough to say why, and the difference
matters: deleting a check can only WIDEN acceptance, so a well-formed
check-deletion mutant must never break a case the standard says is valid. If it
does, the mutant is malformed and belongs nowhere near the numerator.

  kill witness      a case that flipped the way the mutation's direction predicts
  voiding witness   a case that flipped the other way

A mutant with a voiding witness is MALFORMED_MUTANT, not KILLED, however loudly
the suite failed.

Which flip is which depends on the direction and cannot be assumed. A permissive
mutant is killed by a negative case turning acceptable, and voided by a valid
case turning unacceptable. A strict mutant is killed by a valid case turning
unacceptable, which is the same flip the permissive rule voids on. Reading one
rule over both directions reports every successful strengthening run as
malformed.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from ..targets import native

def binaries(target: str) -> dict:
    """The per-parameter-set drivers this target can be replayed through.

    Empty for a target that has none, which is how a caller learns the compiled
    per-case path cannot drive it. This used to be a module-level map shared by
    every target, so the question "can this one be driven" had no answer.
    """
    return dict(native.TARGETS.get(target, {}).get("percase_binaries", {}))

PERCASE_PREFIX = "cupel-percase: "


@dataclass
class CaseOutcome:
    tc_id: int
    param_set: str
    reason: str | None
    expected_pass: bool | None
    observed_pass: bool

    @property
    def correct(self) -> bool:
        return self.expected_pass is None or self.observed_pass == self.expected_pass


@dataclass
class FlipReport:
    """Which cases flipped, split into the ones that count and the ones that void.

    `direction` decides the split and cannot be defaulted. For a permissive
    mutant a negative case turning acceptable is the kill and a valid case
    turning unacceptable is a malformation, because deleting or loosening a check
    can only widen acceptance and a mutant that narrows it is doing something the
    record does not describe. For a strict mutant both readings invert: refusing
    a valid case IS the kill, and that is the whole point of the direction, so
    running the permissive rule over it would report every successful
    strengthening run as malformed.
    """
    direction: str
    kill_witnesses: list[dict] = field(default_factory=list)
    voiding_witnesses: list[dict] = field(default_factory=list)
    n_cases: int = 0

    @property
    def verdict(self) -> str:
        if self.voiding_witnesses:
            return "MALFORMED_MUTANT"
        return "KILLED" if self.kill_witnesses else "SURVIVED"

    def as_record(self) -> dict:
        return {
            "n_cases": self.n_cases,
            "direction": self.direction,
            "verdict": self.verdict,
            "n_kill_witnesses": len(self.kill_witnesses),
            "n_voiding_witnesses": len(self.voiding_witnesses),
            # Truncated deliberately. The full set is the run's own output; what
            # a committed artifact needs is enough to identify the cases and
            # check the count, not a copy of the corpus.
            "kill_witnesses": self.kill_witnesses[:12],
            "voiding_witnesses": self.voiding_witnesses[:12],
        }


def _sigver(binary: Path, case: dict) -> bool:
    """True when the implementation accepts. The driver exits non-zero on reject."""
    proc = subprocess.run(
        [str(binary), "sigVer",
         f"message={case.get('message', '')}",
         f"context={case.get('context', '')}",
         f"signature={case['signature']}",
         f"pk={case['pk']}"],
        capture_output=True, text=True,
    )
    return proc.returncode == 0


def run_sigver(target: str, doc: dict) -> list[CaseOutcome]:
    tree = native.tree(target)
    bins = binaries(target)
    out = []
    for group in doc.get("testGroups", []):
        ps = group.get("parameterSet")
        rel = bins.get(ps)
        if not rel:
            continue
        binary = tree / rel
        # The driver has three sigVer entry points: sigVer for the external
        # interface, sigVerPreHash for pre-hashed messages, and sigVerInternal
        # for the internal one. Only the first is implemented here; the others
        # are SKIPPED rather than invoked through the wrong door. Driving them
        # with the wrong argument list made eighteen valid cases look rejected
        # at baseline, which would have poisoned every mutant verdict computed
        # against it. The covered subset carries its own n.
        if group.get("externalMu"):
            continue
        if group.get("signatureInterface") != "external":
            continue
        if group.get("preHash") == "preHash":
            continue
        for test in group.get("tests", []):
            if not test.get("signature") or not test.get("pk"):
                continue
            out.append(CaseOutcome(
                tc_id=test.get("tcId", -1), param_set=ps,
                reason=test.get("reason"), expected_pass=test.get("testPassed"),
                observed_pass=_sigver(binary, test),
            ))
    return out


def run_sigver_python(target: str) -> list[CaseOutcome]:
    """Per-case outcomes from a python-kind substrate, via the shipped driver.

    Covers every verification group the substrate dispatches, including the
    pre-hash, external-mu and internal interfaces. The C path above reaches only
    the external one, because driving the others through the same argument list
    made eighteen valid cases look rejected at baseline. So the two paths do not
    have the same denominator and their case counts must not be compared.
    """
    spec = native.TARGETS[target]
    proc = subprocess.run(
        [str(native.interpreter(target)), spec["percase_driver"]],
        cwd=native.tree(target), capture_output=True, text=True, timeout=3600)
    if proc.returncode:
        raise RuntimeError(
            f"per-case driver for {target} exited {proc.returncode}: "
            f"{proc.stderr.strip()[-300:]}")
    out = []
    for line in proc.stdout.splitlines():
        if not line.startswith(PERCASE_PREFIX):
            continue
        rec = json.loads(line[len(PERCASE_PREFIX):])
        if rec.get("summary"):
            continue
        out.append(CaseOutcome(
            tc_id=rec["tc_id"], param_set=rec["param_set"], reason=rec["reason"],
            expected_pass=rec["expected_pass"], observed_pass=rec["observed_pass"]))
    if not out:
        raise RuntimeError(f"per-case driver for {target} emitted no records")
    return out


def run_sigver_for(target: str, doc: dict | None = None) -> list[CaseOutcome]:
    """Dispatch on target kind, so a caller need not know which substrate it has.

    The two paths do not have the same denominator and their case counts must
    never be compared. The compiled path drives the external interface only,
    because the pre-hash, external-mu and internal groups take different argument
    lists and driving them through the wrong one made eighteen valid cases look
    rejected at baseline. The interpreted path dispatches all four, the way the
    substrate itself does.
    """
    if native.kind(target) == "python":
        return run_sigver_python(target)
    if doc is None:
        raise ValueError(f"{target} is a make-kind target and needs its vector document")
    out = run_sigver(target, doc)
    if not out:
        raise RuntimeError(
            f"{target} produced no per-case outcomes; it declares drivers for "
            f"{sorted(binaries(target))} and none matched a parameter set in "
            f"the corpus")
    return out


def compare(before: list[CaseOutcome], after: list[CaseOutcome],
            direction: str) -> FlipReport:
    """Which cases changed decision, split by whether the change is the one asked for.

    `direction` is the mutation's, as recorded in the verdict: "permissive" when
    the mutant accepts more than the standard, "strict" when it accepts less.
    """
    if direction not in ("permissive", "strict"):
        raise ValueError(f"unknown mutation direction {direction!r}")
    rep = FlipReport(direction=direction, n_cases=len(before))
    idx = {c.tc_id: c for c in after}
    for b in before:
        a = idx.get(b.tc_id)
        if a is None or a.observed_pass == b.observed_pass:
            continue
        row = {"tc_id": b.tc_id, "param_set": b.param_set, "reason": b.reason,
               "expected_pass": b.expected_pass,
               "was": b.observed_pass, "now": a.observed_pass}
        # A case with no expected result cannot witness anything: nothing says
        # which way it was supposed to go.
        if b.expected_pass is None:
            rep.voiding_witnesses.append(row | {"note": "no expected result"})
        elif direction == "permissive":
            if b.expected_pass is False and a.observed_pass:
                rep.kill_witnesses.append(row)
            else:
                rep.voiding_witnesses.append(
                    row | {"note": "a permissive mutant narrowed acceptance"})
        else:
            if b.expected_pass is True and not a.observed_pass:
                rep.kill_witnesses.append(row)
            else:
                rep.voiding_witnesses.append(
                    row | {"note": "a strict mutant widened acceptance"})
    return rep


def load_sigver(release: str, entries: dict) -> dict:
    from ..vectors import lock as lockmod
    from ..vectors import pins as pinsmod
    return json.loads(lockmod.ensure(
        release, pinsmod.vector_path("ML-DSA-sigVer-FIPS204", pinsmod.REASON_FILE), entries))
