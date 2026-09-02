"""Adapters for the mutation substrates.

Both ship an ACVP harness that downloads NIST vectors at a version they pin
themselves. That is convenient for them and wrong for us: substrate and corpus
are orthogonal axes, and letting each substrate choose its own corpus is how a
property of stale bundled data gets reported as a coverage finding.

So the corpus is exported from cupel's pinned, hash-verified cache into the
layout the harness expects. Its client only fetches when a file is absent, so a
pre-populated cache directory is used as-is and no network call happens. The
release id doubles as the version directory name, which keeps the provenance of
a run visible in its own path.

Two kinds of target exist. A `make` target is a C project built and replayed
through its own Makefile. A `python` target needs no build and is replayed by a
driver cupel ships and installs, because a substrate reproduced from a pin must
not carry an edit of ours.
"""

from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from ..vectors import lock as lockmod
from ..vectors import pins as pinsmod

# What each harness's client expects to find. Read from their acvp_client.py:
# only prompt.json and expectedResults.json are consumed, never
# internalProjection.json, so the reason labels are invisible to the harness.
HARNESS_FILES = ("prompt.json", "expectedResults.json")

# `kind` selects how a target is built, fed and replayed. Everything else in the
# mutation spine is already language-neutral: anchors are exact text, and the
# verdict record does not care what produced it.
#
# `repo` and `algorithm` used to sit here too. Nothing read either, and both
# duplicated data/pins.toml, so they are gone rather than extended.
TARGETS = {
    "mlkem-native": {
        "kind": "make",
        # The community driver for the compiled arm. It drives the substrate's
        # own wycheproof binary, which is the tested part, while reading this
        # project's digest-pinned corpus instead of the network fetch the
        # substrate's own client does. See the driver's docstring for why the
        # client itself cannot be reused.
        "community_driver": "cupel_community.py",
        "community_source": "mlkem_native_community.py",
        "community_make_target": "wycheproof",
        "dirs": ("ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203",
                 "ML-KEM-encapDecap-FIPS203-tr1"),
        "make_target": "run_acvp",
    },
    "mldsa-native": {
        # Per-case replay drives one compiled binary per parameter set. Declared
        # here rather than as a module-level map in runner/percase.py, so that
        # "can this target be driven case by case" is a property of the target
        # instead of a global that is true for every target at once.
        "percase_binaries": {
            "ML-DSA-44": "test/build/mldsa44/bin/acvp_mldsa44",
            "ML-DSA-65": "test/build/mldsa65/bin/acvp_mldsa65",
            "ML-DSA-87": "test/build/mldsa87/bin/acvp_mldsa87",
        },
        # The community driver for this arm drives the same ACVP binaries the
        # per-case replay drives, so the differential differs from the
        # published-vector replay in its input and in nothing else. The make
        # target is `acvp` for the same reason: no second binary to build.
        "community_driver": "cupel_community.py",
        "community_source": "mldsa_native_community.py",
        "community_make_target": "acvp",
        "kind": "make",
        "dirs": ("ML-DSA-keyGen-FIPS204", "ML-DSA-sigGen-FIPS204",
                 "ML-DSA-sigGen-FIPS204-tr1", "ML-DSA-sigVer-FIPS204"),
        "make_target": "run_acvp",
    },
    # The second lineage. Spec-literal Python written from the standard text,
    # so a survival here and on a native target is a survival across two
    # independent readings of FIPS 204 rather than one.
    #
    # Scope is narrower than the native targets and deliberately recorded:
    # this harness loads exactly the three directories below, so sigGen-tr1 is
    # out of the replay, and its ML-KEM half implements only the `_internal`
    # functions with no section 7.2 or 7.3 input checking at all, so there is
    # nothing there to mutate. The ML-DSA verifier does carry the Algorithm 8
    # conditions, which is what this arm is for.
    "py-acvp-pqc": {
        "kind": "python",
        "dirs": ("ML-DSA-keyGen-FIPS204", "ML-DSA-sigGen-FIPS204",
                 "ML-DSA-sigVer-FIPS204"),
        # sigVer needs internalProjection.json as well; the native harness
        # deliberately never sees it.
        "harness_files": ("prompt.json", "expectedResults.json",
                          "internalProjection.json"),
        "corpus_subdir": "json-copy",
        "driver": "cupel_driver.py",
        "driver_source": "py_acvp_pqc.py",
        # The per-case driver, which answers a different question: not whether
        # the run broke but which cases changed decision and in which
        # direction. Shipped and installed the same way.
        "percase_driver": "cupel_percase.py",
        "percase_source": "py_acvp_pqc_percase.py",
        # The differential driver, which replays a community vector set through
        # the same entry point the ACVP driver uses. Its job is to turn "the
        # published corpus cannot detect this" from an absence into a
        # difference, so it must differ from the other two in its input and in
        # nothing else. Shipped and installed the same way.
        "community_driver": "cupel_community.py",
        "community_source": "py_acvp_pqc_community.py",
        "venv": ".venv",
        "requires": ("pycryptodome",),
    },
}


def kind(target: str) -> str:
    return TARGETS[target].get("kind", "make")


def tree(target: str) -> Path:
    return pinsmod.REPO / "vendor" / target


def harness_files(target: str) -> tuple:
    return tuple(TARGETS[target].get("harness_files", HARNESS_FILES))


def harness_version(release_id: str) -> str:
    """What to call this release when talking to the substrate's own harness.

    The upstream tag where the pin is one, and the release id otherwise. Both
    harnesses decide for themselves whether a release ships the `-tr1` vectors,
    by parsing the version as a dotted number and comparing against v1.1.0.43,
    and both assume the vectors are present for any ref they cannot parse. Our
    rYYYY-MM-DD ids are unparseable, so the harness looked for a directory that
    does not exist at the older releases and tried to fetch it from the network,
    which failed the baseline and looked exactly like substrate staleness.

    Passing the tag makes the harness's own rule correct, and the three pins
    taken at bare commits keep the id and are all newer than v1.1.0.43, where
    assuming the vectors are present is right.
    """
    rel = pinsmod.release(release_id)
    return rel.tag or rel.id


def export_corpus(target: str, release_id: str, entries: dict) -> tuple[Path, int]:
    """Materialise the pinned corpus where the harness will find it."""
    spec = TARGETS[target]
    if kind(target) == "python":
        # This harness has no version-directory concept: it reads one corpus
        # from a fixed path, so a release is selected by overwriting it. The
        # caller replays one release at a time, which cmd_measure already does.
        dest = tree(target) / spec["corpus_subdir"]
    else:
        dest = tree(target) / "test" / "acvp" / ".acvp-data" / harness_version(release_id) / "files"
    n = 0
    for vdir in spec["dirs"]:
        # A directory upstream does not have at this release is skipped, and the
        # harness then replays whatever the release actually shipped. That is the
        # honest scope: the two `-tr1` directories first appear at v1.1.0.43, and
        # exporting an empty directory for the eight releases before it would
        # have the harness replay zero cases from a vector set that did not
        # exist. `n_cases_replayed` in the verdict records what was really read.
        files = {}
        for name in harness_files(target):
            data = lockmod.ensure_optional(
                release_id, pinsmod.vector_path(vdir, name), entries)
            if data is None:
                files = {}
                break
            files[name] = data
        if not files:
            continue
        out = dest / vdir
        out.mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            (out / name).write_bytes(data)
            n += 1
    return dest, n


@dataclass
class RunResult:
    target: str
    release: str
    returncode: int
    stdout: str
    stderr: str

    @property
    def passed(self) -> bool:
        return self.returncode == 0

    def summary(self) -> str:
        tail = [ln for ln in self.stdout.splitlines() if ln.strip()][-3:]
        return " | ".join(tail) if tail else self.stderr.strip()[-200:]


def install_driver(target: str) -> list[Path]:
    """Copy cupel's drivers into the vendored tree.

    Shipped from cupel rather than written into the substrate by hand, so a
    fresh clone at the pin plus this command reproduces the harness exactly.
    """
    spec = TARGETS[target]
    here = Path(__file__).resolve().parent / "drivers"
    out = []
    for source_key, dest_key in (("driver_source", "driver"),
                                 ("percase_source", "percase_driver"),
                                 ("community_source", "community_driver")):
        if source_key not in spec:
            continue
        dest = tree(target) / spec[dest_key]
        dest.write_text((here / spec[source_key]).read_text(encoding="utf-8"),
                        encoding="utf-8")
        out.append(dest)
    return out


def interpreter(target: str) -> Path:
    """The interpreter a python-kind target runs under.

    Its own virtual environment, so the substrate's dependencies never enter
    cupel's, and so a mutated substrate cannot be imported by accident from
    anywhere else.
    """
    return tree(target) / TARGETS[target].get("venv", ".venv") / "bin" / "python"


def run_acvp(target: str, release_id: str, jobs: int = 16, timeout: int = 3600) -> RunResult:
    """Run the harness against the exported corpus. No network is reached."""
    spec = TARGETS[target]
    if kind(target) == "python":
        # The driver exits non-zero if any case fails. The substrate's own
        # test_mldsa() prints a total and returns None, so it cannot be an
        # oracle; the per-function testers it wraps do return fail counts.
        argv = [str(interpreter(target)), spec["driver"]]
    else:
        argv = ["make", spec["make_target"],
                f"ACVP_VERSION={harness_version(release_id)}", f"-j{jobs}"]
    proc = subprocess.run(argv, cwd=tree(target), capture_output=True,
                          text=True, timeout=timeout)
    return RunResult(target, release_id, proc.returncode, proc.stdout, proc.stderr)


def build(target: str, jobs: int = 16, timeout: int = 1800) -> subprocess.CompletedProcess:
    """Build the target, or establish that it needs no build.

    A python-kind target has nothing to compile, so this creates its virtual
    environment on first use and is a no-op thereafter. It must still return a
    zero returncode, because cmd_measure records BUILD_FAILED on anything else
    and that verdict is meaningless for an interpreted substrate.
    """
    if kind(target) == "python":
        if interpreter(target).exists():
            # Reinstall the drivers even when there is nothing to build. They
            # were installed only when the environment was first created, so a
            # tree that already existed kept whatever driver it was given and a
            # fresh clone got the current one. Two machines then run different
            # code from the same commit, which is the failure this project's
            # whole pinning discipline exists to prevent.
            install_driver(target)
            return subprocess.CompletedProcess(["(no build)"], 0, "", "")
        venv = tree(target) / TARGETS[target].get("venv", ".venv")
        made = subprocess.run([sys.executable, "-m", "venv", str(venv)],
                              capture_output=True, text=True, timeout=timeout)
        if made.returncode:
            return made
        reqs = list(TARGETS[target].get("requires", ()))
        if reqs:
            got = subprocess.run([str(venv / "bin" / "pip"), "install", "-q", *reqs],
                                 capture_output=True, text=True, timeout=timeout)
            if got.returncode:
                return got
        install_driver(target)
        return made
    return subprocess.run(
        ["make", "acvp", f"-j{jobs}"],
        cwd=tree(target), capture_output=True, text=True, timeout=timeout,
    )


def clean(target: str) -> None:
    if kind(target) == "python":
        return
    subprocess.run(["make", "clean"], cwd=tree(target), capture_output=True, text=True)
