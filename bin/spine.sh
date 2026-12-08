#!/bin/sh
# Regenerate the analysis outputs from the pinned inputs and fail on any byte
# of difference from the committed files.
#
# These are the commands of README.md, "Regenerating everything from the pins",
# without the fetch, which needs the network, and without `measure` and
# `percase`, which build the compiled targets and take most of an hour. They
# need the vector cache (`cupel vectors fetch --release all --disposition`) and
# the vendored targets (`cupel targets clone`), and no compiler.
#
#   bin/spine.sh        run the commands, then compare with the committed files
#
# Exit 0 when every regenerated file is byte-identical to the committed one,
# 1 when a file differs or a new file appears, and the command's own code when
# a command fails.
set -e
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
OUT="results data/clauses/generated witness"

if [ -n "$(git status --porcelain -- $OUT)" ]; then
  echo "spine: the output directories have uncommitted changes; commit or restore them first" >&2
  git status --porcelain -- $OUT >&2
  exit 1
fi

MARK=$(mktemp)
trap 'rm -f "$MARK"' EXIT
N=0
run() {
  N=$((N + 1))
  echo "+ cupel $*"
  "$PY" -m cupel "$@" >/dev/null
}

run vectors census --release all
run clauses spec
run clauses defs
run clauses disposition
run clauses mandate
run clauses sites
run clauses reconcile
run mechanics
run matrix --release all
run witness
run divergence
# One diff per consecutive pair of pinned states.
run diff --from r2024-10-07 --to r2024-11-05
run diff --from r2024-11-05 --to r2025-02-21
run diff --from r2025-02-21 --to r2025-04-24
run diff --from r2025-04-24 --to r2025-07-22
run diff --from r2025-07-22 --to r2025-11-03
run diff --from r2025-11-03 --to r2026-04-16
run diff --from r2026-04-16 --to r2026-07-20
run diff --from r2026-07-20 --to r2026-07-24
run diff --from r2026-07-24 --to r2026-07-28
run diff --from r2026-07-28 --to r2026-07-31
run boundary --release all
run forms --release all

if [ -n "$(git status --porcelain -- $OUT)" ]; then
  echo "spine: regenerated files differ from the committed ones:" >&2
  git status --porcelain -- $OUT >&2
  git diff --stat -- $OUT >&2
  exit 1
fi
FILES=$(find $OUT -type f -newer "$MARK" | wc -l | tr -d ' ')
echo "spine: $N commands wrote $FILES files, each byte-identical to the committed one"
