# F10: registration order, predictions registered before the script runs

Question: were mutation predictions registered before the verdicts they predict,
within a lineage and across lineages? The instrument is git history; the script
`chronology.py` classifies every (mutation record, release) pair by the order of
its prose registration, its `[postcondition.expected]` entry, and its first
committed verdict.

Written 2026-09-02 from a hand reading of `git log`, before the script existed.
The script must reproduce these or the discrepancy is the finding.

1. `0f55fed` (2026-08-11 13:19:36 +0800) registers `[postcondition.expected]`
   tables for the eight new pins across 16 records and touches no verdict file;
   the verdicts arrive in `a00431d` (+12 min, compiled arms) and `7401ac9`
   (+72 min, Python arm). Classification for those cells: table registered
   before verdict.
2. `cf09f3d` (2026-08-10 18:42:40) adds the three native hint records (ordering,
   trailing-zeros, weight, then named `alg15`) together with their r2026-07-31
   verdicts: same commit, and git cannot order prose and verdict within it.
3. The earliest records (`55df4c8` 17:56, `5adbba7` 17:58 on 2026-08-10) predate
   the first commit of `results/verdicts.jsonl` (`4e3c3da` 18:29). Expected
   classification for those first cells: prose before verdict, by about thirty
   minutes. This is a prediction the hand reading did not settle; the script
   decides it.
4. Cross-lineage, `hint-trailing-zeros`: the py-acvp-pqc record is registered in
   `ef0a058` (2026-08-11 12:07:55), about 17 h 25 min after the native verdict
   for the same clause was already committed in `cf09f3d`. Its prose says it is
   a replication of the native pattern, so it is not a blind prediction and the
   note must say so.
5. Cross-lineage, `hint-ordering:wrong-operator`: py record and verdict in
   `4a2e3a1` (2026-08-11 10:31:16); native record and verdict in `664e156`
   (2026-08-12 22:55:44). The native registration postdates the Python verdict
   by about 36 h.
6. Identifier rename: `92f277a` (2026-08-11 10:30:51) renamed clause identifiers
   (`alg15` to `alg21` at least); the script keys on the normalised id so a
   record's history is continuous across the rename.
7. Limits the note must state: the history was rewritten on 2026-08-11
   (`HISTORY-REWRITE.md`), so every earlier hash is new; author and committer
   dates are identical on every commit; no commit is signed; the chronology is
   internal evidence of order, and the Zenodo deposit commits are the only
   external anchor.
8. Self-test: a fabricated sequence with a verdict committed before its prose
   registration classifies as `verdict_before_prose`.
