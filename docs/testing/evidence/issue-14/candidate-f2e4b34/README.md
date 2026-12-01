# Candidate f2e4b34 evidence

This directory preserves the qualification records for commit
`f2e4b3464e615cff609211df2e3b0368d93a0296` and tree
`7a3c52a2c5486bfb2c4837a0fef6dd843663064e`, based on
`2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44`. The task used policy release
`2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78`.

These records are historical. A later correction changed Skip coordination, so
this candidate does not qualify that behavior or the final source revision.
The full PAC-D/TAC-D disposition is in
[acceptance-reconciliation.md](acceptance-reconciliation.md).

## Native results

Each target used the same 4 GiB source: SHA-256
`49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`.
The recorded segment hashes are `7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d`
for `00` and `eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed`
for `01`. The manifest is 526 bytes with SHA-256
`17436697a5ecc0c35961bccef815f41bdd7f06a55e8a0b30f39d989bf6f263e3`.

| Target | Recorded result | Evidence limit |
| --- | --- | --- |
| macOS arm64 | Independent readback matched the source for both the initial output and a later reuse. | The first split result had a shell status-capture error. The cleanly recorded reuse run completed split, resolve, and readback with exit status 0. |
| Linux x86_64 (Apex) | `SplitCreated`; independent ordered-stream readback matched the source. | This predates the Skip coordination correction. |
| Windows x86_64 (OBIGAMING) | `SplitCreated`; independent ordered-stream readback matched the source; archive status was `Set`. | This predates the Skip coordination correction. |
| Linux arm64 | Native workflow run [46536741140](https://github.com/whatobiplays/NSCB/actions/runs/46536741140), run attempt 6, job `142264555060`, artifact `15435282546`; source and ordered readback hashes matched. | External-consumer visibility and power-loss durability were not tested. |

The independent readback records hash the source, each segment, and the
reconstructed ordered stream. Windows also retains the separate
`independent-logical-stream-readback.ps1` procedure. This establishes the
recorded byte comparisons; it does not establish visibility to external
consumers or persistence through power loss.

## Host coverage archive

The archived report records 37 test binaries, 2,329 tests, and no failures.
It reports 89.427097% line coverage, 83.651977% function coverage, and
88.538551% region coverage. The coverage data and raw profiles are retained in
`coverage/`. The 230 raw profiles total 162,578,080 bytes; their reconstructed
archive and member hashes were verified before the worktree intermediates were
removed. The report is historical and is not used as coverage evidence for the
later source correction.

The machine-readable path normalization record is
[`path-normalization-results.json`](path-normalization-results.json). The
durable issue-level ledger is
[`../path-normalization.md`](../path-normalization.md). Old fixture output
cleanup is recorded in [`../fixture-purge-ledger.md`](../fixture-purge-ledger.md).
