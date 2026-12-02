# Issue #14 Slice D candidate 72fefd4

## 1. Candidate identity

| Property | Value |
| --- | --- |
| Repository | `whatobiplays/NSCB` |
| Issue and pull request | Issue #14 open; PR #95 open and draft |
| Base implementation commit | `72fefd4fa93031da5bbf0a599b169dbf479ecd72` |
| Base tree | `7c9ee8017032a3d4ba1fcf62718c56fb7d89078a` |
| Branch | `codex/issue-14-direct-fat32-publication` |
| Approved baseline | `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44` |
| Policy release and revision | `2026.11.27`, `a536fa90a473c346ac5df8b12125a6d2e877ee78` |
| Test-only source diff | Plain `git diff -- src/cli.rs`, SHA-256 `3c5fa77758060b0f58e1921c8bf8e1e7ecde475e74f8a136ffd502e4c36cb816` |
| Review-time source and guide patch | `git diff --binary HEAD` from the 72fefd4 base before candidate evidence was staged, SHA-256 `170bcc481469eee15baa586100ecdac48de995b44af2316bc1d9bc2e8e8b87d8` |

The correction delta adds CLI regression tests in `src/cli.rs`; the current source diff is bound by the SHA-256 in the identity table above. It changes no production logic. The two environment-backed tests exercise human output and JSONL for a successful FAT32 Split whose archive status is `external_finalization_required`.

## 2. Native production results

The four native targets remain required. The rows below separate fresh production from readback of an older output.

| Target | Production and evidence | Status |
| --- | --- | --- |
| macOS arm64 | A 4 GiB output was produced at `6b38ed5`; the candidate 72f readback verifier confirmed the source, segments, manifest, and exact inventories. The changes from that producer to 72f contain no production behavior change. Report: [`native/macos/retained-bundle-readback.json`](native/macos/retained-bundle-readback.json), SHA-256 `b7bfe24228ee5a34a60dedff6697057f06d4cf8d61f0207a43f2fe4698f3e000`. | Positive production evidence remains applicable to the production code; not a newly produced 72f output. |
| Windows x86_64 | OBIGAMING `G:` FAT32, volume serial `1ED8-A8D8`, ordinary account `OBIGAMING\nscb-test`. The 72f binary produced the 4 GiB output; the corrected independent readback passed. The earlier harness used the wrong inner path and returned 1; both that result and the corrected report are retained. Report: [`native/windows-x86_64/independent-readback-corrected.json`](native/windows-x86_64/independent-readback-corrected.json), SHA-256 `508a07660920350588f8ad2f7aea0bcd03b97ef36ced72bad658e96120923f91`. | Fresh production and corrected readback passed. |
| Linux arm64 | Native `ubuntu-24.04-arm`, ordinary runner UID 1001. Workflow [46803963301](https://github.com/whatobiplays/NSCB/actions/runs/46803963301), job `143197173006`, produced and independently read back the 4 GiB output. Artifact `15567932361` has digest `sha256:5862cb767ff041c00ab2e0909f6269e36da1d058e5541ac23006f702bc65e4ad`. Report: [`native/linux-arm64/independent-readback.json`](native/linux-arm64/independent-readback.json), SHA-256 `9b9af098dac963823a94646e6e651e44bc42cbb3af9a756fe435a815f728bd26`. | Fresh production and readback passed. |
| Linux x86_64 (Apex) | The retained 4 GiB output was produced by F486, then read back with the 72f exact-inventory verifier. Report: [`native/linux-x86_64/retained-bundle-readback.json`](native/linux-x86_64/retained-bundle-readback.json), SHA-256 `14fffb13c7c8fd47c7ef0e8af41f009115a10c4fa420e49c126485dfe5a26ccc`. The read-only retry reverified `/dev/loop28`, its file backing, `vfat`, UID 1000, and 4,275,908,608 free bytes; see [`native/linux-x86_64/apex-retry-preflight.txt`](native/linux-x86_64/apex-retry-preflight.txt). A fresh output requires 4,294,967,822 logical bytes before allocation overhead, so no write was attempted. | Historical output readback passed; fresh current-candidate production is unverified. |

The four-target current-production gate is **UNVERIFIED** because Apex has no fresh run for this candidate. The readback reports do not change that status.

## 3. Mac CLI and durable history regressions

The exact test environment, native paths, status, and test names are recorded in [`native/macos/archive-status-ignored-tests-invocation.md`](native/macos/archive-status-ignored-tests-invocation.md). Both tests are ignored in ordinary runs. An explicit fixture run requires the environment variables and fails if any are missing. The earlier pre-ignore coverage invocation remains in [`native/macos/archive-status-invocation.md`](native/macos/archive-status-invocation.md) as historical evidence.

Both new tests ran against the authorized disposable file-backed FAT32 image. At test time `/dev/disk19s1` was mounted at `target/issue14-native-qualification-d11a23f/mount`, identified as `MS-DOS FAT32` with volume name `NSCB-D14` and protocol `Disk Image`, mounted by `daniel`. The source was 2,097,152 bytes with SHA-256 `15d80ba308304e391a817479e20a3922787105dfdff12e2251e83d80f8c32195`.

| Surface | Test and result | Independent readback |
| --- | --- | --- |
| JSONL | `split_cli_jsonl_preserves_native_archive_attribute_status` passed with expected status `external_finalization_required`. | [`native/macos/h72fjnl6-readback.json`](native/macos/h72fjnl6-readback.json), SHA-256 `4b150f44827d66ba21a2fc828de5b018548b634b01e55df33061249d87917764`. |
| Human CLI | `split_cli_human_output_preserves_native_archive_attribute_status` passed with the same expected status. | [`native/macos/h72fhum5-readback.json`](native/macos/h72fhum5-readback.json), SHA-256 `4b150f44827d66ba21a2fc828de5b018548b634b01e55df33061249d87917764`. |

Both reports match the source and manifest and require exactly the outer entries `history-source.nsp` and `history-source.nsp.nscb-split.json`, with only `00` inside the Split directory.

`attribute_read_failed` is asserted in `OperationResult` serialization, direct failure reporting, and the human-label formatter test. It has not been exercised end-to-end through human CLI, JSON, JSONL, or a restarted standalone-history record. That exact-failure surface remains **UNVERIFIED**. The passing native CLI run proves preservation of `external_finalization_required`, not substitution behavior for an observed `attribute_read_failed`.

The standalone history restart test `direct_split_result_survives_history_process_restart` passed on the same Mac image. [`native/macos/history-restart/history-after-restart.json`](native/macos/history-restart/history-after-restart.json) records state `succeeded`, publication `source_backed_qualified`, receipt attribution `confirmed_after_issue_attempt`, archive status `external_finalization_required`, and 37,092 retained bytes after reopening history in a child process. The SQLite database and JSON report are both retained; the report SHA-256 is `ba2778af7276f811430fa60827734f4f62aabf7ccd8227c08e47b35edec71f1c`.

## 4. Workflow and validation evidence

The pinned post-correction all-target coverage run passed on the 72fefd4 production base plus the test-only working diff. It reported 1,515 passed tests, 0 failures, and 6 ignored tests across 34 targets. Coverage was 83.73% of functions, 89.48% of lines, and 88.60% of regions. The two native CLI tests were invoked separately with explicit fixture variables, then passed their independent readbacks. The 94 MiB LLVM JSON report and 149 KiB full log are retained outside the repository at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-72fefd4/coverage/`; hashes and toolchain details are in [`coverage/summary.md`](coverage/summary.md). Earlier coverage runs, including the pre-correction measurement, wrong-path attempt, and profile-format mismatch, remain alongside them.

Repository validation passed for typecheck, embedded-boundary checks, lint, cleanup, Split source/bundle/finalizer targets, no-default-feature and standalone-history Rust suites, and smoke checks. `make all` remains blocked at its content-policy scan by a pre-existing 10,234,160-byte skip-worktree Mach-O file at `docs/testing/evidence/issue-14/candidate-f2e4b34/native/macos/raw/nscb`; that historical evidence file was left intact. The separate successful validation log is retained at `repository-validation/validation-after-format.log`.

The required file and directory synchronization calls, their order, and failure behavior are mapped to the implementation and deterministic fault-injection tests in [`repository-validation/required-sync-evidence.md`](repository-validation/required-sync-evidence.md). The record makes no physical power-loss durability claim.

The naming audit found no Issue #14-specific names in `.github`, `src`, `Cargo.toml`, or `Makefile`; task identifiers remain confined to evidence records. See [`repository-validation/naming-audit.md`](repository-validation/naming-audit.md).

The 72f standard CI run [46803963317](https://github.com/whatobiplays/NSCB/actions/runs/46803963317) completed successfully on `72fefd4fa93031da5bbf0a599b169dbf479ecd72`. The direct qualification run [46803963301](https://github.com/whatobiplays/NSCB/actions/runs/46803963301) also completed successfully. Its Windows x86_64 and Linux x86_64 jobs built qualification binaries; only the Linux arm64 job performed native direct FAT32 production. Job and artifact metadata are retained under [`ci/`](ci/).

The downloaded Windows, Linux x86_64, and Linux arm64 artifacts are retained under `native/*/raw/`. The ARM64 workflow result includes source-backed readback and mount-replacement fail-closed evidence. The run does not establish power-loss durability.

The candidate acceptance matrix is [`acceptance-reconciliation.md`](acceptance-reconciliation.md). Deterministic fault-injection tests are kept distinct from platform-specific native capability evidence. Unqualified native cases remain marked UNVERIFIED.

## 5. Fixture cleanup and evidence retention

Previously authorized output cleanup is recorded in [`../candidate-60d4dbc/fixture-purge.txt`](../candidate-60d4dbc/fixture-purge.txt), [`../candidate-f486ec06/fixture-purge.md`](../candidate-f486ec06/fixture-purge.md), and [`../candidate-050880/README.md`](../candidate-050880/README.md). Those records identify removed bundle payloads on the Mac image, Apex file-backed image, and OBIGAMING `G:` fixture, and state that hashes, reports, journals, scripts, and run records were retained. The candidate-60 Mac journal was not rechecked immediately before its purge, so its integrity at purge time is unknown. Candidate-787's Mac readback provenance was already incomplete and remains unqualified.

No fixture output or qualification evidence was purged during this update. The new small Mac outputs, reports, logs, and history database remain on the authorized file-backed image or in this durable evidence directory. The removed 4 GiB payload bytes from earlier candidates are not retained; no required evidence record is known to have been lost.

## 6. Remaining limits

Native negative or ambiguous filesystem identification, native alias collisions, native cooperating writers, capacity exhaustion, and the full native cancellation, interruption, disconnection, and process-loss matrix are not established across all four targets. Deterministic fault-injection coverage does not substitute for those native checks. No native per-call synchronization trace or physical power-loss test is available. The current Apex fixture remains below the free-space requirement for another 4 GiB production run; no retained output was deleted to make room. Issue #47's physical-device and external-consumer obligations remain unchanged and unqualified.

## 7. Review records

The cumulative record from the approved baseline through F486 is [`candidate-f486ec06/reviews/cumulative-independent-review.md`](../candidate-f486ec06/reviews/cumulative-independent-review.md). Mimikyu's F486-to-72 source review is in [`reviews/mimikyu-source-delta-review.md`](reviews/mimikyu-source-delta-review.md). The current correction has separate [`Standards`](reviews/final-standards-review.md), [`Spec`](reviews/final-spec-review.md), and [`cumulative`](reviews/final-cumulative-review.md) review records. The readback verifiers, their tests, ARM64 workflow, and Makefile wiring received a path-bounded independent review in [`reviews/readback-workflow-review.md`](reviews/readback-workflow-review.md). Cubic's post-correction, final staged, follow-up, and last staged results are preserved at [`reviews/cubic-review-post-correction.json`](reviews/cubic-review-post-correction.json), [`reviews/cubic-review-final-staged.json`](reviews/cubic-review-final-staged.json), [`reviews/cubic-review-after-disposition.json`](reviews/cubic-review-after-disposition.json), and [`reviews/cubic-review-final-head.json`](reviews/cubic-review-final-head.json). The staged review's repeated P2 is assessed in [`reviews/cubic-review-disposition.md`](reviews/cubic-review-disposition.md). Follow-up dispositions and review limits are recorded in [`reviews/review-owner-dispositions.md`](reviews/review-owner-dispositions.md).
