# Candidate F486 direct FAT32 qualification

## Candidate and policy identity

| Property | Value |
| --- | --- |
| Repository | whatobiplays/NSCB |
| Issue and pull request | Issue #14, draft PR #95 |
| Production candidate commit | f486ec06e1380d7ff135932ff05f788aac0ccf18 |
| Production candidate tree | ab57139c9f15838bfbd319f0ec53a6ae805b94cb |
| Correction candidate commit | 9231eb110ff59c2aa26527be9c9feb6df495f597 |
| Correction candidate tree | 1836167b13c6d125f7301f45fc440f636c6f79c0 |
| Implementation branch | codex/issue-14-direct-fat32-publication |
| Approved baseline | 2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44 |
| Policy release and revision | 2026.11.27, a536fa90a473c346ac5df8b12125a6d2e877ee78 |

The production implementation and native binaries below are candidate F486. Correction candidate `9231eb1` adds regression coverage, an ARM64 readback report, and qualification records; it changes no production source. The production reporting budget remains five seconds. The stalled-stderr subprocess test uses a fifteen-second outer liveness watchdog measured after spawning its child. That watchdog does not measure the production reporting budget.

Fresh 4 GiB runs on all four native targets completed on 2026-12-01. The ARM64 result is from workflow run [46635908226](https://github.com/whatobiplays/NSCB/actions/runs/46635908226), job `142602215504`, bound to correction candidate `9231eb110ff59c2aa26527be9c9feb6df495f597` and tree `1836167b13c6d125f7301f45fc440f636c6f79c0`.

## Native 4 GiB direct-production results

Each target used the maintained independently generated source: 4,294,967,296 bytes, SHA-256 49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94. The independent ordered-stream verifier read the source, segments, and manifest. Fresh macOS, Linux x86_64, and Windows reports each show matching source, reconstructed stream, segments, and manifest. The earlier ARM64 workflow assertions passed, but that artifact retained only summary hashes. The workflow now writes a standalone report; its fresh native run remains pending. The three latest run directories are under `native/rerun-61598569c6587357/`.

| Target | Fixture and executable | Result and evidence |
| --- | --- | --- |
| macOS ARM64 | Disposable file-backed FAT32 volume, /dev/disk19s1, UUID EA89EC7F-F34B-3AF5-A65E-AAB3A456FA2F. Ordinary process UID 501. Binary SHA-256 e07ceaaa2ab602cc4b9932635a2ad096097a5c7f8aea3a14313d728beef4955f. | The fresh split, resolve, and readback commands exited 0. Source, ordered segments, reconstructed stream, and manifest matched. The script recorded receipt attribution and `external_finalization_required`. Refreshed evidence: `native/rerun-61598569c6587357/macos/`; prior evidence remains under `native/macos/`. |
| Linux x86_64 | Disposable loop-backed FAT32 image on /dev/loop28, UUID 6B82-500B, backed by `/home/daniel/nscb-fat32-a2.7q6co7/fixture.img`. Ordinary process UID 1000. Binary SHA-256 8d819a7abf17bd5b1b1b57037f16fbe7a16e57f939ecdc8302f761d39005f478. | The fresh split, resolve, and readback commands exited 0. Independent source and reconstructed stream matched; both segments and the manifest matched their recorded hashes. The script recorded receipt attribution and `unqualified_platform`. Refreshed evidence: `native/rerun-61598569c6587357/linux-x86_64/`; prior evidence remains under `native/linux-x86_64/`. |
| Windows x86_64 | OBIGAMING G: FAT32, volume serial 1ED8-A8D8. Non-administrator account `OBIGAMING\nscb-test`. Binary SHA-256 04eb15e6c6119257dcb90cfd97ebb3e2fa999c365c58ed3f8bbea77dd201b174. | The fresh split, resolve, and readback commands exited 0. Independent source and reconstructed stream matched; both segments and the manifest matched their recorded hashes. The script recorded receipt attribution and archive status `set`. Refreshed evidence: `native/rerun-61598569c6587357/windows-x86_64/`; prior evidence remains under `native/windows-x86_64/`. |
| Linux ARM64 | Native `ubuntu-24.04-arm` runner with a disposable file-backed FAT32 volume. Ordinary account `runner` (UID 1001). Run `46635908226`, job `142602215504`, artifact `15481454657`, ZIP digest `sha256:785ef6cfb653bcfa3ee5b10e9c7319bc82541677d8407201cbbe6941038cf808`. The GitHub artifact expires 2026-12-15; its verified ZIP copy is retained in this repository. Binary SHA-256 `204186ba756eda4e718d95d862155365a2ba16219b31f15f710f5ea9276ce131`. | The production split and resolver succeeded. The independent readback matched the 4,294,967,296-byte source, both ordered segments, and manifest. Receipt attribution was `confirmed_after_issue_attempt`; archive status was `unqualified_platform`. Mount replacement failed closed with `destination_changed`; the original fixture retained the journal and 1,179,648-byte partial segment, with no manifest or receipt. Durable evidence is under `native/rerun-9231eb110ff59c2/linux-arm64/artifact/`; the downloaded ZIP is retained beside it. External-consumer visibility and power-loss durability were not tested. |

Expected members are segment 00 (4,294,901,760 bytes), segment 01 (65,536 bytes), and the existing 526-byte sidecar manifest. The shared segment hashes are 7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d and eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed. The manifest hash is 17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3.

Windows also passed the ordinary-user Skip check in a previously unused destination parent. The resolver recognized the transferred bundle using its existing receipt. Skip returned without changing the destination namespace, active receipts, or direct journals, and did not create the destination lock namespace. This was a small synthetic Skip fixture, not a second 4 GiB transfer. Its report and inputs are under native/windows-x86_64/skip/raw/.

## Corrections and regression evidence

1. Receipt attribution uses separate destination parents sharing one trust store. competing_writers_with_same_predecessor_report_competitor_separately distinguishes current-attempt issuance from a competitor's active receipt. The journals retain predecessor, admission, and confirmation evidence. Definite stale-evidence rejection and uncertain commit state have separate tests; receipt bytes alone do not establish current-attempt issuance.
2. Receipt reuse is revalidated and serialized at completion. revocation_after_new_output_receipt_lookup_blocks_reuse_without_reissuing and revocation_after_already_up_to_date_lookup_prevents_completion cover revocation after lookup. new_output_completion_keeps_active_receipt_ahead_of_concurrent_revocation and already_up_to_date_completion_keeps_active_receipt_ahead_of_concurrent_revocation exercise the completion lock. The tests preserve explicit revocation and the receipt-admission cancellation boundary.
3. production_execution_preserves_unfinished_and_untrusted_journal_artifacts invokes production execution with unfinished, malformed, unbound, and identity-mismatched journals, each alongside a partial bundle tree. It checks journal and output identities, file contents, the prior active receipt, no outcome, and terminal operation state Failed. Recovery reports the bundle root as retained uncertainty where child enumeration is incomplete; the aggregate retained byte count is unknown for all four cases. Durable standalone history persistence across process restart remains untested.
4. Attribute-only archive failures continue only after exact content rechecks and required synchronization. integrity_finalization_failure_blocks_receipt_issuance and direct_injected_sync_errors_preserve_unqualified_output_without_issuing_receipts keep integrity and synchronization failures separate and prevent new trust when required sync fails.
5. transferred_bundle_skips_without_mutating_destination_namespace covers successful Skip on a clean parent. The new transferred_bundle_skip_fails_closed_without_serialized_receipt_validation case confirms an untrustworthy receipt writer cannot cause Skip to mutate that parent.
6. The independent logical-stream verifier reads source bytes, destination segments in canonical order, and the manifest. Windows runs it as a child process and captures its exit status. Its durable reproduction records mismatch status 1 and success status 0. The ARM64 run emitted `independent-readback.json`; all source, stream, segment, and manifest comparisons matched. See `native/rerun-9231eb110ff59c2/linux-arm64/artifact/` and `reviews/readback-runner-reproduction/obigaming/`.

The detailed criterion-by-criterion status and missing cases are in acceptance-reconciliation.md. The source regression changes and repository results are recorded separately from native production evidence.

## Repository validation

The pinned `make all` run passed on Rust 1.98.1. Its 37 Rust test summaries total 2,353 passed, 0 failed, and 8 ignored; four Python suites passed 74 tests. `actionlint`, `shellcheck`, `bash -n`, YAML parsing, and compilation of both embedded Python blocks in the qualification workflow passed. Compressed logs and their source hashes are listed in `native/rerun-61598569c6587357/repository-validation/log-artifacts.json`.

The candidate-bound coverage run used Rust 1.98.1 and LLVM 22.1.8, all features, all targets, and one test-harness thread. It completed 34 Rust test targets: 1,502 passed, 0 failed, and 4 ignored. Overall coverage was 89.47% of lines and 88.60% of regions. `src/split_operation/direct_fat32.rs` measured 91.56% of lines, 91.46% of regions, and 80.45% of functions. The repository retains the run summary at `coverage/coverage-rust1.98-9231eb110ff59c2-summary.json`; it records both report hashes and sizes. The compressed report and matching checksum are stored at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-f486ec06/coverage-report-rust1.98-9231eb110ff59c2.json.gz`. The report is outside the repository because retaining it would exceed the content-policy scan budget. The earlier full report remains under `coverage/coverage-before-artifact-recovery-expansion.json.gz`.

An earlier parallel coverage attempt failed once in the blocked-pipe subprocess case with exit 0 instead of the expected reporting failure. The complete 32-test CLI subprocess target passed on rerun. The final pinned report was generated with unrelated tests serialized; the parallel failure is retained and is not counted as a pass. A prior attempt also selected Homebrew Rust 1.100.0 because `RUSTUP_TOOLCHAIN` alone did not override the executable on `PATH`; that run's tests passed but profile merging failed. Failed logs and profile sets remain in the named coverage attempt archives under `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-f486ec06/`.

The permanent ARM64 workflow name is `Direct FAT32 Linux ARM64 qualification`. The naming audit found no task-number-specific names in the maintained workflow or implementation-owned names; task IDs remain in qualification evidence paths and records. See `reviews/naming-audit.md`.

## Fixture disposition and retained history

The earlier cleanup removed candidate-60d4dbc output bundles from the Mac FAT32 image, Apex file-backed FAT32 image, and OBIGAMING G: volume. The exact paths, fixture identities, file hashes, and deletion guards are recorded in `../candidate-60d4dbc/fixture-purge.txt`. Its result records, hashes, scripts, and journal records remain.

On 2026-12-01, the prior F486 output bundles were removed from the Mac FAT32 image, Apex file-backed image, and OBIGAMING G: volume to provide space for clean reruns. Each cleanup verified the fixture identity, exact three-file layout, and 4,294,967,822-byte payload before removal. The three production runs then regenerated and independently verified fresh outputs. The cleanup removed those prior payload bytes, but no required qualification record: source and segment hashes, manifests, readback reports, binaries, journals, scripts, and run logs remain. The exact identities and paths are recorded in `fixture-purge.md`. The physical microSD card and `/boot/efi` were not accessed.

## Remaining qualification limits

All four targets have fresh positive 4 GiB production results and independent readback reports. The PAC-D/TAC-D matrix remains incomplete: native negative filesystem identification, alias and competing-writer cases, the full interruption and cancellation matrix, capacity exhaustion, short writes, injected readback mismatch, process loss and disconnection at durable boundaries, and per-call synchronization tracing remain open. External-consumer visibility and power-loss durability are unproven. Final-head CI remains pending the evidence and review-record commits. Issue #47's physical-device and external-consumer obligations are unchanged. Issue #14 remains open and PR #95 remains draft.
