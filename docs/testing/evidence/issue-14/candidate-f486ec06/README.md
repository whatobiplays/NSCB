# Candidate F486 direct FAT32 qualification

## Candidate and policy identity

| Property | Value |
| --- | --- |
| Repository | whatobiplays/NSCB |
| Issue and pull request | Issue #14, draft PR #95 |
| Production candidate commit | f486ec06e1380d7ff135932ff05f788aac0ccf18 |
| Production candidate tree | ab57139c9f15838bfbd319f0ec53a6ae805b94cb |
| Implementation branch | codex/issue-14-direct-fat32-publication |
| Approved baseline | 2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44 |
| Policy release and revision | 2026.11.27, a536fa90a473c346ac5df8b12125a6d2e877ee78 |

The production implementation and binary at F486 are the subject of the four native targets below. The correction delta adds regression coverage, workflow reporting, and qualification records; it does not change production behavior or the release binary. Fresh 4 GiB runs on macOS, Linux x86_64, and Windows completed on 2026-12-01. A fresh ARM64 workflow run is still pending.

## Native 4 GiB direct-production results

Each target used the maintained independently generated source: 4,294,967,296 bytes, SHA-256 49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94. The independent ordered-stream verifier read the source, segments, and manifest. Fresh macOS, Linux x86_64, and Windows reports each show matching source, reconstructed stream, segments, and manifest. The earlier ARM64 workflow assertions passed, but that artifact retained only summary hashes. The workflow now writes a standalone report; its fresh native run remains pending. The three latest run directories are under `native/rerun-61598569c6587357/`.

| Target | Fixture and executable | Result and evidence |
| --- | --- | --- |
| macOS ARM64 | Disposable file-backed FAT32 volume, /dev/disk19s1, UUID EA89EC7F-F34B-3AF5-A65E-AAB3A456FA2F. Ordinary process UID 501. Binary SHA-256 e07ceaaa2ab602cc4b9932635a2ad096097a5c7f8aea3a14313d728beef4955f. | The fresh split, resolve, and readback commands exited 0. Source, ordered segments, reconstructed stream, and manifest matched. The script recorded receipt attribution and `external_finalization_required`. Refreshed evidence: `native/rerun-61598569c6587357/macos/`; prior evidence remains under `native/macos/`. |
| Linux x86_64 | Disposable loop-backed FAT32 image on /dev/loop28, UUID 6B82-500B, backed by `/home/daniel/nscb-fat32-a2.7q6co7/fixture.img`. Ordinary process UID 1000. Binary SHA-256 8d819a7abf17bd5b1b1b57037f16fbe7a16e57f939ecdc8302f761d39005f478. | The fresh split, resolve, and readback commands exited 0. Independent source and reconstructed stream matched; both segments and the manifest matched their recorded hashes. The script recorded receipt attribution and `unqualified_platform`. Refreshed evidence: `native/rerun-61598569c6587357/linux-x86_64/`; prior evidence remains under `native/linux-x86_64/`. |
| Windows x86_64 | OBIGAMING G: FAT32, volume serial 1ED8-A8D8. Non-administrator account `OBIGAMING\nscb-test`. Binary SHA-256 04eb15e6c6119257dcb90cfd97ebb3e2fa999c365c58ed3f8bbea77dd201b174. | The fresh split, resolve, and readback commands exited 0. Independent source and reconstructed stream matched; both segments and the manifest matched their recorded hashes. The script recorded receipt attribution and archive status `set`. Refreshed evidence: `native/rerun-61598569c6587357/windows-x86_64/`; prior evidence remains under `native/windows-x86_64/`. |
| Linux ARM64 | Native ubuntu-24.04-arm runner with a disposable file-backed FAT32 volume. Ordinary runner account. Workflow run 46591116909, job 142448906924, artifact 15458879229, artifact digest sha256:ec2eced2d0a683b14ff21c12859ba094a063ffefc346fed2f15608df5ab7e20a. Binary SHA-256 204186ba756eda4e718d95d862155365a2ba16219b31f15f710f5ea9276ce131. | Split and resolve succeeded; workflow assertions compared source, ordered segments, reconstructed stream, and manifest. Receipt was confirmed and attributed to the current attempt. Archive status was unqualified_platform. Mount replacement failed closed and preserved evidence. The artifact has no standalone readback report; corrected workflow run pending. Evidence: native/linux-arm64/raw/artifact/. |

Expected members are segment 00 (4,294,901,760 bytes), segment 01 (65,536 bytes), and the existing 526-byte sidecar manifest. The shared segment hashes are 7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d and eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed. The manifest hash is 17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3.

Windows also passed the ordinary-user Skip check in a previously unused destination parent. The resolver recognized the transferred bundle using its existing receipt. Skip returned without changing the destination namespace, active receipts, or direct journals, and did not create the destination lock namespace. This was a small synthetic Skip fixture, not a second 4 GiB transfer. Its report and inputs are under native/windows-x86_64/skip/raw/.

## Corrections and regression evidence

1. Receipt attribution uses separate destination parents sharing one trust store. competing_writers_with_same_predecessor_report_competitor_separately distinguishes current-attempt issuance from a competitor's active receipt. The journals retain predecessor, admission, and confirmation evidence. Definite stale-evidence rejection and uncertain commit state have separate tests; receipt bytes alone do not establish current-attempt issuance.
2. Receipt reuse is revalidated and serialized at completion. revocation_after_new_output_receipt_lookup_blocks_reuse_without_reissuing and revocation_after_already_up_to_date_lookup_prevents_completion cover revocation after lookup. new_output_completion_keeps_active_receipt_ahead_of_concurrent_revocation and already_up_to_date_completion_keeps_active_receipt_ahead_of_concurrent_revocation exercise the completion lock. The tests preserve explicit revocation and the receipt-admission cancellation boundary.
3. production_execution_preserves_unfinished_and_untrusted_journal_artifacts invokes production execution with unfinished, malformed, unbound, and identity-mismatched journals, each alongside a partial bundle tree. It checks journal and output identities, file contents, the prior active receipt, no outcome, and terminal operation state Failed. Recovery reports the bundle root as retained uncertainty where child enumeration is incomplete; the aggregate retained byte count is unknown for all four cases. Durable standalone history persistence across process restart remains untested.
4. Attribute-only archive failures continue only after exact content rechecks and required synchronization. integrity_finalization_failure_blocks_receipt_issuance and direct_injected_sync_errors_preserve_unqualified_output_without_issuing_receipts keep integrity and synchronization failures separate and prevent new trust when required sync fails.
5. transferred_bundle_skips_without_mutating_destination_namespace covers successful Skip on a clean parent. The new transferred_bundle_skip_fails_closed_without_serialized_receipt_validation case confirms an untrustworthy receipt writer cannot cause Skip to mutate that parent.
6. The independent logical-stream verifier reads source bytes, destination segments in canonical order, and the manifest. Windows runs it as a child process and captures its exit status. Its durable reproduction records mismatch status 1 and success status 0. The ARM64 workflow is configured to emit and upload a separate readback report with the same evidence fields; the native rerun remains pending. See reviews/readback-runner-reproduction/obigaming/.

The detailed criterion-by-criterion status and missing cases are in acceptance-reconciliation.md. The source regression changes and repository results are recorded separately from native production evidence.

## Repository validation

The pinned `make all` run passed on Rust 1.98.1. Its 37 Rust test summaries total 2,353 passed, 0 failed, and 8 ignored; the Python checks also passed. `actionlint`, `shellcheck`, `bash -n`, YAML parsing, and compilation of both embedded Python blocks in the qualification workflow passed.

The pinned all-features, all-targets coverage run used Rust 1.98.1 and reports 1,502 passed tests, 0 failures, and 4 ignored tests. Overall coverage is 89.48% of lines and 88.60% of regions. The direct_fat32.rs module is at 91.55% of lines and 91.43% of regions; function coverage there is 80.27%. The full report is stored as coverage/coverage.json.gz and its uncompressed digest is in coverage/coverage.json.sha256. The earlier full report remains under coverage/coverage-before-artifact-recovery-expansion.json.gz.

## Fixture disposition and retained history

The previously authorized cleanup removed the candidate-60d4dbc output bundles from the Mac FAT32 image, Apex file-backed FAT32 image, and OBIGAMING G: volume. The exact paths, fixture identities, file hashes, and deletion guards are recorded in ../candidate-60d4dbc/fixture-purge.txt. The segment and manifest payload bytes were removed to reclaim space. The purge record and candidate-specific result files, hashes, scripts, and journal records remain in the repository. No additional fixture output or qualification evidence was purged for F486.

On 2026-12-01, the owner authorized removal of the prior F486 output bundles from the Mac FAT32 image, Apex file-backed image, and OBIGAMING G: volume. Each cleanup checked the fixture identity, the exact three-file bundle layout, and a total payload size of 4,294,967,822 bytes before deletion. Apex was verified as `/dev/loop28` backed by `fixture.img`; Windows ran as the non-administrator `nscb-test` account. The new runs succeeded on all three fixtures. The cleanup removed no reports, receipts, journals, verifier scripts, source fixtures, or qualification history. Exact identities and paths are recorded in `fixture-purge.md`. The separate candidate-60d4dbc cleanup is recorded in `../candidate-60d4dbc/fixture-purge.txt`.

## Remaining qualification limits

The positive 4 GiB result is recorded for all four targets, with fresh direct-publication runs and standalone readback reports on macOS, Linux x86_64, and Windows. The ARM64 report is pending the corrected workflow run. This boundary result does not complete the PAC-D/TAC-D matrix. Native negative identification and alias cases, the full native interruption and cancellation matrix, capacity exhaustion, short writes, readback-mismatch injection, process loss and disconnection at each durable boundary, and a per-call synchronization trace remain open. Coverage source-tree provenance and final-head CI must also be recorded before closeout. The repository does not establish power-loss durability or external-consumer visibility. Issue #47's physical-device and external-consumer obligations are unchanged. Issue #14 and draft PR #95 remain open; merge is outside this task.
