# Candidate 72fefd4 PAC-D and TAC-D reconciliation

This matrix maps every PAC-D and TAC-D row to candidate-bound tests and native records. `PASS` means the stated row is evidenced within its scope. `UNVERIFIED` means required cases or target coverage remain. No acceptance row is marked `FAIL`; the earlier Windows readback harness failure was a path-selection error and the corrected independent readback passed. It remains in the evidence bundle.

## 1. PAC-D

| Criterion | Status | Evidence and limits |
| --- | --- | --- |
| PAC-D1: positive FAT32 identification | UNVERIFIED | Positive native identification and production are recorded for macOS, Windows, and Linux arm64; Apex has only a historical production result. Deterministic `linux_fat32_requires_native_magic_valid_geometry_and_more_than_fat16_clusters` rejects invalid magic and geometry, FAT16-sized counts, and ambiguous cases. Native negative and ambiguous identification on the four targets is missing. |
| PAC-D2: canonical names and receipt contract | PASS | Existing manifest and receipt schemas remain in use. `direct_publication_writes_manifest_last_and_commits_source_backed_receipt`, `competing_writers_with_same_predecessor_report_competitor_separately`, and serialization tests cover source-backed qualification, current-attempt attribution, competing-writer attribution, and the canonical layout. Native consumer interoperability is outside this row and remains unverified. |
| PAC-D3: complete source-backed bytes | UNVERIFIED | Independent reports verify source, ordered segments, reconstructed logical stream, manifest, and exact outer/inner inventories. Mac, Windows, and arm64 have current or runtime-equivalent positive output; the Apex output was produced by F486 and is not a fresh candidate run. See the four reports linked in the README. |
| PAC-D4: destination-local staging | PASS | Native production evidence on macOS, Windows, and Linux arm64 used the final FAT32 destination as staging; no complete APFS Split bundle was copied into place. Apex's retained output is from F486. The final direct-production gate still requires a fresh Apex run. |
| PAC-D5: exclusive reservation and conflict safety | UNVERIFIED | Deterministic tests cover exclusive reservation, path identity, shared trust-store writers, native aliases in earlier evidence, and Skip with a shared lock namespace but no destination-specific entry. `transferred_bundle_skips_without_mutating_destination_namespace` checks that the Skip creates no destination namespace mutation. Current-candidate native alias and competing-writer qualification is missing. |
| PAC-D6: interruption and trust uncertainty | UNVERIFIED | Deterministic tests cover current-attempt issuance, competing active receipt, stale-evidence rejection, uncertain commit, revocation races, completion serialization, and cancellation admission. `direct_interruption_checkpoints_preserve_namespace_and_report_retained_bytes` and the process-loss tests exercise injected transitions. The complete native interruption, cancellation, process-loss, and disconnection matrix is missing. |
| PAC-D7: capability failure is fail-closed | UNVERIFIED | Deterministic tests reject invalid and changed identities. The Linux arm64 workflow's mount-replacement step returned `destination_changed` and retained the journal and partial data without a manifest or receipt. Native negative filesystem identification on each required target is missing. |
| PAC-D8: result distinctions | UNVERIFIED | Results and records distinguish provisional visibility, NSCB recognition, source-backed qualification, receipt attribution, archive status, and retained storage. Native human and JSONL tests cover `external_finalization_required`. `attribute_read_failed` has serialization, direct failure-reporting, and label-helper tests, but no end-to-end human/JSON/JSONL/history-failure result. External-consumer visibility is not established. |
| PAC-D9: unchanged APFS and legacy behavior | PASS | Standard CI run `46803963317` passed on the 72f production revision. The correction delta is test-only and does not change APFS or legacy behavior. Final-head CI for the submitted correction commit is still required and will be identified in the PR description. |

## 2. TAC-D

| Criterion | Status | Tests and evidence |
| --- | --- | --- |
| TAC-D1: filesystem identification | UNVERIFIED | Deterministic Linux magic, geometry, FAT16-limit, and ambiguous-volume tests pass. Positive native identification is recorded on the Mac image, OBIGAMING `G:`, and the ARM64 loop image; Apex has no fresh current-candidate production. Native negative and ambiguous cases are not complete. |
| TAC-D2: reservation and Skip | UNVERIFIED | `transferred_bundle_skips_without_mutating_destination_namespace` covers an existing shared lock namespace with no destination-specific lock entry and asserts no new destination entry, directory, journal, or other namespace artifact. `transferred_bundle_skip_fails_closed_without_serialized_receipt_validation` and `direct_transaction_does_not_reserve_an_output_while_a_cooperating_writer_holds_its_lock` cover receipt and lock conflicts deterministically. Native alias collision and concurrent cooperating-writer checks are missing for this candidate. |
| TAC-D3: canonical output and direct one-copy path | PASS | Positive native production on macOS, Windows, and Linux arm64 wrote directly to FAT32 with the existing manifest-last sequence. Windows used the 72f binary; the Mac output producer had no later production behavior change. The Apex result is historical and is not counted as a fresh current-candidate production run. |
| TAC-D4: independent source-backed readback | PASS | The Python and PowerShell verifiers check exact outer entries, exact inner entries, source hash and length, segment hashes and lengths, reconstructed ordered stream, and manifest. Python tests reject missing and extra outer/inner entries, hidden entries, and source/segment/manifest identity changes. The Windows harness rejects an extra outer entry, missing/extra inner entries, and a source reparse path; workflow parity checks its valid report against Python. The PowerShell harness does not inject corrupted source, segment, or manifest contents; the independent review records this test limitation, with no verifier defect confirmed. The Mac CLI outputs and retained Mac, Windows, Apex, and ARM64 reports match the exact inventories. Apex's output age remains disclosed under TAC-D9. |
| TAC-D5: I/O, finalization, and synchronization | PASS | The implementation synchronizes segment and manifest files, their containing directories, the outer bundle, destination parent, and journal before the receipt boundary. `direct_injected_sync_errors_preserve_unqualified_output_without_issuing_receipts` covers required sync failures. `attribute_failure_and_required_sync_failure_remain_distinguishable` retains the archive status and artifacts, reports `PublicationUncertain`, and issues no receipt. The call order and source locations are mapped in [`repository-validation/required-sync-evidence.md`](repository-validation/required-sync-evidence.md). This does not claim physical power-loss durability; fresh Apex production remains separately UNVERIFIED under TAC-D9. |
| TAC-D6: receipt and cancellation | UNVERIFIED | Deterministic tests cover predecessor/admission/confirmation journaling, stale-predecessor races, active-receipt revocation for new output and AlreadyUpToDate, completion serialization, reuse, and cancellation before and after receipt admission. Native cancellation and interruption at every durable boundary, disconnection, and process loss are incomplete. |
| TAC-D7: recovery, retained storage, and history | PASS | `production_execution_preserves_unfinished_and_untrusted_journal_artifacts` runs the production execution path with unfinished, malformed, unbound, and identity-mismatched journals and verifies preservation without adoption, deletion, resume, or trust mutation. `direct_split_result_survives_history_process_restart` passed on the Mac file-backed image; its durable JSON and SQLite history are retained and include 37,092 known retained bytes. Native recovery after arbitrary disconnection remains unverified. |
| TAC-D8: visibility and truthful reporting | UNVERIFIED | Operation results preserve publication state, receipt attribution, archive status, and retained-storage accounting. Native human and JSONL tests preserve `external_finalization_required`; direct tests preserve `attribute_read_failed` and `PublicationUncertain`. The exact `attribute_read_failed` value has not been followed end-to-end through human, JSON, JSONL, and restarted history. External-consumer visibility is not established. |
| TAC-D9: four-target native FAT32 qualification | UNVERIFIED | Fresh production and readback are available for Windows and Linux arm64; Mac production is runtime-equivalent but was produced by an earlier commit. Apex has only F486 production and a current exact-inventory readback. The read-only retry verified `/dev/loop28` backed by the authorized fixture image, mounted `vfat` for UID 1000, with 4,275,908,608 bytes available ([preflight record](native/linux-x86_64/apex-retry-preflight.txt)). This is 19,059,214 bytes below the minimum logical output and does not include allocation overhead. No fresh write was attempted. The four-target gate requires fresh Apex production. Issue #47 physical-device and external-consumer requirements remain separate. |
| TAC-D10: existing APFS, legacy, and repository behavior | UNVERIFIED | Standard CI run `46803963317` passed on `72fefd4`, and the correction delta adds tests and evidence records only. The pinned post-correction all-target coverage run passed; final-head CI is still pending. `make all` remains blocked by the content-policy scan's resource limit on a pre-existing skip-worktree Mach-O file; the remaining Make validation targets passed separately. |

## 3. Evidence classification

### Deterministic tests

The following are platform-independent fault-injection or contract tests, not native filesystem capability results:

- `competing_writers_with_same_predecessor_report_competitor_separately`
- `transferred_bundle_skips_without_mutating_destination_namespace`
- `transferred_bundle_skip_fails_closed_without_serialized_receipt_validation`
- `active_prior_receipt_reuse_keeps_cancellation_open_until_completion`
- `cancellation_after_existing_receipt_lookup_stops_completion`
- `cancellation_at_existing_bundle_completion_is_atomic_and_preserves_receipt`
- `caller_cancellation_after_receipt_admission_does_not_abort_commit`
- `production_execution_preserves_unfinished_and_untrusted_journal_artifacts`
- `direct_capacity_exhaustion_and_readback_mismatch_preserve_unqualified_output`
- `direct_writer_completes_when_destination_returns_short_positive_writes`
- `direct_injected_sync_errors_preserve_unqualified_output_without_issuing_receipts`
- `attribute_only_finalization_failures_continue_after_verified_sync`
- `attribute_failure_and_required_sync_failure_remain_distinguishable`
- `integrity_finalization_failure_blocks_receipt_issuance`
- `direct_process_loss_preserves_entries_on_the_next_production_execution`

### Native capability and production evidence

Native evidence is limited to the recorded FAT32 fixtures and job identities. The ARM64 runner also qualified mount replacement fail-closed behavior. No current-candidate native test establishes negative identification, native aliases, concurrent external writers, all cancellation/interruption boundaries, native sync-call ordering, consumer compatibility, or power-loss durability. A passing positive 4 GiB run cannot establish those separate criteria.

## 4. Readiness

Readiness remains **BLOCKED** by the UNVERIFIED rows above, most directly TAC-D9's fresh Apex production requirement, the exact archive-failure output surface, and missing native negative-identification, alias, concurrency, and interruption evidence. Working-candidate validation and post-correction coverage passed, but final-head CI and cumulative independent review remain pending. No merge or scope expansion is authorized by this record.
