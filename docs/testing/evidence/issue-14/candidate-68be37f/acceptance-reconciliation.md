# Candidate 68be37f PAC-D and TAC-D reconciliation

This record maps the approved acceptance criteria to tests and candidate-bound native evidence. Each required native target needs its own qualification result.

## 1. PAC-D status

| PAC | Candidate result | Evidence and remaining gap |
| --- | --- | --- |
| PAC-D1: positive FAT32 identification | Partial | macOS, Windows, and Linux ARM64 identified FAT32 during fresh production runs. Linux x86_64 has no fresh C3 run. |
| PAC-D2: canonical names and receipt contract | Partial | The direct suite passed. Three native outputs used the existing canonical members, manifest, and receipt schema. The Linux x86_64 result is missing. |
| PAC-D3: complete source-backed bytes | Partial | Independent source and ordered-stream hashes match on three targets. Linux x86_64 is pending. |
| PAC-D4: destination-local staging and one-copy path | Partial | Three native production runs wrote to their FAT32 destination. Linux x86_64 is pending. |
| PAC-D5: exclusive reservation and conflict safety | Partial | The two-writer race and alias regressions passed. OBIGAMING confirmed case-alias reuse and conflict preservation on FAT32. Linux x86_64 is pending. |
| PAC-D6: interruption and trust uncertainty | Partial | Receipt attribution, cancellation cutoff, synchronization failure, and preservation regressions passed. Process loss and disconnection at every native transition remain untested. |
| PAC-D7: fail-closed capability handling | Partial | Host tests cover unsupported identity and subtype outcomes. Linux x86_64 did not complete candidate-bound native qualification. |
| PAC-D8: separate archive, source, NSCB, and consumer results | Partial | The typed statuses were recorded for each completed target. No external consumer was tested; Issue #47 remains in force. |
| PAC-D9: APFS and legacy behavior | Not demonstrated by retained candidate-bound evidence | This record has no validation log or complete final-head CI result mapped to APFS publication, canonical trust/receipt, both legacy layouts, and compatibility. The correction candidate must carry those records. Physical-device and external-consumer work remain separate. |

## 2. TAC-D status

| TAC | Candidate result | Evidence and remaining gap |
| --- | --- | --- |
| TAC-D1: identification | Partial | Fresh FAT32 production succeeded on macOS ARM64, Windows x86_64, and Linux ARM64. The Apex mount was reidentified as `/dev/loop28`, `vfat`, UUID `6B82-500B`; available space prevented a fresh 4 GiB production run. FAT subtype, ambiguous-volume, and identity-replacement regressions remain host evidence. |
| TAC-D2: reservation | Partial | `competing_writers_with_same_predecessor_report_competitor_separately` distinguishes the current issuer from a competitor. `transferred_bundle_skips_without_mutating_destination_namespace` checks a clean-parent skip. OBIGAMING's case-alias reuse left the root namespace, bundle snapshot, and trust-store snapshot unchanged. Its separate occupied alias returned `destination_conflict`; the sentinel bytes and root listing were unchanged. Linux x86_64 native reservation remains unqualified. |
| TAC-D3: canonical output and one-copy path | Partial | Three native runs produced the canonical `00`, `01`, and existing sidecar manifest. Segment and manifest hashes match across targets. Linux x86_64 is pending. |
| TAC-D4: source-backed bytes | Partial | macOS Python, Windows PowerShell/.NET, and the ARM64 workflow independently reconstructed the ordered stream and matched source length and SHA-256. The host test `direct_publication_writes_manifest_last_and_commits_source_backed_receipt` verifies the production ordering. Source-mutation rejection is covered by host tests; no x86_64 native readback was run. |
| TAC-D5: I/O and synchronization | Partial | `direct_injected_sync_errors_preserve_unqualified_output_without_issuing_receipts` and `attribute_only_finalization_failures_continue_after_verified_sync` passed. This candidate lacks a direct integrity-finalizer failure regression. No native capacity-exhaustion, short-write, or readback-mismatch fault was injected. Native synchronization is inferred from the completed production path; per-call traces were not retained. Process loss, disconnection, and power-loss durability remain unqualified. |
| TAC-D6: receipt and cancellation | Partial | New-output and `AlreadyUpToDate` revocation races passed, including `revocation_after_new_output_receipt_lookup_blocks_reuse_without_reissuing` and `revocation_after_already_up_to_date_lookup_prevents_completion`. `direct_publication_reuses_an_active_receipt_only_after_exact_manifest_installation` and `active_prior_receipt_reuse_keeps_cancellation_open_until_completion` cover prior-receipt reuse after manifest installation and cancellation through completion. Cancellation before receipt-validation callbacks and the existing admission cutoff passed. The full cancellation matrix remains incomplete. |
| TAC-D7: recovery and accounting | Partial | `production_execution_preserves_unfinished_and_untrusted_journal_artifacts` runs a subsequent production execution against unfinished, malformed, unbound, and identity-mismatched journals. It verifies unchanged identities, lengths, and known bytes, no trust issuance, `PublicationUncertain`, no successful outcome, and retained artifact roles. The unfinished journal reports a known retained size; cases with unreliable aggregate measurement report unknown size. Subprocess termination and disconnection were not exercised. Durable history persistence beyond the returned execution result has not been separately qualified. |
| TAC-D8: reporting and visibility | Partial | Current-attempt issuance, competitor receipt reuse, stale-evidence rejection, and uncertain commit are separate regression outcomes. Attribute status is `set` on Windows, `external_finalization_required` on macOS, and `unqualified_platform` on Linux ARM64. External-consumer visibility was not tested. |
| TAC-D9: four-target native matrix | Not qualified | Three of four targets completed fresh candidate-bound 4 GiB production. Linux x86_64 is blocked by insufficient available space on the preserved Apex fixture. |
| TAC-D10: existing APFS and legacy behavior | Not demonstrated by retained candidate-bound evidence | This record has no `make all` log or complete final-head CI result mapped to APFS publication, canonical trust/receipt, both legacy layouts, and compatibility. The correction candidate must carry those records. Native FAT32 results do not establish this gate. |

## 3. Receipt-attribution and cancellation regressions

The direct FAT32 suite passed 46 tests. The regressions most directly tied to the correction are:

1. `competing_writers_with_same_predecessor_report_competitor_separately` records the issue result and confirmation for each writer, so matching receipt bytes alone cannot attribute the receipt to the current attempt.
2. `stale_evidence_rejection_is_definite_without_an_active_receipt` separates a definite stale-evidence rejection from an uncertain commit.
3. `direct_receipt_uncertainty_retains_output_and_does_not_claim_qualification` preserves output when commit state is uncertain.
4. `a_preexisting_revocation_allows_a_new_source_backed_split_receipt` records a revoked predecessor followed by a newly confirmed, source-backed issuance.
5. `revocation_after_new_output_receipt_lookup_blocks_reuse_without_reissuing` and `revocation_after_already_up_to_date_lookup_prevents_completion` revalidate the authoritative receipt at completion for both paths.
6. `cancellation_before_new_output_receipt_validation_callback_is_accepted` and `cancellation_before_already_up_to_date_receipt_validation_is_accepted` keep cancellation open before receipt admission. `cancellation_after_receipt_admission_is_refused_until_direct_commit_finishes` preserves the existing cutoff.
7. `direct_publication_reuses_an_active_receipt_only_after_exact_manifest_installation` and `active_prior_receipt_reuse_keeps_cancellation_open_until_completion` cover receipt reuse after manifest installation and cancellation through completion.

The private journal records predecessor state, admission, issue result, and confirmation. No public receipt schema or compatibility behavior changed.

## 4. Unqualified cases

1. Fresh Linux x86_64 production and independent readback on the designated Apex fixture.
2. An explicit integrity-finalizer failure regression proving that the failure remains separate from attribute-only errors and prevents receipt issuance.
3. Native capacity exhaustion, short writes, and readback-mismatch injection.
4. Per-call native synchronization evidence. Current successful receipt paths only support an inference that required sync calls reported no failure.
5. Process loss and volume disconnection at each durable transition, plus power-loss durability.
6. The complete cancellation matrix across streaming, readback, manifest installation, finalization, synchronization, and receipt-lock acquisition.
7. Candidate-bound APFS, trust/receipt, legacy-layout, compatibility, repository-validation, and full final-head CI records.
8. External-consumer visibility and Issue #47 physical-device obligations.

APFS and legacy behavior require separate candidate-bound repository evidence. These unqualified cases do not authorize deleting or adopting retained FAT32 artifacts.
