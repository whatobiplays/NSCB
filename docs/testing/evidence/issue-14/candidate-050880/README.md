# Candidate 05088066 qualification record

## 1. Candidate identity

| Field | Value |
| --- | --- |
| Issue and PR | NSCB #14, PR #95 (open, draft) |
| Code candidate | `05088066c41e6a4f4afbaaee1d863f630cebaa93` |
| Candidate tree | `585f2feac423d0ab8e2e4929e981881756188d5c` |
| Matching local commit | `ede633044894243ee29cc4a3932ffe1ce8d4f025` |
| Baseline | `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44` |
| Branch and worktree | `codex/issue-14-direct-fat32-publication`; `<implementation-worktree>` |
| Policy pin | Release `2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78` |
| Enrollment disposition | Reported never-enrolled |

The local and GitHub commits have the same tree. The local commit preserves its local author metadata; PR #95 points to the authenticated GitHub commit. The records in this directory bind native artifacts to the GitHub candidate and its tree.

## 2. Candidate-bound native results

| Target | Candidate-bound evidence | Result |
| --- | --- | --- |
| macOS arm64 | The repository validation and coverage runs used the candidate tree. No fresh direct FAT32 production output was made for this candidate. The candidate-68 production result remains historical evidence. | Not qualified for fresh production |
| Windows x86_64 | Current executable was built on Windows Server 2025 and run as non-administrator `OBIGAMING\nscb-test` against the existing G: FAT32 fixture, serial `1ED8-A8D8`. Reuse and case-alias conflict checks passed. Free space was 4,076,609,536 bytes, below the 4,294,967,822 logical output bytes required for the 4 GiB boundary set and manifest. | Native coordination checks passed; fresh production not qualified |
| Linux x86_64 | The Linux x86_64 candidate binary built successfully on `ubuntu-22.04`; binary SHA-256 `22cbb2f5aef7ba234757203c97126e6a32cd449e15052842d8ef028cf5dce710`, artifact ZIP SHA-256 `07f961b6b8349261b991a5fb18541370748793c04108dcb4ac08956ff7e61bf7`. Apex remained below the space needed for a fresh 4 GiB output. An attempted local launch returned `exec format error` on this arm64 Mac; no Linux x86_64 execution is claimed. | Not qualified for production |
| Linux arm64 | Native `ubuntu-24.04-arm`, ordinary runner user `runner` (UID 1001), disposable 8 GiB loop-backed `vfat` fixture. Run `46507226334`, production job `142160635062`, artifact `15421327825`, ZIP SHA-256 `51dae892d7b8162d622e778ef3fc2e9f6a1dcc6e1ec5624ec11a832ad2ef7b38`. Candidate binary SHA-256: `dcc1a20cc78d820d214c7f18bc29fa80e7bf3dbe059fac6a3539b3f804990318`. | Fresh production and independent readback passed |

Only Linux arm64 completed fresh candidate-bound 4 GiB production. The four-target gate remains NOT QUALIFIED. Candidate-68 macOS and Windows results remain useful historical evidence, but they do not substitute for runs of this candidate.

## 3. Linux arm64 output and independent readback

The workflow wrote directly to the mounted FAT32 fixture. It created the expected outer bundle, inner Split directory, two segments, and existing sidecar manifest. The workflow then used a separate Python verifier to read the source and destination files, check each member and manifest, and reconstruct the ordered destination stream. It also ran `nscb resolve` against the output and checked for one receipt-qualified logical input.

| File or stream | Length | SHA-256 |
| --- | ---: | --- |
| Source and reconstructed stream | 4,294,967,296 | `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94` |
| Segment `00` | 4,294,901,760 | `7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d` |
| Segment `01` | 65,536 | `eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed` |
| Manifest | 526 | `17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3` |

The production result reports `split_created`, `source_backed_qualified`, `confirmed_committed`, and `confirmed_after_issue_attempt`. Its milestones are `planned`, `executing`, `provisional_output_visible`, `validated`, and `receipt_committed`; there is no atomic `Published` milestone. Archive-attribute status is `unqualified_platform`; external-consumer visibility and power-loss durability were not established.

The same native run exercised mount replacement. NSCB failed closed with `destination_changed`, issued no receipt, and reported provisional output. The retained-volume check recorded a journal, no manifest, and a 1,441,792-byte partial segment. These records are in the ARM64 artifact.

## 4. Windows x86_64 reuse and conflict checks

The current Windows executable was SHA-256 `cdb71b3292284d60f1c2bf760d6245958cf8ce55abfddd3200aee08fc1cccb53`. The run verified `DriveInfo.DriveFormat=FAT32`, volume serial `1ED8-A8D8`, and `IsAdministrator=False`.

The case-varied path to the existing candidate-68 bundle returned `already_up_to_date` with `existing_active_receipt`. Root, bundle, and trust-store snapshots matched before and after. The occupied case-alias path returned exit 4 and `destination_conflict`; the pre-existing sentinel hash, G: root snapshot, and trust-store snapshot were unchanged. The test varies letter case in a Windows path; it does not exercise 8.3 short-name aliases. It does not count as fresh production for candidate `05088066`.

The target machine's script policy blocked the first PowerShell launch. The test ran with process-scoped `-ExecutionPolicy Bypass`; no machine policy was changed and the account was not elevated. The raw report and both CLI results are in `native/windows/`.

## 5. Regression evidence

The direct FAT32 test suite passed 49 tests with 0 failures and 0 ignored tests. The candidate-bound test log and test-name list are in `regression-tests/`.

| Requirement | Regression evidence |
| --- | --- |
| Current issuer versus competing receipt | `competing_writers_with_same_predecessor_report_competitor_separately` races two destination parents against one trust store. The private journals distinguish `Issued` / `CurrentAttempt` from `StaleEvidence` / `CompetingWriter`. |
| Definite stale evidence and uncertain commit | `stale_evidence_rejection_is_definite_without_an_active_receipt` and `direct_receipt_uncertainty_retains_output_and_does_not_claim_qualification` keep rejection and uncertainty distinct. |
| Receipt revocation after lookup | `revocation_after_new_output_receipt_lookup_blocks_reuse_without_reissuing` and `revocation_after_already_up_to_date_lookup_prevents_completion` run a separate revoker after lookup and let revocation win before authoritative validation. `new_output_completion_keeps_active_receipt_ahead_of_concurrent_revocation` and `already_up_to_date_completion_keeps_active_receipt_ahead_of_concurrent_revocation` start a competing revoker at the lock-protected validation callback; completion wins the lock, then revocation takes effect after the callback releases it. Both completion cases reuse the existing active receipt and issue no replacement receipt. |
| Cancellation cutoff and prior receipt | The before-validation, before-admission, after-admission, and active-prior-receipt tests preserve the existing cancellation boundary and reuse semantics. |
| Recovery accounting | `production_execution_preserves_unfinished_and_untrusted_journal_artifacts` exercises a subsequent `execute` call for unfinished, malformed, unbound, and identity-mismatched journals. It checks failed state, no outcome or trust issuance, stable artifact identities and bytes, and retained roles. The unfinished case reports the known journal size; the other cases report aggregate retained size as unknown. Durable standalone history persistence was not separately tested. |
| Clean-parent skip | `transferred_bundle_skips_without_mutating_destination_namespace` confirms a verified transferred bundle can be skipped without adding an entry to the destination parent. |
| Archive and synchronization outcomes | `attribute_only_finalization_failures_continue_after_verified_sync`, `integrity_finalization_failure_blocks_receipt_issuance`, and `direct_injected_sync_errors_preserve_unqualified_output_without_issuing_receipts` cover attribute-only failures, integrity failure, and required-sync errors. |

The private direct FAT32 journal records predecessor revision and state, receipt admission, issue result, and confirmation. Public receipt schemas and compatibility-sensitive result fields were not changed by the correction commit.

## 6. Repository validation and coverage

`make all` completed with pinned Rust 1.98.1 on macOS arm64 for the code candidate before the two additional race tests. The retained log includes two 774-pass workspace suites, the package and integration suites, 53 content-policy tests, formatting, type checks, and Clippy. The direct FAT32 suite was rerun after the race-test change and passed 49 tests. GitHub CI run `46507226535` passed macOS `make all`, Linux and Windows semantic tests, Windows tests and Clippy, validation, and content policy. The separate macOS semantic job was canceled and returned no step records; its log endpoint returned 404. The run concluded failure. A complete final-head CI run remains required.

| Scope | Lines | Regions | Functions |
| --- | ---: | ---: | ---: |
| Workspace | 89.4039485% | 88.5121788% | 83.6334144% |
| `direct_fat32.rs` | 91.4516129% | 91.1630625% | 80.8108108% |

The direct FAT32 module exceeds 90% line and region coverage. Function coverage is 80.81%, and workspace line coverage is 89.40%; those measures remain below 90%. The coverage summary and run log are in `coverage/`.

## 7. Retention and naming

The three candidate-60 output bundles on macOS, Apex, and OBIGAMING were purged under the owner's earlier authorization. Each held 4,294,967,822 logical file bytes; the removed payloads totaled 12,884,903,466 logical bytes. Result records, hashes, journals, fixture metadata, independent readback scripts, and the corrected checksum ledger remain. Candidate-68 and candidate-787 fixture output trees were later purged under the owner's standing authorization; their evidence records remain, but the output trees do not. The ARM64 runner removed its disposable fixture after success, and its candidate-bound result artifact is retained here. The candidate-050880 Windows checks did not modify G:. No required evidence record was lost.

The maintained workflow and implementation-owned names use purpose-based terms such as `direct-fat32-arm64-qualification` and `integrity_finalization_failure_blocks_receipt_issuance`. They contain no Issue #14 identifier. Issue and candidate identifiers remain in task evidence paths and records, which are task records under the pinned naming supplement.

## 8. Remaining limits

Fresh direct production remains outstanding on macOS arm64, Windows x86_64, and Linux x86_64. The evidence has no native per-call synchronization trace or direct FAT32-specific capacity exhaustion, short-write, or destination readback-mismatch injection. Process loss, volume disconnection at each durable transition, and power-loss durability remain unqualified. Current candidate external-consumer visibility was not tested. Issue #47's physical-device and external-consumer obligations are unchanged.

See [`acceptance-reconciliation.md`](acceptance-reconciliation.md) for the PAC-D and TAC-D crosswalk, and [`reviews/`](reviews/) for independent review findings and dispositions.
