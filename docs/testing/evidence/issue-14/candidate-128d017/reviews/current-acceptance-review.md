# Current acceptance review history

The dated review notes below record what was known at each review point. The current acceptance state is in the [candidate reconciliation](../acceptance-reconciliation.md); later evidence supersedes earlier UNVERIFIED dispositions.

## Current status — 2026-12-03

Eight PAC-D rows and nine TAC-D rows now PASS. PAC-D6 and TAC-D5 remain UNVERIFIED because no disposable volume has been disconnected during a live transaction and recovered through the production path. Windows FAT12, FAT16, exFAT, and NTFS cases now include ordinary-user native volume identity and geometry, candidate-bound NSCB rejection, unchanged inventories, and archived per-file copy verification. See the [Windows identification report](../native/windows-x86_64/identification-negative-20261202.md), the [cumulative review](review-disposition-20261203.md), and the current rows in the reconciliation.

The archived Windows capture and recovery of the twelve macOS fixture metadata files are indexed by the current external candidate manifest. Issue #47's physical-device and external-consumer obligations remain outside this Slice D result.

## Initial review — 2026-12-02 (historical)

Independent reviewer: Harvey the 2nd (thread 01a23804-bdb0-7d23-bf57-076dc8ffe7b4).

### Review identity

Reviewed the Issue #14 worktree with HEAD `128d01781cdcf7fe77f9b9114306fd3c049169a3`, tree `af0e4b9e1b23229d09a5384456053952c5259fcc`. The source-only diff fingerprint is `fdd77db19d28caab4089df727a1a4dff9b90c78f64129ec1b38062c6bdf6bee6`, as recorded in [local validation](../validation/local-validation.md). The acceptance documents and evidence are uncommitted. This review inspected existing records; it ran no tests and made no device or external review requests.

### Dispositions

The PAC/TAC table in [the reconciliation](../acceptance-reconciliation.md) is accurate for the stated evidence. PAC-D1, D3, D4, D6, and D7 remain UNVERIFIED; PAC-D2, D5, D8, and D9 are PASS. TAC-D1, D5, and D9 remain UNVERIFIED; TAC-D2, D3, D4, D6, D7, D8, and D10 are PASS. The README's count of seven passing TAC rows matches the table.

#### Linux identification

The candidate-bound loop36 run rejected ambiguous FAT geometry with `unsupported_capability`, exit 3, and empty destination inventories ([report](../native/linux-x86_64/identification/ambiguous-geometry.md), external `identification/ambiguous-geometry-20261202/result.json` and `inventory-before.txt` / `inventory-after.txt`). The missing `STATX_MNT_ID_UNIQUE` run used an `LD_PRELOAD` response shim on loop37; its copied artifacts match the listed source hashes ([report](../native/linux-x86_64/identification/missing-statx-mnt-id/README.md), [copy verification](../native/linux-x86_64/identification/copy-verification.json)). This establishes the injected missing-bit path, not behavior on a kernel that lacks the capability natively.

Linux FAT12, FAT16, exFAT, and ext4 images remain unmounted. No OS mount rejection or NSCB result exists for them. TAC-D1 and PAC-D7 therefore remain UNVERIFIED ([reconciliation lines 15 and 23](../acceptance-reconciliation.md)).

#### Linux coordination and disconnection

The loop35 coordination run used candidate 128d017 and binary SHA-256 `1044be169b806e6c142799063c2408d41dd350973f6986c5d1958abcccaa8c03` ([coordination report](../native/linux-x86_64/coordination.md)). The race records show one `split_created` and one `destination_busy`; retry returned `already_up_to_date` (the archived `writer-1.json`, `writer-2.json`, and `race-retry-result.json` records in `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/native/linux-x86_64/coordination/coordination-20261202/`). This supports the Linux reservation portion of PAC-D5/TAC-D2. It does not claim that both writers succeed. Mac coordination evidence remains historical.

The loop37 preflight and read-only mount recheck identify the fixture as mounted and unchanged; no active disconnection was performed ([latest mount status](../native/linux-x86_64/identification/disconnection-fixture.md)). TAC-D5 and PAC-D6 remain UNVERIFIED.

#### Native 4 GiB qualification

The exact-candidate 4 GiB production/readback records are for Linux x86_64 and Linux ARM64. The Mac run is from `6b38ed5b9d668364f397a3a97b636484eaa565a7`; the Windows run is from `72fefd4fa93031da5bbf0a599b169dbf479ecd72`. Their independent readbacks remain useful as historical byte-level evidence. The canonical rule says earlier binaries do not qualify candidate 128d017 ([qualification policy](../../../../canonical-fat32-split-qualification.md#recorded-direct-production-results)). No exact-candidate Mac or Windows 4 GiB run is recorded, so PAC-D1/D3/D4 and TAC-D9 remain UNVERIFIED for those targets.

### Remaining evidence gap

The external candidate-wide `evidence-manifest.json` is pending ([README](../README.md)). The coordination report says the archived 67-file copy was hash-checked, but no per-file copy manifest is retained with that directory. This limits independent audit of the archive-copy claim.

### Source disposition

No concrete production defect was found in the reviewed source-only diff. The new checkpoints are test-gated; the release trust-write path retains its existing behavior ([direct FAT32 test hook](../../../../../../src/split_operation/direct_fat32.rs#L2681), [trust-store write path](../../../../../../src/split_trust.rs#L1267)).

## Addendum — 2026-12-02 mounted Linux negative probes

Reviewed identity: HEAD `128d01781cdcf7fe77f9b9114306fd3c049169a3`, tree `af0e4b9e1b23229d09a5384456053952c5259fcc`, current source-only diff `6f335778003fd402e775820384932f22458b3b379f09478fe9f8018f40cdf80f`.

The external log `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/native/linux-x86_64/identification/native-negative-probe-20261202.txt` hashes to `ae0312d6970fa2a732e3638521ab563adbdfeb1639289e6fe6ec397642b4dd85`, matching the report. The archived executable hashes to `1044be169b806e6c142799063c2408d41dd350973f6986c5d1958abcccaa8c03`. The log binds it to base `128d01781cdcf7fe77f9b9114306fd3c049169a3` and build-time source diff `fdd77db19d28caab4089df727a1a4dff9b90c78f64129ec1b38062c6bdf6bee6`, not current diff `6f335…`. The Linux report discloses that distinction and does not claim a final-diff rebuild. Review of current diff `6f335…` found no change to Linux filesystem identification or release trust-write behavior, so the probe remains relevant to that unchanged path, but it is not evidence from a binary rebuilt from `6f335…`. The four read-only mounts, kernel acceptance, `unsupported_capability` results (exit 3), and unchanged inventories match the log.

The corrected PAC-D7 row at `acceptance-reconciliation.md:15` accurately records Linux rejection coverage and retains UNVERIFIED because exact-candidate macOS and Windows negative-identification evidence is absent. TAC-D1 at line 23 and the scope-open summary at line 51 also correctly retain UNVERIFIED; exact-candidate Mac/Windows 4 GiB runs remain missing for TAC-D9. The README summary at line 25 is consistent. This supersedes the earlier unmounted-image statement in this review.

One linked statement remains stale: `native/linux-x86_64/identification/ambiguous-geometry.md:9` still says the four images are unmounted and their probes are pending. No other file was changed for this addendum. No tests were run.

Disposition (2026-12-02): Resolved — `ambiguous-geometry.md:9` now links the mounted-image rejection report, consistent with that report and the PAC-D7/TAC-D1 UNVERIFIED rows and scope-open summary.

## Addendum — 2026-12-02 macOS arm64 production run

Reviewed identity: HEAD `128d01781cdcf7fe77f9b9114306fd3c049169a3`, tree `af0e4b9e1b23229d09a5384456053952c5259fcc`, source-only diff `6f335778003fd402e775820384932f22458b3b379f09478fe9f8018f40cdf80f`.

The external `production-summary.json` SHA-256 `a8a479aa3454f6f1ebc46b8136de3c12ce5b426e0545d23be4ac0ba34b484520`, `independent-readback.json` SHA-256 `c58f375d40db73da64d994a116c68cbae3efdd5f7fc58757e292a71e263ca8f1`, and result/journal hashes match the report. The release executable hash also matches. The summary and result record `split_created`, `source_backed_qualified`, `confirmed_committed`, `confirmed_after_issue_attempt`, and `external_finalization_required`. Readback reports `matches=true`, source/reconstructed SHA-256 `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`, matching segment and manifest hashes, and exact outer/inner inventories.

The wrapper note records zsh's read-only `status` assignment failure after NSCB returned. `cli_exit_code` is null and wrapper exit is 1; the NSCB child exit code remains unknown. The report preserves this limitation and does not claim command-level exit success.

The matrix correctly counts Mac production/readback: PAC-D1, PAC-D3, and PAC-D4 remain UNVERIFIED pending Windows; TAC-D3 and TAC-D4 include the Mac run; TAC-D9 remains UNVERIFIED pending current-source Windows production and the fresh Apex fixture run. TAC-D1/PAC-D7 remain UNVERIFIED for missing exact-candidate Mac/Windows negative-identification cases. README lines 17 and 25 and review-disposition line 21 reflect the new Mac result and wrapper limitation; no stale statement was found in those files.
