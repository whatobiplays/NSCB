# Issue 14 candidate 68be37f qualification record

## 1. Candidate identity

| Field | Value |
| --- | --- |
| Issue and PR | NSCB #14, PR #95 (open, draft) |
| Candidate commit | `68be37fe617052aee02aa2754abd296449a94613` |
| Candidate tree | `ff5836c4c09cf66ba1450ee03c4cf040b899a7df` |
| Candidate parent | `77976c153ebfc06f9b697436aec0840c728af6ad` |
| Implementation baseline | `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44` |
| Branch | `codex/issue-14-direct-fat32-publication` |
| Policy pin | Release `2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78` |

The code correction is candidate-bound to the commit above. The documentation commit that carries this record does not change the production code. PR #95 remains draft and Issue #14 remains open.

## 2. Native result

Three targets completed a fresh 4 GiB production split from this candidate: macOS ARM64, Windows x86_64 on OBIGAMING, and Linux ARM64 in GitHub Actions. Linux x86_64 built the candidate binary but did not complete a fresh production split. The four-target qualification gate remains incomplete.

| Target | Fixture and identity | Candidate result | Readback and archive status |
| --- | --- | --- | --- |
| macOS ARM64 | Disposable file-backed FAT32 disk image; `/dev/disk19s1`; UUID `EA89EC7F-F34B-3AF5-A65E-AAB3A456FA2F`; ordinary user `daniel`, UID 501 | `split_created`; source-backed qualification; receipt commit confirmed after the current issue attempt | Independent ordered-stream readback matched. Archive status: `external_finalization_required`. |
| Windows x86_64 | OBIGAMING `G:` FAT32; volume serial `1ED8-A8D8`; non-admin `OBIGAMING\nscb-test` | `split_created`; source-backed qualification; receipt commit confirmed after the current issue attempt | Independent ordered-stream readback matched. Archive status: `set`. Case-alias reuse returned `already_up_to_date` without changes; a case-colliding occupied path returned `destination_conflict` and retained its sentinel. |
| Linux ARM64 | Native `ubuntu-24.04-arm` runner; disposable file-backed FAT32 image; ordinary runner process | `split_created`; source-backed qualification; receipt commit confirmed after the current issue attempt | Workflow readback matched. Archive status: `unqualified_platform`. Run `46483032064`, job `142075148741`, artifact `15408402829`, SHA-256 `b9520f15f2df26afb294d9252826fd911782b9434f9bca10ee5c52b5ba30757e`. External-consumer visibility and power-loss durability were not established. |
| Linux x86_64 | Apex file-backed FAT32; `/dev/loop28`; UUID `6B82-500B`; existing bundle retained | No fresh C3 production split. The candidate build job passed, but available space was insufficient. | See [`native/linux-x86_64/apex-preflight.md`](native/linux-x86_64/apex-preflight.md). |

The macOS and Windows results reached confirmed receipt commit, so the production path reported no required-synchronization failure. The retained native records do not include a per-call synchronization trace; that conclusion is inferred from the completed production path. It does not establish power-loss durability. Windows `Get-Volume` through WMI denied access to the ordinary qualification account; filesystem identification used `DriveInfo` and the volume serial from `vol G:`. No elevation or permission change was used.

## 3. Shared source and output evidence

All three completed production runs used the same 4,294,967,296-byte source stream and produced the expected canonical members and manifest:

| File | Length | SHA-256 |
| --- | ---: | --- |
| Source stream | 4,294,967,296 | `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94` |
| Segment `00` | 4,294,901,760 | `7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d` |
| Segment `01` | 65,536 | `eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed` |
| Manifest | 526 | `17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3` |

The macOS and Windows readbacks streamed the ordered destination members independently and compared the reconstructed digest and length with the source. The ARM64 workflow recorded the same comparison. The macOS resolver also returned one logical input for the completed bundle.

Raw result records and trust evidence are under [`native/`](native/). The 4 GiB payloads are not copied into this repository. The macOS and Windows fixture outputs remain on their designated disposable volumes. The ARM64 runner removed its exact temporary fixture after success; its candidate-bound result artifact is retained here.

## 4. Regression and repository validation

The direct FAT32 unit suite passed 46 tests with 0 failures and 0 ignored tests. Its log and test-name list are in [`regression-tests/`](regression-tests/). The regressions include receipt-attribution races, receipt revocation after lookup, cancellation before validation and after receipt admission, production-path recovery accounting, clean-parent skip, manifest-last sequencing, archive-attribute handling, and synchronization failures. This candidate did not yet have a direct integrity-finalizer failure regression; the correction candidate adds one.

The pinned Rust 1.98.1 coverage run measured 89.39165% line coverage, 88.5048% region coverage, and 83.6119% function coverage across the selected workspace targets. The direct FAT32 module measured 91.23758% line coverage, 91.00660% region coverage, and 80.43478% function coverage. Its summary, run log, and profile manifest are in [`coverage/`](coverage/). The workspace-wide line metric is below 90%; the direct FAT32 module exceeds 90% for lines and regions. Raw profile files remain in the ignored local `target/` tree; they were not deleted.

The first coverage attempt used mismatched Rust tooling and did not produce a valid merged report. The pinned-toolchain rerun completed successfully. A stalled-stderr timing test exceeded its deadline in the first instrumented run; an isolated uninstrumented run passed in 5.75 seconds. The corrected coverage run filtered that timing test and passed the remaining suite.

## 5. Retention and naming

The candidate 60d4dbc output bundles on macOS, Apex, and OBIGAMING were removed under the owner's prior authorization after their exact file sets and hashes were checked. Each removed bundle accounted for 4,294,967,822 logical file bytes: the 4 GiB split stream plus its 526-byte manifest. The payload files were removed; the result records, hashes, journals, fixture metadata, and independent readback scripts were retained. The historical checksum ledger verifies every retained record. No required record or verification script was lost. The corrected historical record and checksum ledger are in [`../candidate-60d4dbc/`](../candidate-60d4dbc/).

The maintained production workflow and implementation-owned identifiers use task-neutral names. Issue and candidate identifiers remain in qualification evidence paths and records, which are established task records. The independent review findings and dispositions are recorded in [`reviews/totodile-independent-review.md`](reviews/totodile-independent-review.md).

## 6. Remaining limits

The Linux x86_64 fresh-publication result is missing. PAC-D1 through PAC-D8 remain partial, PAC-D9 APFS and legacy behavior is not demonstrated by retained candidate-bound records, and TAC-D9's four-target gate is not qualified. See [`acceptance-reconciliation.md`](acceptance-reconciliation.md). Capacity exhaustion, short writes, readback mismatch, process loss or volume disconnection at each transition, and power-loss durability were not qualified on native targets. Issue #47's physical-device and external-consumer obligations remain unchanged.
