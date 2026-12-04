# Issue #14 Slice D: candidate 128d017

## 1. Candidate and policy

- Production behavior candidate: `128d01781cdcf7fe77f9b9114306fd3c049169a3`.
- Approved baseline: `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44`.
- Branch: `codex/issue-14-direct-fat32-publication`.
- Policy release: `2026.11.27`.
- Policy revision: `a536fa90a473c346ac5df8b12125a6d2e877ee78`.
- Pull request: [#95](https://github.com/whatobiplays/NSCB/pull/95).
- Issue: [#14](https://github.com/whatobiplays/NSCB/issues/14).

The current source-only correction diff is `6f335778003fd402e775820384932f22458b3b379f09478fe9f8018f40cdf80f`. It adds test-only process-loss checkpoints and regressions. Independent review found no production publication-path changes. An earlier candidate delta added the archive-status result field; test-controlled failures verify that status through human CLI, JSON, JSONL, and standalone history. Final-head qualification used evidence/test commit `4d378302ac0ed7a4e0eae0fa5cfeb2b50ec689c4`; its production behavior remains candidate `128d01781cdcf7fe77f9b9114306fd3c049169a3`.

## 2. Evidence locations

Compact reports, the acceptance reconciliation, local validation, and independent review records are stored in this directory. The [cumulative review](reviews/review-disposition-20261203.md) records findings and dispositions. The [archive-status report](native/macos/archive-reporting.md) records reporting-path tests and history after a child-process restart. The [fresh Mac production report](native/macos/production-final-6f335.md), [fresh Windows report](native/windows-x86_64/production-fresh-20261202.md), [fresh Apex report](native/linux-x86_64/production-fresh-canonical-20261202.md), and [final-head ARM64 report](native/linux-arm64/production-final-head-47022091694.md) record 4 GiB results and independent readback. The [Mac filesystem rejection report](native/macos/identification-negative-20261202.md) and [Windows filesystem rejection report](native/windows-x86_64/identification-negative-20261202.md) separate native mount acceptance from NSCB's capability rejection. Linux records cover native negatives, ambiguous geometry, missing mount-ID capability, mount replacement, and alias, sentinel, writer, retry, and conflict behavior. Windows coordination is summarized in [its native report](native/windows-x86_64/coordination.md).

Large raw outputs, source fixtures, journals, receipt stores, native images, and captured logs remain outside the worktree at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/`. The current `evidence-manifest.json` lists 31,430 files totaling 49,969,180,989 bytes. Each entry records its relative path, size, SHA-256, and candidate provenance. The manifest SHA-256 is `3db630865b59897e54b860d6bbd034d1be5aaf7a36a428b9eb2069db0b03aa1a`, recorded in `evidence-manifest.sha256.txt`.

The refresh verified and preserved all 31,388 entries in the preceding manifest. It added the final-head workflow 47022091694 metadata, all three API-digest-matched artifact ZIPs, extracted file inventories and hashes, a compact verification record, and a dated snapshot of the preceding manifest. The earlier refresh added 36 Windows identity-capture files and retained the prior manifest snapshot. All 33 identity-bound Windows run files and the earlier 21-file capture match their Windows originals by size and SHA-256. Twelve `.fseventsd` files below unmounted macOS fixture paths were recovered byte-for-byte from their archived DMGs, attached read-only and detached normally. Their original sizes and hashes are recorded in `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/manifest-history/2026-12-03/fseventsd-restoration.json`. The historical manifest snapshots are retained under `manifest-history/`.

## 3. Current disposition

The [acceptance matrix](acceptance-reconciliation.md) records eight PAC-D PASS rows and one UNVERIFIED row, plus nine TAC-D PASS rows and one UNVERIFIED row. PAC-D6 and TAC-D5 remain UNVERIFIED because a disposable volume has not been disconnected during a live transaction. Windows FAT12, FAT16, exFAT, and NTFS rejection cases are complete. Four-target 4 GiB production and independent exact-inventory readback are complete, including the fresh canonical Apex run, fresh Windows run, and final-head Linux ARM64 run 47022091694.

The 512 MiB Linux disconnect fixture at `/dev/loop37` remains mounted and unchanged. No forced or lazy unmount was used. Simulated I/O failures, child-process termination, and mount-path replacement do not establish actual volume unavailability. Issue #47's physical-device and external-consumer obligations remain separate and unchanged.

## 4. Prior fixture cleanup

The owner authorized removal of earlier 4 GiB output trees on Mac, Apex, and OBIGAMING to recover fixture space. Those on-device outputs were removed before the fresh runs. The deleted filenames and total bytes cannot be reconstructed because no path-and-size deletion manifest was captured. No archived qualification evidence was deleted during this continuation. The remaining candidate bundles, journals, trust stores, sources, and readback reports are archived under the external candidate root.
