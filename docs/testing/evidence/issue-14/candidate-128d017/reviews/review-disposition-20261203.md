# Cumulative review disposition — 2026-12-03

## Candidate and review identity

- Production behavior candidate: `128d01781cdcf7fe77f9b9114306fd3c049169a3`.
- Approved baseline: `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44`.
- Policy: `2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78`.
- Full independent review: Harvey the 2nd, thread `01a23804-bdb0-7d23-bf57-076dc8ffe7b4`.
- Reviewed tree: `61d3f580e6b7a1e458082d95574e0399731fae5f`; staged diff SHA-256 `a568dbee1b25925b51a52bf204621bd567f98477f659c98974207ac0a082070d` (121,496 bytes).
- History-label follow-up tree: `24d93d8c92133c9c8c4348e9f0fc25cd4a77e535`; staged diff SHA-256 `38b85c0ea1c5b11b79e05030ac0c99009ce1d095cb43406879b58a09e9018438` (121,552 bytes).
- Source-only diff SHA-256: `6f335778003fd402e775820384932f22458b3b379f09478fe9f8018f40cdf80f`. The changes are test-gated process-loss checkpoints and regressions.

## Independent findings and dispositions

The reviewer confirmed the current matrix has eight PAC-D PASS rows and nine TAC-D PASS rows. PAC-D6 and TAC-D5 remain UNVERIFIED for live volume disconnection during a transaction followed by production recovery. The reviewer verified the Windows identity and copy records, the candidate archive manifest, its prior entries, the Linux copy-verification data, and the twelve restored macOS fixture metadata files. It also confirmed the Mac wrapper's unknown child exit code and the Linux x86_64 build provenance limit remain disclosed.

The reviewer found one history clarity issue: the initial acceptance review lacked a date heading although it contained older dispositions. The record now labels that block **Initial review — 2026-12-02 (historical)** and keeps the current status above it. Harvey reviewed the correction tree and confirmed the history is clearly separated.

The review found no broken local links in 21 Markdown files, no binary or raw payload staged, and no production-path change in the source diff. It ran no tests.

## Local Cubic review

The final `cubic review` examined staged tree `07e57019d865d61171e46d559c39363d452de97c`, diff SHA-256 `58cbc8afb1f8b092f49077977f33d031f926201da87239d8d6ab0e424dc7e105` (125,894 bytes). It reported one P2 concern at `src/split_operation/direct_fat32.rs:8454`: process-loss checkpoint names are repeated as strings in the hook calls and recovery expectations. The source-only diff is `6f335778003fd402e775820384932f22458b3b379f09478fe9f8018f40cdf80f`.

**Disposition: disputed; no source correction.** The checkpoint crosses a subprocess boundary through an environment variable, so the child and parent compare a string. The parent waits for the exact marker bytes and fails if the child exits or never reaches the requested checkpoint. If the hook name and requested name differ, the regression fails; a matching rename still triggers at the call site where the hook appears. An enum would not verify that a hook is placed at the correct transition or prevent a checkpoint from being omitted from the test table, and it would still need a string conversion for the process boundary. The test-only implementation remains unchanged.

## Archive and retained copies

The external archive manifest SHA-256 is `3db630865b59897e54b860d6bbd034d1be5aaf7a36a428b9eb2069db0b03aa1a`; it indexes 31,430 files totaling 49,969,180,989 bytes. The refresh added workflow 47022091694 metadata, three API-digest-matched artifact ZIPs, extracted file hashes, and a compact verification record. The preceding manifest is preserved under `manifest-history/2026-12-03/`. Forty-six worktree copies that matched archived raw captures byte for byte were removed from the staged tree after their archived sizes and hashes were verified. The archived copies remain indexed.

## Final-head evidence review — 2026-12-03

Harvey the 2nd (thread `01a23804-bdb0-7d23-bf57-076dc8ffe7b4`) independently compared the final-head Linux ARM64 report and acceptance rows with workflow 47022091694/job 143966068639 and the retained artifact. The 4 GiB source identity, exact outer and inner inventories, segment sizes and digests, manifest digest, workflow result, and artifact size/digest matched.

The review identified two documentation inaccuracies: the report described receipt state as attribution, and TAC-D3 cited only the earlier ARM64 workflow. Both are corrected. The receipt attribution is `confirmed_after_issue_attempt`; the separate receipt state is `confirmed_committed`. TAC-D3 now includes the final-head run. These corrections do not change production behavior or qualification outcomes. PAC-D6 and TAC-D5 remain the only UNVERIFIED rows because no live volume disconnection followed by production recovery has been performed.

## Current acceptance limit

The staged records retain the full four-target 4 GiB production and independent readback results. Windows FAT12, FAT16, exFAT, and NTFS native rejection is complete. The only outstanding Slice D criteria are PAC-D6 and TAC-D5, pending a safe live disconnection of a disposable volume followed by production recovery. Issue #47's physical-device and external-consumer obligations are unchanged.
