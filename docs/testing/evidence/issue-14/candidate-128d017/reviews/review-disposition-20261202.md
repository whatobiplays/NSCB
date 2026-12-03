# Historical review record — 2026-12-02 correction

This record preserves the findings and open items from that review date. The [current acceptance matrix](../acceptance-reconciliation.md) supersedes earlier dispositions where newer evidence is available. The [cumulative review](review-disposition-20261203.md) records the final review and its dispositions.

## 1. Reviewed source identity

The review base is `128d01781cdcf7fe77f9b9114306fd3c049169a3`. The current source-only diff has SHA-256 `6f335778003fd402e775820384932f22458b3b379f09478fe9f8018f40cdf80f`.

## 2. Independent source review

The [checkpoint correction review](checkpoint-correction-review.md) inspected that exact diff. It found the receipt-store checkpoint after serialized receipt confirmation, verified that the duplicate process-loss helper was removed, and confirmed that test hooks and checkpoints are excluded from release compilation. It found no production behavior change. The parent process waits for exact checkpoint bytes before killing and reaping the child. The reviewer did not run tests; the final source-diff test runs are recorded in [local validation](../validation/local-validation.md).

## 3. Local review

`cubic review` inspected the staged and unstaged source and evidence changes after the correction. It completed with “no issues found.” Its output is retained at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/validation/cubic-review-final-20261202.txt` (SHA-256 `a3e5f0ef9894d44623228a463f7d37756c2ddc8777f966a8f5af5cb9de3fbe35`).

## 4. Acceptance evidence update

At that review point, the earlier [acceptance review](current-acceptance-review.md) had correctly recorded that the Linux negative images were not mounted. The owner later mounted the file-backed FAT12, FAT16, exFAT, and ext4 images read-only. NSCB rejected each with `unsupported_capability`, exit 3, and unchanged destination inventory. The updated result and source provenance are in [the Linux filesystem report](../native/linux-x86_64/identification/native-negative-filesystems.md). Subsequent macOS and Windows negative-identification results are recorded in their native reports and in the current acceptance matrix.

At that point, the candidate-wide archive manifest and Linux copy-verification record were missing. The copy record was later retained, and the 2026-12-03 archive refresh is described in the [candidate README](../README.md). Final-head workflow identities will be added to the PR description after the refreshed checks finish.

The fresh macOS arm64 4 GiB run is recorded in [its native report](../native/macos/production-final-6f335.md). Its result JSON reports successful source-backed publication and a confirmed current-attempt receipt, and independent readback verifies the exact inventories. The shell wrapper did not capture the child exit code; the report keeps that limitation explicit. At the time of this review, the matrix still awaited Windows production and the fresh Apex fixture run. Later evidence for those targets appears in the current acceptance matrix.
