# Independent review of candidate 68be37f

## Review identity

| Field | Value |
| --- | --- |
| Reviewer | Totodile, independent read-only review agent |
| Reviewed code commit | `68be37fe617052aee02aa2754abd296449a94613` |
| Reviewed acceptance records | Candidate README and PAC-D/TAC-D reconciliation in this directory |
| Review actions | No files changed, no tests run, no GitHub calls |

## Findings and dispositions

1. **P1 — APFS and legacy acceptance was marked Pass without candidate-bound evidence.** The README did not contain a `make all` log or a completed final-head CI record mapped to APFS, trust/receipt, legacy layout, and compatibility requirements. The candidate 68be37f PAC-D9 and TAC-D10 dispositions are now marked not demonstrated. The correction candidate carries a durable validation log and its own final-head CI result.

2. **P2 — Integrity finalization lacked a direct no-receipt regression.** The attribute-only test covered verified manifest consistency, but no direct FAT32 regression injected `InvalidSplitSet` and checked that qualification stopped. The correction candidate adds `integrity_finalization_failure_blocks_receipt_issuance`. It asserts `ValidationFailed`, no outcome or receipt, `CompleteUnreceipted`, and a retained journal recording `InvalidSplitSet`.

3. **P2 — Native synchronization was inferred from receipt completion.** The native records do not contain per-call synchronization traces. The README and acceptance reconciliation now label the conclusion as an implementation-path inference and keep TAC-D5 partial. The sync-error regression still verifies that injected required-sync failures preserve output and issue no receipt.

4. **P2 — Active prior-receipt acceptance tests were omitted from TAC-D6 evidence.** The reconciliation now cites `direct_publication_reuses_an_active_receipt_only_after_exact_manifest_installation` and `active_prior_receipt_reuse_keeps_cancellation_open_until_completion`.

5. **P2 — ARM64 workflow provenance was incomplete.** The candidate record now includes run `46483032064`, production job `142075148741`, artifact `15408402829`, and artifact digest `b9520f15f2df26afb294d9252826fd911782b9434f9bca10ee5c52b5ba30757e`. The downloaded artifact and extracted records are retained in this directory.

## Other reviewed criteria

The review found matching test or native evidence for receipt attribution and revocation, production-path journal recovery, clean-parent skip, and independent ordered-stream readback. The x86_64 native result remains missing; the four-target gate remains not qualified. Issue #47 physical-device and external-consumer obligations remain separate.
