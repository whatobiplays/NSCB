# Cumulative independent review record

## Review identity

| Property | Value |
| --- | --- |
| Reviewer | Eevee, delegated read-only reviewer |
| Reviewed baseline | 2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44 |
| Reviewed HEAD | f486ec06e1380d7ff135932ff05f788aac0ccf18 |
| Branch | codex/issue-14-direct-fat32-publication |
| Review scope | Cumulative implementation and then-current staged and unstaged correction delta |
| Review execution | Read-only; no tests run and no files changed by reviewer |

At review time, the new Skip regression and qualification evidence were staged. The ARM64 report-generation workflow change was unstaged. The follow-up review must cover the later recovery-test change, workflow delta, and final candidate records.

## Findings and dispositions

### 1. Recovery accounting and trust preservation

**Finding, P2:** the production executor test checked JobState::Failed, retained artifacts, and known or unknown storage accounting. It used an empty trust store, so it did not prove that an existing active receipt remains unchanged. It also did not exercise durable CLI history persistence.

**Disposition:** the regression now seeds a valid active receipt through a separate successful production execution. It then runs each unfinished, malformed, unbound, and identity-mismatched journal case through production execution and compares the active receipt value before and after. The focused test passed on Rust 1.98.1. It asserts JobState::Failed and no operation outcome. Persistent standalone history across process restart remains untested and is reported as a limitation.

Source locations: src/split_operation/direct_fat32.rs, test production_execution_preserves_unfinished_and_untrusted_journal_artifacts, around lines 7586 through 7730.

### 2. ARM64 independent readback record

**Finding, P1 acceptance gap:** the ARM64 workflow independently read and compared source bytes, ordered segments, and manifest, but the retained artifact had no separate readback JSON report.

**Disposition:** the workflow now emits independent-readback.json with candidate identity, source and reconstructed lengths and hashes, per-segment results, manifest results, method, and an explicit matches field. The workflow syntax checks passed. A fresh native ARM64 run and durable artifact copy are still required before the finding is closed.

Source location: .github/workflows/direct-fat32-arm64-qualification.yml, Linux ARM64 production job. Existing run 46591116909 remains historical evidence and does not close this finding.

### 3. Windows alias evidence attribution

The review described Windows case-alias reuse and collision checks as current-candidate evidence. A path and content audit found those results under candidate-60d4dbc, not candidate-f486ec06. F486 has the 4 GiB production run and a separate small clean-parent Skip check; it has no native alias-reuse or collision run. The acceptance matrix now excludes the historical alias results from F486 and leaves the native alias matrix open.

### 4. Other reviewed areas

The reviewer found no confirmed implementation defect in receipt attribution, serialized active-receipt revalidation, typed archive and synchronization handling, or Skip namespace safety. The receipt race, revocation, sync, archive, and Skip regression references appear in acceptance-reconciliation.md. Full PAC-D/TAC-D acceptance remains open.

## Follow-up review

Eevee was asked to review the recovery receipt-preservation change, ARM64 report generation, and corrected evidence claims. The follow-up disposition will be appended after that review returns. No GitHub review was requested.
