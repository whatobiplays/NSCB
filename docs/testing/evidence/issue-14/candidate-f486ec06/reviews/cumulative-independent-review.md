# Cumulative independent review record

## Review scope and identity

| Property | Value |
| --- | --- |
| Repository | `whatobiplays/NSCB` |
| Baseline | `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44` |
| Production implementation | F486, `f486ec06e1380d7ff135932ff05f788aac0ccf18` |
| Correction delta reviewed | `9231eb110ff59c2aa26527be9c9feb6df495f597`, tree `1836167b13c6d125f7301f45fc440f636c6f79c0` |
| Branch | `codex/issue-14-direct-fat32-publication` |
| Policy pin | `2026.11.27`, `a536fa90a473c346ac5df8b12125a6d2e877ee78` |

| Reviewer | Revision and scope | Review record |
| --- | --- | --- |
| Eevee | F486 implementation and then-current staged and unstaged correction changes | This review's recovery and ARM64 findings are summarized below. |
| Bulbasaur (tool nickname Kant) | F486 correction delta, 164 staged paths, qualification evidence, and naming | [`bulbasaur-correction-delta-review.md`](bulbasaur-correction-delta-review.md) |
| Squirtle (tool nickname Boole) | Commit 9231 test watchdog, coverage records, and source delta | [`squirtle-correction-delta-review.md`](squirtle-correction-delta-review.md) |

All reviews were read-only. No reviewer ran tests, changed files, or requested GitHub or Cubic review.

## Findings and dispositions

### 1. Recovery accounting and trust preservation

**Finding, P2:** The earlier production-executor regression checked failure state and artifact accounting with an empty trust store. It did not prove an existing receipt stayed unchanged or cover durable CLI history after restart.

**Disposition:** `production_execution_preserves_unfinished_and_untrusted_journal_artifacts` now seeds an active receipt through a separate production execution. It exercises unfinished, malformed, unbound, and identity-mismatched journals with partial output, verifies retained identities and bytes, checks the prior receipt is unchanged, and reports unknown aggregate bytes when child enumeration is incomplete. Durable history after process restart remains untested.

### 2. ARM64 independent readback

**Finding, P1 acceptance gap:** The earlier ARM64 artifact had no standalone readback report.

**Disposition:** Workflow run `46635908226`, job `142602215504`, completed for correction candidate 9231. Its ordinary-user production run and separate `independent-readback.json` report passed. The report matches the 4 GiB source, ordered stream, both segments, and manifest. The report and ZIP are retained under `native/rerun-9231eb110ff59c2/linux-arm64/`.

### 3. Windows alias evidence

**Finding:** The case-alias and collision results belonged to historical candidate `60d4dbc`, not F486.

**Disposition:** The F486 matrix counts only the fresh-parent Windows Skip run. Native alias reuse, collision, 8.3 alias where applicable, and competing-writer qualification remain open across the four targets.

### 4. Receipt, archive, and synchronization behavior

The reviewers found no confirmed production defect in receipt attribution, active-receipt revalidation, typed archive failures, required synchronization, or Skip namespace safety. Host regressions cover the requested races and failures. Native per-call synchronization tracing, power-loss durability, and interruption at each durable boundary remain open.

### 5. Subprocess watchdog and coverage checksum

**Findings, P3:** The subprocess timer starts after spawn, while the five-second production deadline starts after operation completion. The test watchdog is a liveness bound, not a measurement of that deadline. The uncompressed coverage checksum sidecar named a compressed file while containing the digest of the decompressed JSON.

**Disposition:** The test comment now describes the timer as an outer liveness bound. The bound is fifteen seconds to tolerate runner scheduling under coverage load; the exact five-second production budget remains covered by its existing unit assertion. The invalid uncompressed sidecar was removed because the JSON is not retained. The compressed report and its valid checksum remain in `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-f486ec06/`; the repository summary keeps both hashes and sizes. The report stays outside the repository because its 4.4 MiB size would exceed the content-policy scan budget.

### 6. Coverage provenance

The Rust 1.98.1 and LLVM 22.1.8 result is bound to candidate 9231 and its tree in the summary and manifest. The raw compressed run log does not independently print both tool versions, so the pin is metadata-backed. A refreshed candidate-bound report will retain the executable paths and version output. The coverage percentages are measurements; they are not a threshold pass.

## Current review status

The earlier P1 and P2 findings have recorded corrections. The Windows native alias and writer matrix, durable history after restart, full interruption and cancellation matrix, external-consumer visibility, and power-loss behavior remain unqualified. A fresh cumulative review of the next correction candidate and its maintained records is still required. No GitHub review was requested.
