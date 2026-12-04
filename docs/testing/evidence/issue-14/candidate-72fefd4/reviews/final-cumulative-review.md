# Issue #14 Slice D cumulative review

## 1. Review identity

| Item | Identity |
| --- | --- |
| Reviewer | Pikachu, read-only cumulative reviewer |
| Repository | `/Users/daniel/.codex/worktrees/issue-14-direct-fat32-publication/NSCB` |
| Approved baseline | `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44` |
| F486 production candidate | `f486ec06e1380d7ff135932ff05f788aac0ccf18`, tree `ab57139c9f15838bfbd319f0ec53a6ae805b94cb` |
| Reviewed HEAD | `72fefd4fa93031da5bbf0a599b169dbf479ecd72` |
| HEAD tree | `7c9ee8017032a3d4ba1fcf62718c56fb7d89078a` |
| F486-to-72 tracked diff | SHA-256 `934e5dd9d3c693d9315726001650b9cde7c182bfaccd652b6893f4927c471a3c`; matches the retained Mimikyu digest using plain `git diff F486..72fefd4` serialization |
| Current tracked working diff | SHA-256 `170bcc481469eee15baa586100ecdac48de995b44af2316bc1d9bc2e8e8b87d8` from `git diff --binary HEAD`; 116 insertions in `src/cli.rs` and `docs/testing/canonical-fat32-split-qualification.md` |
| Current `src/cli.rs` diff | SHA-256 `3c5fa77758060b0f58e1921c8bf8e1e7ecde475e74f8a136ffd502e4c36cb816`; matches the candidate README's test-only source-diff digest |
| Actions | Source and evidence review only. No tests, builds, GitHub writes, or merge actions. |

The working tree already contained unrelated untracked coverage profiles and candidate evidence. They are outside the tracked diff identity above. No changes were made to them.

## 2. Review chain findings and dispositions

### 2.1 Baseline through F486

The retained cumulative review record, `candidate-f486ec06/reviews/cumulative-independent-review.md`, binds the approved baseline to F486 production and records later evidence and correction reviews. The baseline is an ancestor of F486, and the F486 tree matches the review record.

The earlier reviews found no confirmed production behavior defect. Their evidence findings were handled in later records: ARM64 status and watchdog attribution were corrected, the CI content-policy failure paths were retained, and the coverage refresh was completed. Umbreon's Skip-with-existing-lock-namespace and combined archive-failure-plus-sync-failure test gaps are covered by the candidate 72 deterministic test records.

The qualification limits remain real. Native negative or ambiguous filesystem identification, aliases and competing writers, interruption and disconnection boundaries, physical power-loss durability, and external-consumer visibility are not established by the positive production runs. The policy release-to-commit association also remained unconfirmed in the F486 review record.

### 2.2 F486 through 72fefd4

Mimikyu's source-delta record is correctly bound to F486 and 72fefd4; its recorded digest matches the plain tracked diff. Within its stated receipt-attribution, recovery, Skip, synchronization, and archive-status scope, it found no production correctness defect.

It identified one P2 evidence gap: `attribute_read_failed` had not been followed end-to-end through human CLI, JSON, JSONL, and restarted history. The current acceptance record still marks that exact path UNVERIFIED. The new native CLI tests exercise `external_finalization_required` only, so this is the right disposition.

The review chain does not demonstrate review of every change in this range. F486-to-72 adds the Python and PowerShell readback verifiers and their tests, and changes the ARM64 qualification workflow and Makefile. The Mimikyu record names publication surfaces but provides no file or hunk coverage for those verifier and workflow changes. The F486 cumulative record also says its reviewer did not inspect the independent readback implementation. CI and native readback evidence exist, but they do not establish independent source review of those paths. This is an open review-coverage gap, not an observed verifier defect.

### 2.3 Prior correction review

Greninja's pre-correction review recorded three findings:

1. TAC-D10 was marked PASS while final-head CI and coverage status were unresolved. The maintained acceptance record now marks it UNVERIFIED pending final-head CI.
2. Native CLI fixture tests could return success without running assertions when fixture variables were missing. The corrected tests are ignored in ordinary runs and use required environment variables when explicitly selected. The retained native invocation records the explicit run.
3. No persisted review artifact was available. The candidate now contains review records, including this cumulative review.

The correction is bounded: both native CLI tests demonstrate `external_finalization_required`; end-to-end `attribute_read_failed` remains UNVERIFIED. The post-correction Cubic JSON reports no issues. However, `cubic-review-disposition.md` still says a post-correction Cubic review is required, and the JSON itself does not record a candidate or diff identity. The local result supports the correction, but that disposition record should be reconciled before it is treated as a fully bound review record.

### 2.4 Current source and documentation diff

The current tracked diff adds two macOS-only ignored tests in `src/cli.rs`, covering human and JSONL output, and appends the candidate evidence summary to the qualification guide. It makes no production-code change. Both tests require the fixture variables when selected. The guide keeps the exact archive-failure path and four-target production gate UNVERIFIED.

I found no correctness issue in these 116 added lines or a contradiction between the added guide text and the candidate acceptance record. `git diff --check HEAD` reported no whitespace errors. Tests were not run, as instructed.

## 3. Status

**Cumulative review complete; review-chain coverage is incomplete.** The main publication corrections and the current working diff have dispositions. Independent review of the readback verifier, its tests, and the qualification workflow is not demonstrated by the retained review scopes. The Cubic post-correction result also needs an identity-linked disposition update.

**Qualification remains UNVERIFIED.** The current evidence does not close the four-target fresh-production gate: Apex has only historical F486 output, and no fresh run was attempted. The exact `attribute_read_failed` reporting path, native negative-identification and alias/concurrency/interruption matrices, external-consumer visibility, physical-device obligations, and power-loss durability remain open. Final-head CI for the current uncommitted correction diff is not present in this review snapshot.
