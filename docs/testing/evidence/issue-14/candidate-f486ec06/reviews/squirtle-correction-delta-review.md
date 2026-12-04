# Squirtle correction-delta review

## Review identity

| Property | Value |
| --- | --- |
| Reviewer | Delegated read-only reviewer (assignment alias Squirtle; tool nickname Boole) |
| Reviewed commit | `9231eb110ff59c2aa26527be9c9feb6df495f597` |
| Reviewed tree | `1836167b13c6d125f7301f45fc440f636c6f79c0` |
| Worktree | `/Users/daniel/.codex/worktrees/issue-14-direct-fat32-publication/NSCB` |
| Scope | Subprocess watchdog change, candidate-bound Rust coverage records, and source delta since F486 |
| Actions | Read-only. The reviewer ran no tests, made no edits, and made no GitHub or Cubic requests. |

## Findings and dispositions

### 1. Subprocess watchdog description

**Finding, P3:** The test timer starts after the child is spawned. The production reporting deadline starts after operation completion. The watchdog is an outer process-liveness bound and does not measure the five-second production budget. The retained focused runs finished in 5.69 and 6.17 seconds; those runs do not show that the former seven-second limit failed.

**Disposition:** At reviewed commit `9231eb1`, the watchdog was ten seconds. The test and its documentation treat it only as an outer liveness bound; the targeted runs do not prove the production five-second budget or show that the former seven-second value was inadequate. A retained parallel coverage attempt later timed out at the ten-second bound. Commit `6855504` separately raised that test-only bound to fifteen seconds; the later change does not alter production code or its timing constant. The exact five-second budget remains covered by its existing unit assertion.

### 2. Uncompressed coverage checksum sidecar

**Finding, P3:** `coverage-rust1.98-9231eb110ff59c2.json.sha256` named a `.json.gz` file while storing the digest of the decompressed JSON.

**Disposition:** The dangling sidecar was removed because the uncompressed JSON is not retained. The compressed report and its valid `.json.gz.sha256` sidecar remain at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-f486ec06/`. The repository summary records both compressed and uncompressed hashes and sizes. The report stays outside the repository because its 4.4 MiB size would exceed the content-policy scan budget.

### 3. Toolchain provenance

**Finding, informational:** The coverage summary and manifest identify Rust 1.98.1 and LLVM 22.1.8, while the compressed run log does not independently print both tool versions.

**Disposition:** The coverage result is reported as metadata-backed. The refreshed run will retain explicit executable paths and version output beside its log and summary. No coverage threshold pass is inferred from the aggregate percentages.

## Review result

The reviewer found no confirmed production behavior defect in commit `9231eb1`. Its ten-second test watchdog does not establish external-consumer visibility, power-loss durability, or the production reporting deadline. The later fifteen-second test-only change is reviewed in the cumulative record for commit `6855504`.

## Follow-up after the reviewed revision

The refreshed all-target coverage run completed on commit `685550488006d60d52bd0c71717eff2a80f627c9` and tree `ce0f6a88a87c982c8e41e37c3174b5c5cd3323fa`. Rust 1.98.1 and LLVM 22.1.8 reported 1,502 passed, 0 failed, and 4 ignored across 34 targets. The candidate-bound summary records executable paths, tool versions, report checksums, and the durable raw-profile inventory. This later result closes the review's pending-refresh note; it does not change the scope of the original review.
