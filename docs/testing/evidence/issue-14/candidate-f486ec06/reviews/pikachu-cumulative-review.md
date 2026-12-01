# Pikachu cumulative review

## Review identity

| Property | Value |
| --- | --- |
| Reviewer | Delegated read-only reviewer (assignment alias Pikachu; tool nickname Heisenberg) |
| Reviewed commit | `685550488006d60d52bd0c71717eff2a80f627c9` |
| Reviewed tree | `ce0f6a88a87c982c8e41e37c3174b5c5cd3323fa` |
| Baseline | `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44` |
| Production candidate | F486, `f486ec06e1380d7ff135932ff05f788aac0ccf18` |
| Policy pin | `2026.11.27`, `a536fa90a473c346ac5df8b12125a6d2e877ee78` |
| Scope | Production delta, corrections, acceptance matrix, native evidence, registry, and review records |
| Actions | Read-only. No tests, builds, Cubic review, or GitHub review actions. |

## Findings and dispositions

### 1. Stale ARM64 status, P2

**Finding:** The README said the fresh ARM64 readback was pending, while its table and the acceptance reconciliation recorded it as complete.

**Disposition:** The README now states that all four independent readback reports match and links the ARM64 report directory. The run and job identities remain bound to candidate `9231eb1`, the commit used for the native ARM64 run.

### 2. Watchdog revision mismatch, P2

**Finding:** Review record `squirtle-correction-delta-review.md` and coverage report named commit `9231eb1`, which has a ten-second watchdog. Commit `6855504` changed the test watchdog to fifteen seconds.

**Disposition:** The Squirtle record now describes the ten-second value actually reviewed at 9231. The README separates that revision from the fifteen-second test-only change in 685. The `make all` run completed on commit 685 and its durable log header records commit `6855504` and tree `ce0f6a8`. The all-target coverage run is being refreshed against the same commit and tree.

### 3. CI failure diagnosis, P2

**Finding:** The acceptance record attributed CI run `46635907766` to unregistered compressed logs, but the repository lacked a retained excerpt identifying those paths and job.

**Disposition:** The authenticated logs for jobs `142602215463` (`validate`) and `142602215507` (`macOS 15 ARM64 make all`) were fetched again. Both list the same five unregistered compressed logs and end at `content-policy`. The exact paths, job identities, and failure lines are now preserved in `ci/ci-run-46635907766-content-policy-failure.md`. The registry includes these paths and the other binary evidence in the worktree; the local index and worktree check passed.

### 4. Remaining review observations

The reviewer found no confirmed production behavior defect. The full PAC-D/TAC-D gate correctly remains NOT QUALIFIED. Native negative identification, alias and competing-writer cases, interruption and cancellation boundaries, recovery after process restart, capacity and short-write cases, readback mismatch, per-call sync tracing, external-consumer visibility, power-loss durability, and final-head CI remain open.

The size and responsibilities of `src/split_operation/direct_fat32.rs` remain a maintainability concern. The current task has no confirmed behavior finding that justifies an architecture change; no refactor was made. The reviewer could not compare the policy hash with policy bytes in the NSCB worktree. A read-only lookup in the local development-process repository found commit `a536fa90a473c346ac5df8b12125a6d2e877ee78`, but `docs/PROCESS.md` at that commit does not include the release string `2026.11.27`. The approved pin remains unchanged; the release-to-commit association is not independently confirmed from the local files.

## Post-review evidence update

The all-target coverage refresh completed on the reviewed commit `685550488006d60d52bd0c71717eff2a80f627c9` and tree `ce0f6a88a87c982c8e41e37c3174b5c5cd3323fa`. Rust 1.98.1 and LLVM 22.1.8 ran 34 targets: 1,502 passed, 0 failed, and 4 were ignored. The summary records tool paths and versions, report checksums, and the durable location of all 76 raw profile inputs. This resolves the review's pending-coverage note; the percentages remain measurements rather than a threshold pass.
