# Cumulative independent review record

## 1. Scope and candidate identity

| Property | Value |
| --- | --- |
| Repository | `whatobiplays/NSCB` |
| Baseline | `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44` |
| Production implementation | F486, commit `f486ec06e1380d7ff135932ff05f788aac0ccf18`, tree `ab57139c9f15838bfbd319f0ec53a6ae805b94cb` |
| Native ARM64 qualification | Commit `9231eb110ff59c2aa26527be9c9feb6df495f597`, tree `1836167b13c6d125f7301f45fc440f636c6f79c0` |
| Latest reviewed correction candidate | Commit `685550488006d60d52bd0c71717eff2a80f627c9`, tree `ce0f6a88a87c982c8e41e37c3174b5c5cd3323fa` |
| Branch | `codex/issue-14-direct-fat32-publication` |
| Policy pin | Release `2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78` |

## 2. Review history

| Reviewer | Revision and scope | Record |
| --- | --- | --- |
| Eevee | F486 implementation and its then-current correction changes | Findings and dispositions are summarized below. |
| Bulbasaur (tool nickname Kant) | F486 correction delta, staged paths, qualification evidence, and naming | [`bulbasaur-correction-delta-review.md`](bulbasaur-correction-delta-review.md) |
| Squirtle (tool nickname Boole) | Candidate `9231eb1`, test watchdog, coverage records, and correction delta | [`squirtle-correction-delta-review.md`](squirtle-correction-delta-review.md) |
| Pikachu (tool nickname Heisenberg) | Candidate `6855504`, implementation, correction records, acceptance matrix, and native evidence | [`pikachu-cumulative-review.md`](pikachu-cumulative-review.md) |

Reviews were read-only. No reviewer ran GitHub or Cubic review actions, and no GitHub review was requested.

## 3. Findings and dispositions

### Recovery accounting and trust preservation

The initial production-executor regression did not preserve a previously active receipt or cover all malformed and unbound journal states. The production-path regression now exercises unfinished, malformed, unbound, and identity-mismatched journals beside partial output. It verifies unchanged journal and output identities and bytes, unchanged active receipt, no outcome, and terminal failure. When child enumeration is incomplete, recovery reports the retained bundle root and unknown aggregate bytes. Durable standalone history across process restart and native recovery interruption remain untested.

### ARM64 readback and native evidence

The earlier ARM64 artifact lacked a standalone readback report. Native ARM64 run `46635908226`, job `142602215504`, is bound to candidate `9231eb1`. Its ordinary-user production run and independent readback match the 4 GiB source, ordered stream, both segments, and manifest. The verified artifact ZIP and extracted reports are retained under `native/rerun-9231eb110ff59c2/linux-arm64/`.

Native alias reuse, collision, 8.3 alias where applicable, and competing-writer qualification remain open on all four targets. Historical candidate `60d4dbc` alias evidence is not counted for F486.

### Receipt, archive, synchronization, and Skip behavior

The correction suite now covers shared-store writers with separate destination parents, current-attempt receipt issuance, competing active receipt attribution, definite stale-evidence rejection, uncertain commit state, and journaled predecessor/admission/confirmation evidence. New-output and AlreadyUpToDate cases cover revocation after lookup and serialization through completion. The tests do not authorize receipt restoration or issuance as a recovery workaround.

Typed archive outcomes keep attribute-only failures separate from integrity failures. Attribute-only failures may continue after the required synchronization and exact content checks; integrity failures block qualification. Required synchronization failures do not issue a new receipt and preserve uncertainty when publication may already be visible. The untouched-parent Skip test compares namespace entries and identities and confirms that Skip creates no lock namespace, journal, or other destination entry.

No confirmed production defect was found in these areas during the recorded reviews. Native per-call synchronization tracing, power-loss durability, and interruption at each durable boundary remain open.

### Watchdog and coverage provenance

The reporting timer begins after child spawn, while the five-second production reporting budget begins after operation completion. The test watchdog is an outer liveness bound and does not measure that budget. Candidate `9231eb1` used a ten-second watchdog; candidate `6855504` raised it to fifteen seconds. The production budget remains covered by its existing unit assertion.

Rust 1.98.1 and LLVM 22.1.8 all-target coverage completed on `6855504`: 34 targets, 1,502 passed, 0 failed, and 4 ignored. The summary records executable paths, versions, report hashes, and the durable location and checksums of all 76 raw profile inputs. Coverage was 89.47% of lines and 88.60% of regions overall; these are measurements, not a threshold pass. The full compressed report remains outside the repository because the raw report exceeds the content-policy scan budget.

The coverage retry history remains visible. One parallel attempt returned exit 0 where the blocked-pipe test expected a reporting failure. A later attempt on `9231eb1` exceeded the ten-second test watchdog. A separate run selected Homebrew Rust 1.100.0 and could not merge its profiles. These failed attempts are preserved and are not counted as passes.

### CI evidence and naming

CI run `46635907766` failed content policy in jobs `142602215463` and `142602215507`. Both jobs listed the same five unregistered compressed logs. Their paths and failure excerpts are retained in [`../ci/ci-run-46635907766-content-policy-failure.md`](../ci/ci-run-46635907766-content-policy-failure.md), and the registry now contains those paths. Local content-policy validation passed for the current index and worktree after the evidence records were staged. Final-head CI is still required after the review and evidence commits are pushed.

The pinned naming supplement was applied to the maintained ARM64 workflow and implementation-owned names. The naming audit found no task-number-specific names in permanent workflow or implementation infrastructure. Task identifiers remain in qualification evidence paths and records.

## 4. Remaining limitations

The full PAC-D/TAC-D gate remains incomplete. Native negative filesystem identification, alias and competing-writer matrices, interruption and cancellation boundaries, capacity exhaustion, short writes, injected destination readback mismatch, process loss and disconnection, and per-call synchronization tracing remain open. External-consumer visibility and power-loss durability are unproven. Issue #47's physical-device and external-consumer obligations remain unchanged.

The reviewers noted the size and responsibilities of `src/split_operation/direct_fat32.rs` as a maintainability concern. No refactor was made because no confirmed behavior finding required an architecture change within this correction scope.

The policy revision exists in the local `development-process` repository, but its `docs/PROCESS.md` at that revision does not contain release string `2026.11.27`. The approved policy pin remains unchanged; the release-to-revision association is not independently confirmed by the retained local policy bytes.

PR #95 remains draft and Issue #14 remains open. No merge or GitHub review request was made.
