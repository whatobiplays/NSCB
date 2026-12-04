# Final spec review: Issue #14 candidate 72fefd4

## 1. Review identity and scope

| Property | Value |
| --- | --- |
| Reviewer | Umbreon, independent Spec reviewer |
| HEAD and candidate base | `72fefd4fa93031da5bbf0a599b169dbf479ecd72` |
| Tree | `7c9ee8017032a3d4ba1fcf62718c56fb7d89078a` |
| Branch | `codex/issue-14-direct-fat32-publication` |
| Approved baseline | `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44` |
| Policy pin | `2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78` |

The policy pin is treated as supplied. The retained cumulative review notes that the release-to-revision association was not independently confirmed.

The `src/cli.rs` test-only diff is SHA-256 `3c5fa77758060b0f58e1921c8bf8e1e7ecde475e74f8a136ffd502e4c36cb816`. The tracked working tree also has a 14-line documentation change in `docs/testing/canonical-fat32-split-qualification.md`, SHA-256 `b3faa250e6caf1b206789807a4de45e2e1e20cf98ee47a0acf069361b65b72a8`. The combined tracked `git diff --binary` SHA-256 is `170bcc481469eee15baa586100ecdac48de995b44af2316bc1d9bc2e8e8b87d8`. No production logic changed.

The untracked candidate evidence contained 91 files totaling 18,145,441 bytes. Its review-time inventory SHA-256 is `995e69603b5e4d76ba66b069706420cb19b91fd66221063e66ee7afa167e4263`; the digest covers sorted path, size, and content-hash entries and excludes this review file. These files are not bound by the Git tree or tracked-diff hash. A further 306 untracked root `.profraw` files were outside the candidate evidence inventory and were left untouched.

No tests, builds, or network actions were run for this review. Test and CI results below refer to retained candidate evidence.

## 2. Findings and dispositions

1. **P1 — Four-target current-production gate remains UNVERIFIED (TAC-D9).** Windows x86_64 and Linux arm64 have fresh production and independent readback. The Mac 4 GiB output predates 72fefd4, though the record states no production behavior changed after its producer. Apex has only an F486 output and a current exact-inventory readback. Its recorded 4,275,908,608 free bytes are 19,059,214 bytes short of the 4,294,967,822 logical bytes required, before allocation overhead. No fresh write was attempted and no retained data was deleted to make room. **Disposition:** qualification blocker; historical readback does not satisfy fresh production.

2. **P1 — Final-head CI is UNVERIFIED (TAC-D10).** Standard CI and the direct qualification workflow passed on the 72fefd4 base. The retained all-target coverage run on that base plus the test-only working diff reports 1,515 passed, 0 failed, and 6 ignored tests across 34 targets. The final correction diff has no post-commit CI result. `make all` also remains blocked at the content-policy scan by a pre-existing 10,234,160-byte skip-worktree Mach-O evidence file; separate validation targets passed. **Disposition:** retain the CI and validation gate until it runs for the final committed head.

3. **P2 — `attribute_read_failed` is not verified through every public surface (PAC-D8, TAC-D8).** The deterministic combined archive-attribute and required-directory-sync failure case asserts typed `PublicationUncertain`, `attribute_read_failed`, `CompleteUnreceipted`, receipt `NotAttempted`, retained artifacts, no trust receipt, and the journaled typed archive failure. The ignored Mac human and JSONL tests were explicitly run with all fixture variables and passed, but both exercise `external_finalization_required`. End-to-end `attribute_read_failed` through human output, JSON, JSONL, and restarted history remains UNVERIFIED. **Disposition:** the typed combined-failure contract is covered deterministically; the exact failed status across public surfaces remains open.

4. **P2 — Native failure and recovery coverage remains incomplete.** Deterministic tests cover negative identification inputs, aliases and cooperating-writer conflicts, capacity exhaustion, short positive writes, readback mismatch, cancellation, interruption checkpoints, process-loss preservation, and preservation-only recovery. They do not establish native behavior across the four targets. Native negative or ambiguous identification, alias collisions, cooperating writers, capacity exhaustion, short writes, readback mismatch, cancellation, interruption, process loss, and disconnection remain unqualified. Linux arm64 has a native mount-replacement case that fails with `destination_changed` and records a retained journal and 1,507,328-byte partial segment; this is one target-specific result. **Disposition:** keep the corresponding PAC-D/TAC-D rows UNVERIFIED; deterministic coverage is not native qualification.

5. **P2 — Cumulative source-review coverage is incomplete.** `reviews/final-cumulative-review.md` identifies no independent source review for the Python and PowerShell readback verifiers, their tests, or the ARM64 workflow and Makefile changes between F486 and 72fefd4. No defect in those paths was established by this review. The cumulative report's separate Cubic identity concern is superseded by the current disposition, which binds the review result to HEAD, tree, and tracked diff. **Disposition:** evidence and CI results do not close the source-review gap; keep cumulative review coverage UNVERIFIED.

6. **P2 — Review records contain stale and mismatched identifiers.** The current README binds the `src/cli.rs` diff to `3c5fa77758060b0f58e1921c8bf8e1e7ecde475e74f8a136ffd502e4c36cb816`; it no longer includes the alternate `6cd84f8e82eb794532b6ea1b5cf5f9179af6bcfee7debcbc56941d82fdd1f1a1` digest. The Standards review still cites that removed README digest and gives the policy revision with an extra trailing `a`. The cumulative review's Cubic identity note is also superseded by the updated Cubic disposition. **Disposition:** the tracked source hash and user-supplied policy pin are used here; reconcile the review records before treating their findings as current.

No production correctness defect is attributable to the current source diff. The earlier Windows readback harness path mismatch is retained; the corrected independent readback passed. The post-correction local Cubic record has no findings. The fixture tests now require explicit ignored-test selection and fail on missing environment variables, disposing the earlier test-admission finding.

## 3. PAC-D and TAC-D matrix status

| Matrix | PASS | UNVERIFIED | FAIL |
| --- | --- | --- | --- |
| PAC-D | D2, D4, D9 | D1, D3, D5, D6, D7, D8 | None recorded |
| TAC-D | D3, D4, D5, D7 | D1, D2, D6, D8, D9, D10 | None recorded |

The detailed crosswalk in `acceptance-reconciliation.md` appropriately separates deterministic tests from native evidence. Specific E1–E3 acceptance checks reconcile as follows:

| Check | Status and disposition |
| --- | --- |
| Typed archive failure plus required sync failure | PASS for deterministic fault injection, including the typed failure, archive status, journal, receipt state, and retained artifacts. |
| Skip with an existing shared lock namespace but no destination-specific lock | PASS for deterministic namespace non-mutation in `transferred_bundle_skips_without_mutating_destination_namespace`; native Skip qualification remains UNVERIFIED. |
| Exact `attribute_read_failed` in human, JSON, JSONL, and restarted history | UNVERIFIED; native CLI tests prove only `external_finalization_required`. |
| Native identification, aliases, cooperating writers, capacity, short writes, readback mismatch, cancellation, interruption, process loss, and disconnection | UNVERIFIED across the required targets; deterministic tests cover only the listed injected cases. |
| Mount replacement and preservation-only recovery | PASS for the recorded Linux arm64 mount-replacement case and deterministic preservation-only recovery; other native recovery cases remain UNVERIFIED. |
| History restart and retained bytes | PASS on the Mac file-backed fixture: child-process reopen recorded `external_finalization_required` and 37,092 retained bytes; the SQLite history and JSON report are retained. |
| Exact inventories and independent logical-stream readback | PASS for the retained reports and Mac CLI outputs within their recorded scope. Fresh four-target production remains UNVERIFIED. The corrected Windows report matches exact outer and inner entries, manifest, segments, and reconstructed source; the failed earlier path-selection attempt remains disclosed. |
| Required file and directory sync evidence | PASS for the documented call order and deterministic injected failures. No native per-call sync trace or physical power-loss claim is present. |
| Evidence retention and purge disclosure | PASS for this update: no fixture output or evidence was purged. Earlier authorized 4 GiB bundle purges are recorded; the candidate-60 Mac journal was not rechecked immediately before purge, so its integrity then is unknown. |
| Naming supplement | PASS; the audit found no Issue #14-specific names in `.github`, `src`, `Cargo.toml`, or `Makefile`. |
| Cumulative review | UNVERIFIED for complete source-review coverage. The current cumulative review identifies missing independent source review for the readback verifiers, their tests, and the ARM64 workflow/Makefile changes. Its Cubic identity note is superseded by the updated disposition. This report covers the assigned Spec review only. |
| PR and issue state | UNVERIFIED as a current remote state. The latest retained fetch is dated 2026-12-01 and records PR #95 open/draft and Issue #14 open; this review made no network or state-changing calls. |

## 4. Readiness

No PAC-D/TAC-D row is marked FAIL in the candidate matrix. Acceptance is not complete: TAC-D9 and TAC-D10 remain UNVERIFIED, as do PAC-D8/TAC-D8 for the public `attribute_read_failed` surfaces and the listed native qualification cases. Keep the PR draft and Issue #14 open until the fresh Apex run, final-head CI, and remaining required evidence are resolved.
