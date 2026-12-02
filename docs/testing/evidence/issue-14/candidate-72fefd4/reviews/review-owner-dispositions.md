# Review owner dispositions

## 1. Review identity

| Property | Value |
| --- | --- |
| Candidate base | `72fefd4fa93031da5bbf0a599b169dbf479ecd72` |
| Base tree | `7c9ee8017032a3d4ba1fcf62718c56fb7d89078a` |
| Review-time source and guide patch before evidence staging | `git diff --binary HEAD`, SHA-256 `170bcc481469eee15baa586100ecdac48de995b44af2316bc1d9bc2e8e8b87d8` |
| Source-only test patch | `git diff -- src/cli.rs`, SHA-256 `3c5fa77758060b0f58e1921c8bf8e1e7ecde475e74f8a136ffd502e4c36cb816` |
| Policy pin | `2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78` |

This file records dispositions after the independent review snapshots. It does not replace or rewrite those reviews.

## 2. Standards review dispositions

The Standards review identified an unexplained `6cd84f8e…` digest in the candidate README and one extra trailing `a` in its policy revision transcription. The README no longer cites the unexplained digest. It now binds the source-only patch to `3c5fa777…` and the complete tracked correction patch to `170bcc48…`, both recomputed from the current worktree. The correct policy revision is recorded above. The digest finding is resolved; the transcription typo is corrected here.

The Standards review did not verify every PASS row. Its review scope and limits remain as recorded in [`final-standards-review.md`](final-standards-review.md).

## 3. Spec review dispositions

The Spec review noted that the post-correction Cubic result lacked a candidate binding and that its disposition text was stale. [`cubic-review-disposition.md`](cubic-review-disposition.md) now identifies the base HEAD, tree, tracked patch hash, and clean Cubic result hash. [`cubic-review-post-correction.json`](cubic-review-post-correction.json) records zero findings. The identity and disposition issue is resolved.

The exact `attribute_read_failed` status has not been exercised through human CLI, JSON, JSONL, and restarted history as one complete result path. The acceptance matrix correctly leaves PAC-D8 and TAC-D8 UNVERIFIED for that case. Fresh Apex 4 GiB production and the other listed native cases also remain open.

## 4. Cumulative review coverage

The cumulative review identified missing independent coverage for the Python and PowerShell readback verifiers, their tests, and the ARM64 qualification workflow and Makefile changes. The path-bounded independent review is now recorded in [`readback-workflow-review.md`](readback-workflow-review.md). It reviewed the F486-to-72 changes to those paths and found no confirmed implementation defect. This closes the identified source and workflow review gap.

The reviewer found a test coverage limit: the PowerShell synthetic harness does not inject corrupted source, segment, or manifest contents, although the Python suite covers identity/content changes and the PowerShell path has inventory, reparse, and valid-report parity checks. The detailed review also names raw native evidence paths it did not inspect; no source or workflow defect was reported there. These scope limits remain disclosed and do not replace the separate qualification findings.

The final staged Cubic review found one P2 about the CLI test's existence precheck. The source path atomically reserves the outer bundle before writing; a competing creation returns `DestinationConflict`. The concern is recorded as disputed in [`cubic-review-disposition.md`](cubic-review-disposition.md), with no source change. No validated Cubic finding remains open.

The cumulative review's other findings remain accurate: readiness is blocked by fresh Apex 4 GiB production, exact archive-failure reporting, and native cases listed in [`../acceptance-reconciliation.md`](../acceptance-reconciliation.md). The working source correction remains test-only.
