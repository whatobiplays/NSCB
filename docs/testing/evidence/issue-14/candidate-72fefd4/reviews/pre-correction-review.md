# Independent review record: pre-correction evidence review

## 1. Review identity

| Property | Value |
| --- | --- |
| Reviewer | Greninja (independent reviewer; tool nickname Russell) |
| Reviewed revision | `72fefd4fa93031da5bbf0a599b169dbf479ecd72` |
| Reviewed tree | `7c9ee8017032a3d4ba1fcf62718c56fb7d89078a` |
| Tracked working-diff SHA-256 | `615e1905bf982ca47e0d323a7c5f7d723c2ac8b6ccb343540af623de889367ba` |
| Diff limitation | The digest excludes untracked candidate evidence files. |

This is the earlier review, before the evidence corrections in the current working tree. It is retained to show the findings and their follow-up dispositions.

## 2. Findings

1. **P1 — E3 readiness was not candidate-bound.** The then-current matrix marked TAC-D10 PASS while final-head CI and coverage were outstanding.
2. **P2 — Archive failure output was not exercised end-to-end.** The then-current Mac CLI tests covered `external_finalization_required`; they did not show `attribute_read_failed` through human CLI, JSON, JSONL, and restarted history. The tests also returned early when their environment variables were absent.
3. **P1 — No inspectable review record was present.** The candidate README described review evidence without a persisted review artifact.

The reviewer found no production correctness defect in the tracked source delta. It also found the native provenance and four-target qualification limits candidly represented, and found no Issue #14-specific permanent workflow or implementation name.

## 3. Dispositions in the corrected evidence

1. TAC-D10 is now **UNVERIFIED** until final-head CI completes. The pinned all-target coverage run has since passed on the working candidate; final-head CI is still pending.
2. PAC-D8 and TAC-D8 are **UNVERIFIED** for exact `attribute_read_failed` propagation. The two native tests now have a recorded environment-backed invocation and prove only `external_finalization_required` end-to-end.
3. This historical record and the current correction review record provide inspectable findings and dispositions.
4. The naming check is now recorded in `repository-validation/naming-audit.md`.
