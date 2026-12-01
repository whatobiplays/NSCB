# C3 correction-delta review

## 1. Review identity

| Property | Value |
| --- | --- |
| Reviewed commit | `d3b5e6be5253c74a8882eac71b2b9045ad5c4bc2` |
| Reviewed tree | `8cce980b228857829a9e348673ac83c9dcdffdc6` |
| Comparison commit | `a084a888ad2495493ff8d55781b1f50c3a5e4cff` |
| Reviewers | Umbreon (tool nickname Dalton) and Espeon (tool nickname Hume) |
| Scope | C3 evidence and acceptance corrections, review-record consistency, and readback claims |
| Actions | Independent and read-only; no source edits, tests, builds, or GitHub review requests |

## 2. Findings and dispositions

### PR draft-state mismatch, P2

Both reviewers found that the qualification README and acceptance matrix called PR #95 draft while the earlier review records said draft state had not been checked. A follow-up fetch through the `whatobiplays` GitHub connection on 2026-12-01 observed PR #95 open and draft, and Issue #14 open. No state transition was made. The README, acceptance record, and cumulative review now identify that observation and its date; the earlier review note remains a record of what its initial fetch exposed.

### Python readback does not enumerate extra files, P3

Umbreon found that the Python readback hashes the manifest-declared ordered stream but does not enumerate the inner Split directory for unmanifested files. This does not invalidate its source-backed logical-stream comparisons. The acceptance and cumulative records now limit the claim to declared stream members and state that exact inner-directory contents are not established on the Python targets. The Windows verifier separately requires exactly `00` and `01`. This is a qualification limitation, not a blocking defect in the reported byte-stream result.

## 3. Disposition

The C3 documentation findings are addressed in the follow-up evidence correction. The positive readback result remains valid for the 4 GiB manifest-declared logical stream on all four targets. Exact inner-directory enumeration is not claimed for macOS or Linux. The PAC-D/TAC-D gate remains incomplete for the other cases listed in `acceptance-reconciliation.md`.
