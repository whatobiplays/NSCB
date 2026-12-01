# GitHub state observation before C4 publication

## 1. Source and time

The `whatobiplays` GitHub connection fetched Issue #14 and PR #95 on 2026-12-01. The PR fetch returned the normalized pull-request state shown below. No state-changing GitHub operation was performed.

| Object | Observed fields |
| --- | --- |
| [PR #95](https://github.com/whatobiplays/NSCB/pull/95) | `state=open`, `draft=true`, `merged=false`, head branch `codex/issue-14-direct-fat32-publication`, base `main` |
| [Issue #14](https://github.com/whatobiplays/NSCB/issues/14) | `state=open` |

Immediately before this observation, `git ls-remote` reported the remote branch at `9231eb110ff59c2aa26527be9c9feb6df495f597`. The local C4 commit had not yet been published. This records the pre-publication snapshot requested by the C4 reviewers.

## 2. State after C5 publication

At 2026-12-01 13:23:56 UTC, the `whatobiplays` connection fetched PR #95 and Issue #14 again. PR #95 was still `state=open`, `draft=true`, and `merged=false`; Issue #14 was `state=open`. `git ls-remote` reported the remote branch at `0ee7815682e39ca6412d8085181a1a6c7d2262d5`. The PR body had been updated without supplying or changing a state field. This completes the post-push check for C5. Any later evidence-only commit requires its own final state fetch.
