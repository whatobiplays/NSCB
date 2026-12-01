# GitHub state observation before C4 publication

## 1. Source and time

The `whatobiplays` GitHub connection fetched Issue #14 and PR #95 on 2026-12-01. The PR fetch returned the normalized pull-request state shown below. No state-changing GitHub operation was performed.

| Object | Observed fields |
| --- | --- |
| [PR #95](https://github.com/whatobiplays/NSCB/pull/95) | `state=open`, `draft=true`, `merged=false`, head branch `codex/issue-14-direct-fat32-publication`, base `main` |
| [Issue #14](https://github.com/whatobiplays/NSCB/issues/14) | `state=open` |

Immediately before this observation, `git ls-remote` reported the remote branch at `9231eb110ff59c2aa26527be9c9feb6df495f597`. The local C4 commit had not yet been published. This record resolves the C4 reviewers' request for a retained status snapshot; a separate fetch is needed to establish the post-push head and state.
