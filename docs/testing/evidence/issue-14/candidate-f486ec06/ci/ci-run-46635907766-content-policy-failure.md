# CI run 46635907766 content-policy failure

## Run identity

| Property | Value |
| --- | --- |
| Pull request | [#95](https://github.com/whatobiplays/NSCB/pull/95) |
| Workflow run | [46635907766](https://github.com/whatobiplays/NSCB/actions/runs/46635907766), attempt 1 |
| PR merge ref checked out | `ad045e9eff89b1bfef6c46c2cbd50b7898f16089` |
| Job | `validate`, job `142602215463` |
| Job | `macOS 15 ARM64 make all`, job `142602215507` |
| Result | Both jobs failed in repository content policy. |

## Retained log excerpt

The authenticated GitHub job log for `validate` listed these five paths as `WORKTREE_BINARY_UNREGISTERED`:

```text
docs/testing/evidence/issue-14/candidate-f486ec06/native/rerun-61598569c6587357/repository-validation/coverage.log.gz
docs/testing/evidence/issue-14/candidate-f486ec06/native/rerun-61598569c6587357/repository-validation/make-all-correction.log.gz
docs/testing/evidence/issue-14/candidate-f486ec06/native/rerun-61598569c6587357/repository-validation/make-all.log.gz
docs/testing/evidence/issue-14/candidate-f486ec06/native/rerun-61598569c6587357/repository-validation/stalled-stderr-coverage-correction.log.gz
docs/testing/evidence/issue-14/candidate-f486ec06/native/rerun-61598569c6587357/repository-validation/stalled-stderr-coverage-repro.log.gz
```

The `validate` log ended with `make: *** [Makefile:44: content-policy] Error 1` and exit code 2. The macOS `make all` job listed the same five paths and failed its `content-policy` step.

## Disposition

The fixture registry now records the hashes and provenance for those files and the other unregistered binary evidence found in the correction worktree. The local content-policy checker passed for both the Git index and working tree after the registry update. Final-head CI is required to confirm the correction on the pushed PR head.
