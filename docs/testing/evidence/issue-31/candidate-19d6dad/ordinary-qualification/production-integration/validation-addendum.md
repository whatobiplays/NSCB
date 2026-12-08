# Issue #31 validation addendum

This addendum preserves the local content-policy result and the prior clean
hosted result. The hosted result is historical and is not evidence for a later
candidate.

## Local content-policy result

On 2026-12-08, `make all` exited with status 2 at its first prerequisite,
`scripts/check_content_policy.py`. The check encountered these retained
qualification helpers:

- `candidate-19d6dad/reenumeration-acquisition/trial-1/helper.bin`
- `candidate-19d6dad/reenumeration-acquisition/trial-2/helper.bin`
- `candidate-19d6dad/reenumeration-acquisition/trial-3/notification-trial`
- `candidate-19d6dad/reenumeration-acquisition/trial-3/nusb-helper`
- `candidate-19d6dad/reenumeration-acquisition/trial-4/ownership-seize`

The helpers remain in the evidence archive and were not deleted, moved, or
staged. The content policy was not weakened. After the final diagnostic
regressions, `cargo fmt --check` and
`make typecheck embedded-boundary lint test build smoke` both passed. Those
commands cover every `make all` prerequisite after the local content-policy
gate. The policy failure remains recorded separately as a local environment
result.

## Prior hosted clean-checkout result

Workflow [48044502724](https://github.com/whatobiplays/NSCB/actions/runs/48044502724)
ran on candidate `6ca63adcfb4350d44632bb9a5c5dcf87ccd3fc56`. It completed
successfully with all nine jobs passing, including the `macOS 15 ARM64 make
all` job. This is historical hosted evidence for that candidate. Current
candidate checks are reported separately on PR #99.
