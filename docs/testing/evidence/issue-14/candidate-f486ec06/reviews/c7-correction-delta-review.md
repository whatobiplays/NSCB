# C7 Linux Clippy correction review

## 1. Review identity

| Property | Value |
| --- | --- |
| Reviewed commit | `f7ab373c6cf8e31d44c98c0cef5e590a3f7e6b65` |
| Reviewed tree | `997ed8a2f6f77ffeeef0793f29e0886d9d7d75ab` |
| Comparison commit | `bf20fddd76c216c4c15eee2f786e96a873881064` |
| Reviewer | Umbreon (tool nickname Dalton) |
| Scope | Linux Clippy dead-code failure and one-line test-helper compile guard |
| Actions | Independent and read-only; no edits, tests, builds, or GitHub review requests |

## 2. Regression and correction

Final-head CI run `46656174967`, job `142673130073` (`validate`), failed during `cargo clippy --locked --all-targets --all-features -- -D warnings` with `function has_one_qualified_candidate is never used`. The helper was compiled under `#[cfg(test)]`, but its only caller is in `producer_tests`, which is restricted to macOS test builds.

C7 changes the helper guard to `#[cfg(all(test, target_os = "macos"))]`. The existing cancellation test remains the behavioral coverage for the helper. On the Mac host, pinned Rust 1.98.1 ran that test successfully (1 passed), and Clippy passed for all targets and features with warnings denied. This compile-configuration change does not affect production behavior. Linux CI on the final published head remains the authoritative check for the original target failure.

## 3. Independent review

Umbreon reviewed C7 against its parent, confirmed the helper's sole caller and matching macOS-only module guard, and found no issues. The reviewer reported no blocker and accepted the change for publication.
