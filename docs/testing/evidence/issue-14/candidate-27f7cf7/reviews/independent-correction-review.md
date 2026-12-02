# Independent correction review

## Review of the Windows lint correction

- Reviewed base: `658bac7f7acb6cecb66f5c466c0546c09081bdf6`
- Reviewed working-tree diff SHA-256: `2e2d1f53f2d608920b766df1cfc1c67bcf04dfa1a3e52a2444d533bd57d698f1`
- Files: `src/split_operation.rs`, this candidate README, and `acceptance-reconciliation.md`
- Reviewer: Anscombe the 2nd
- Result: no material findings

The reviewer found the combined `cfg_attr` equivalent to the two previous conditions and confirmed that it removes the duplicate-attribute Windows Clippy failure. The acceptance rows scope `PASS` to named evidence and keep overall readiness blocked. The reviewer did not verify the PR description or external evidence index. No tests were run.

## Review of streaming cancellation and TAC-D6

- Reviewed base: `658bac7f7acb6cecb66f5c466c0546c09081bdf6`
- Reviewed working-tree diff SHA-256: `53d4d071242a02966faf263ec32f6762bfca96612af5f9dd99d4ea5b5ced32b2`
- Files: `src/split_operation.rs`, `src/split_operation/direct_fat32.rs`, and `acceptance-reconciliation.md`
- Reviewer: Maxwell the 2nd
- Result: no material findings

The test-only hook requests cancellation after a source chunk is written. The test checks that the partial segment remains, the manifest is absent, receipt commit was not attempted, and no receipt exists. The reviewer found the TAC-D6 `PASS` supported by the direct session and receipt cases listed in the matrix. The review did not run tests. Process loss, volume disconnection, Apex qualification, and overall readiness remain open.

## Linux test-helper scope correction

- Reviewed base: `8baae815ef70c85ec3986390390daa7d8af11493`
- Reviewed working-tree diff SHA-256: `5d9745245480e285055b197d9bfb497287978bb7aec87ab964f32b72a6103ab9`
- File: `src/cli.rs`
- Reviewer report identity: Pikachu (agent nickname: Russell the 2nd)
- Result: accepted; no concerns

The correction limits `with_direct_split_archive_attribute_read_failure` to macOS test builds. The JSON, JSONL, and human-output call sites are all macOS-gated; the separate test-only thread-local remains used on other test builds. Production builds exclude the helper. The review did not run tests or builds. The Linux CI failure that prompted the change is preserved in `validate-46879342572-job-143453901274-failed.log` outside the worktree.
