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

## December 2 recovery and acceptance review

- Reviewed base: `a4ca2feb93d07dde5d2d4af709741b4472cc5204`
- First reviewed diff SHA-256: `b22b7257c34f5c8c39f6e6088fca4354a4b0231ce5b6fd87194de0ef7b6df4f7`
- Corrected diff SHA-256: `492fc7bbffcc126a7c861cc3fb33516b346910705b140de22d82e999fdcc457a`
- Reviewer: Bulbasaur
- Final result: PASS; no remaining findings
- Tests run by reviewer: none

The first review asked for four corrections. It found that TAC-D7 wording extended exact-path and device/inode assertions beyond the modified and substituted segment cases; the records now scope those checks to those cases. It asked that `eb5869ca` be identified as the Mac binary tested rather than the current candidate; the PAC-D5 record does so. It identified conflicting wording about the F486 output; the README now distinguishes the earlier payload purge from the retained image and reports. TAC-D9 remained `UNVERIFIED`, and the reviewer confirmed the Apex capacity facts.

The reviewer rechecked the corrected full diff at `492fc7bbffcc126a7c861cc3fb33516b346910705b140de22d82e999fdcc457a` and accepted all four dispositions. The review did not run tests or verify final-head CI; those are recorded separately in the external evidence index.

## Final recovery assertion and evidence-binding review

- Reviewed base: `a4ca2feb93d07dde5d2d4af709741b4472cc5204`
- Follow-up diff SHA-256: `ef15982b5cbdb10d099e67d0da3a2ccebf58e2bb8b3e7526ed124580cebd9cc8`
- Final diff SHA-256: `9eaf8cb08747051e86ad765dfd9dd998adc05f68adf99c27421f8fa84e6cad06`
- Reviewer: Bulbasaur
- Final result: PASS; no remaining findings
- Tests run by reviewer: none

The follow-up review confirmed the exact-path assertion prevents the modified and substituted cases from passing through a bundle-level record. It also found that the acceptance files still linked a focused-test log recorded before that assertion. The README and both TAC-D7 entries now link `production-recovery-final-selected-path.log`, SHA-256 `1713ed98189bd00c301819eebaffb7d6586f06e543ab453d690b4238e3ed261a`; the log records the test passing after the assertion was added.

The reviewer checked the final diff at `9eaf8cb08747051e86ad765dfd9dd998adc05f68adf99c27421f8fa84e6cad06`, accepted the evidence binding and path assertion, confirmed the previous documentation dispositions, and found no new material issue. TAC-D9 remains `UNVERIFIED`. Final-head CI is reported separately.
