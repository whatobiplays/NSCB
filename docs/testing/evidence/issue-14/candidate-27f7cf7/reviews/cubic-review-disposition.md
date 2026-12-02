# Local Cubic review disposition

## Review binding

- Base: `27f7cf758db3fca7a03f7494d4d166fe1d92c150`
- Staged diff SHA-256: `036ab24765e89ef8757c9f7f023feb70b2094b9eaa0cd8deacd10a15afd3d0a3`
- Review: `cubic review --json`
- Result: one P1 finding, no other reported findings

## Finding and disposition

Cubic flagged `SplitPlan::inject_archive_attribute_read_failure_for_test` in `src/split_operation.rs` as a public debug-build API that exposes failure injection.

The method is compiled only when `test` or `debug_assertions` is set. The direct finalizer failpoint and test error constructor use the same gate. They are absent from release builds; the pinned release `cargo check` passed. The normal CLI has no failure-injection flag or environment-variable control, and plans initialize the failpoint to `None` outside tests. The deterministic regression needs to pass the injected condition across the library/binary test boundary, so this doc-hidden debug-only method remains.

The finding is recorded as disputed against the requirement: there is no shipping release interface, though a downstream debug build can see the public method. The initial JSON and debug logs are retained outside the worktree under `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reviews/`.

## Evidence-index review findings

The later local review flagged TAC-D4 as `PASS` while the current-candidate Apex boundary run was still missing. That finding was accepted; TAC-D4 is now `UNVERIFIED` until the maintained 4 GiB fixture is read back on Apex.

The next review flagged TAC-D10 as `PASS` while final-head CI was pending. The status remains `PASS` for its contract tests: TAC-D10 covers APFS, legacy-layout, serialization, and history behavior, all of which passed in the pinned `make all`. The crosswalk now states that final-head CI and independent review are separate user-required delivery gates. A later review did not repeat the finding.

That review also flagged two README statements. One said the whole evidence update was documentation-only, although the Mac qualification wrote outputs to the authorized FAT32 fixture. The README now limits that statement to the Git diff and records the fixture writes separately. The other described final-head workflow identities as if they were already available; the README now says those CI runs remain pending until the evidence commit is pushed. The final local Cubic review found no remaining issues.

The review logs are retained outside the worktree at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/cubic-final-evidence-diff.log`, `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/cubic-final-evidence-diff-after-tacd4.log`, `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/cubic-final-reconciled.log`, and `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/cubic-final-wording-review.log`.

## December 2 Linux helper-scope review

Cubic reviewed the correction and evidence diff with SHA-256 `25f18c7023d3a942b19ebc1f5abe5aa2caef21903caef1448f583c4493f6c188`. It reported no issues. The log is retained outside the worktree at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/cubic-final-linux-helper-cfg-review.log`, SHA-256 `2432d4f5a41b1b382f92d776312e35583f6d26da12f7a318d5133ddea8701772`. Cubic reported no GitHub origin context; PR and workflow state are checked separately.

After the README and acceptance matrix updates, Cubic reviewed a follow-up diff with SHA-256 `598939089eba40b585743e3e25f66658c4a466b267b3fef5fdcba69a8df32173`; it also reported no issues. The follow-up log is `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/cubic-final-linux-helper-cfg-and-evidence-review.log`, SHA-256 `e8ee4987cffc2e4ff3bd6993b03766e57fec21ace39b659ebb14140c25efef57`.

## December 2 correction review

The local review covered the Windows lint correction, the direct streaming-cancellation regression, and the updated acceptance matrix. The binary full-index working diff at review time was `a076bcb7914e2f6404116cf7c114635f7279e1f6831dbfd100cd7d7830785597`. Cubic reported no issues. Its raw JSON is retained outside the worktree at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/cubic-final-correction-delta.json`. The report had no GitHub repository context; PR and workflow state are verified separately.

## December 2 recovery correction review

Cubic reviewed the recovery-test changes and acceptance records in several passes. The first pass flagged suffix-based artifact matching; the test now canonicalizes expected paths and compares complete paths. A second pass flagged optional device/inode values; the test now requires both the prior and observed identities before comparing them. A later pass flagged the general bundle fallback; the modified and substituted cases now explicitly require the selected record to match the entry path. Each correction passed the focused production-path test.

One intermediate review suggested splitting the shared recovery loop. A plain review and a subsequent JSON review found no issues; the table-driven loop keeps the same preservation assertions across the journal variants, so no structural rewrite was made.

The final evidence-binding review covered the full working diff SHA-256 `e669eb3459b7517e94efc71326ad4db2eb69bc0f4278f8c936eb648c3f7878c8`. Cubic reported no issues. Its JSON is retained outside the worktree at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/cubic-review-final-evidence-binding.json`, SHA-256 `4c5b1bdc32ffece2c1ae0cabe9421ff6ae09bf96ea2261d1da0e953ce4d97ace`. The earlier findings are preserved in `cubic-review-final-diff.json`, `cubic-review-post-path-fix.json`, `cubic-review-final-accepted-delta.json`, and `cubic-review-final-recorded-candidate.json` in the same external evidence directory. Cubic had no GitHub origin context; PR state and CI are verified separately.

The final pre-commit review covered diff SHA-256 `fa7177f67f4491da8f7b204fa7e91d19ed18f7479a80ade1ccfd207340b11d88` and reported no issues. Its JSON is `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/cubic-review-final-precommit.json`, SHA-256 `4c5b1bdc32ffece2c1ae0cabe9421ff6ae09bf96ea2261d1da0e953ce4d97ace`.
