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
