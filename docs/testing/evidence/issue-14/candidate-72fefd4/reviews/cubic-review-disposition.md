# Local Cubic review disposition

## 1. Pre-correction finding

Local `cubic review --json` returned one P2 finding in `src/cli.rs:7633`: the native fixture tests returned success when their environment variables were missing, so ordinary CI could report them as passed without executing their assertions. The raw JSON is retained as `cubic-review.json`.

## 2. Correction and verification

Both fixture tests are now ignored in ordinary runs and require every fixture variable when explicitly selected. Their native invocation uses `--ignored` and is recorded in [`../native/macos/archive-status-ignored-tests-invocation.md`](../native/macos/archive-status-ignored-tests-invocation.md). Both tests passed against the authorized Mac FAT32 image, and each output passed independent exact-inventory and source-stream readback.

## 3. Post-correction review identity

| Property | Value |
| --- | --- |
| Worktree HEAD | `72fefd4fa93031da5bbf0a599b169dbf479ecd72` |
| HEAD tree | `7c9ee8017032a3d4ba1fcf62718c56fb7d89078a` |
| Review-time source and guide diff | `git diff --binary HEAD` before candidate evidence was staged, SHA-256 `170bcc481469eee15baa586100ecdac48de995b44af2316bc1d9bc2e8e8b87d8` |
| Result | [`cubic-review-post-correction.json`](cubic-review-post-correction.json), SHA-256 `4c5b1bdc32ffece2c1ae0cabe9421ff6ae09bf96ea2261d1da0e953ce4d97ace` |

## 4. Post-correction local review

`cubic review --json` ran after the correction. The JSON contains no findings. Cubic reported repository context as unavailable with the reason `no GitHub origin remote`. The checkout does have `origin` configured as `git@github-wop:whatobiplays/NSCB.git`, and GitHub CLI authentication resolves to `whatobiplays`; the report describes Cubic's repository-context lookup, not a missing Git remote. This did not affect the local review result.

## 5. Final staged review and disposition

The staged candidate review is retained at [`cubic-review-final-staged.json`](cubic-review-final-staged.json), SHA-256 `dd93d733a27d0979b2685f2ce9cb7ef83aac3e49dc936290c7ab6bfd74f892bd`. It reviewed the 72fefd4-based staged patch with SHA-256 `e22e028c73dd2bf170321edaf7b81f63fa2520895a80ae988b0b52a495abc684`; the `src/cli.rs` source diff is `3c5fa77758060b0f58e1921c8bf8e1e7ecde475e74f8a136ffd502e4c36cb816`.

Cubic raised P2 at the native test precondition `!bundle.exists()`, describing a race in which another process could create the destination after that check. The production path reserves the outer directory atomically with `create_directory_exclusive` before writing: POSIX uses `mkdirat`, and Windows opens the child with exclusive create semantics. An entry that wins the race causes reservation to fail and maps to `DestinationConflict`; the implementation does not open or write into the competitor's directory. The test precondition rejects an already-occupied fixture path, while the production reservation handles a later collision.

**Disposition: disputed; no source change.** The finding's proposed TOCTOU overwrite is prevented by the production reservation path. The review does not identify a defect in that path. The full staged whitespace check also reports trailing spaces and CRLF in preserved native console captures; the scoped source and canonical-guide check passes. Those raw evidence bytes were left unchanged.

The follow-up local review output is retained at [`cubic-review-after-disposition.json`](cubic-review-after-disposition.json). It reports no issues and the same unavailable repository-context lookup. The checkout's configured `origin` and authenticated GitHub account were verified separately.

## 6. Final staged review

The final staged review ran against patch SHA-256 `cdd4b19459a5887b2862b5483f9d93f675a9e51c42aff1a899b846bbeedf2f61`. Cubic repeated a P2 at `src/cli.rs:7631`, describing the native JSONL fixture's destination check as an overwrite risk. The test fails when the destination is already present. If a competing process creates it after that check, the production path's exclusive outer-directory reservation fails with `DestinationConflict` before writing into the competing directory. This is the same disputed TOCTOU concern recorded above; no validated defect or source change resulted. Raw output: [`cubic-review-final-head.json`](cubic-review-final-head.json).
