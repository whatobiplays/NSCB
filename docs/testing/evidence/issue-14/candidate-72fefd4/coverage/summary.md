# Candidate 72fefd4 coverage record

## 1. Post-correction result

The pinned `cargo-llvm-cov` all-features, all-targets run completed with exit code 0 on production base revision `72fefd4fa93031da5bbf0a599b169dbf479ecd72`, tree `7c9ee8017032a3d4ba1fcf62718c56fb7d89078a`, and the test-only `src/cli.rs` working diff SHA-256 `3c5fa77758060b0f58e1921c8bf8e1e7ecde475e74f8a136ffd502e4c36cb816`. No production source changed in that diff.

| Measure | Result |
| --- | ---: |
| Test targets with result records | 34 |
| Passed | 1,515 |
| Failed | 0 |
| Ignored | 6 |
| Function coverage | 83.73% (5,286 / 6,313) |
| Line coverage | 89.48% (72,952 / 81,532) |
| Region coverage | 88.60% (112,721 / 127,221) |

The two environment-backed native CLI tests are ignored in this all-target run. They were selected explicitly with `--ignored`; both passed on the Mac FAT32 image, then passed independent readback. See [`../native/macos/archive-status-ignored-tests-invocation.md`](../native/macos/archive-status-ignored-tests-invocation.md).

## 2. Toolchain and current raw evidence

Rust `1.98.1` and LLVM `22.1.8` were pinned explicitly through `RUSTUP_TOOLCHAIN`, `RUSTC`, `RUSTDOC`, `RUSTFMT`, `LLVM_COV`, `LLVM_PROFDATA`, and `PATH`. The post-correction target directory was new; earlier profiles and target directories were left intact.

| Artifact | Durable path | SHA-256 |
| --- | --- | --- |
| LLVM coverage JSON (94 MiB) | `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-72fefd4/coverage/coverage-post-ignore.json` | `8e88947f5a0f814af550bca024d95ca8dc238a23c13c07110c88a234a5c92d31` |
| Full test and coverage log (149 KiB) | `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-72fefd4/coverage/coverage-post-ignore.log` | `70937cc69264fbf97162f0c1a740e9e07a8a1b23be15b76c79d922aa1cf651c7` |
| Explicit native CLI run log | `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-72fefd4/native/macos/archive-status-ignored-tests.log` | `73a25012a4e0f6ca85bc7f5a23d79b6964c5c2efb777188de13e10b5129ea258` |

## 3. Preserved earlier attempts and measurement

The earlier pre-ignore all-target run reported 1,517 passed tests, 0 failed, and 4 ignored across 34 targets, with 83.86% function, 89.64% line, and 88.77% region coverage. Its raw report and log remain at `coverage-pinned-corrected.json` and `coverage-pinned-corrected.log`; they apply to the earlier test source and are historical now.

| Earlier artifact | Durable path | SHA-256 |
| --- | --- | --- |
| Pre-ignore LLVM JSON | `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-72fefd4/coverage/coverage-pinned-corrected.json` | `27295c0450991d889ee3e10e713db53b9728711490e6ab8512c20a3012dcf358` |
| Pre-ignore log | `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-72fefd4/coverage/coverage-pinned-corrected.log` | `3b7b1022108435145b3bfa139349a4c5c56c8c2f612bc14d81c41d2bb05f31a4` |
| Wrong-path test invocation | `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-72fefd4/coverage/coverage-pinned.log` | `495c64dc461472e18bd31287f9174e07a80bad273db37484e3ff4bb64a8ba0ad` |
| Profile-format mismatch | `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-72fefd4/coverage/coverage-rerun.log` | retained in the same durable directory |

The earlier failed runs and raw profiles remain untouched. Final-head coverage is still required after commit.
