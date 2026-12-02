# Native archive-status CLI invocation

## 1. Candidate and fixture

| Property | Value |
| --- | --- |
| Candidate source revision | `72fefd4fa93031da5bbf0a599b169dbf479ecd72` |
| Candidate tree | `7c9ee8017032a3d4ba1fcf62718c56fb7d89078a` |
| Source | `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-72fefd4/native/macos/history-restart/history-source.nsp` |
| Source length and SHA-256 | `2,097,152`; `15d80ba308304e391a817479e20a3922787105dfdff12e2251e83d80f8c32195` |
| Destination filesystem | `/dev/disk19s1`, `MS-DOS FAT32`, volume `NSCB-D14`, `Disk Image` protocol |
| Mount | `/Users/daniel/.codex/worktrees/issue-14-direct-fat32-publication/NSCB/target/issue14-native-qualification-d11a23f/mount` |
| Ordinary user | `daniel` |
| Expected status | `external_finalization_required` |

The fixture is the authorized disposable file-backed image. No physical removable media was used.

## 2. Test invocation

The tests ran as part of the pinned Rust 1.98.1 / LLVM 22.1.8 all-features, all-targets coverage command:

```text
cargo-llvm-cov llvm-cov --all-features --all-targets --locked --no-clean --json
```

The environment included `RUST_TEST_THREADS=1` and these test-specific values:

| Variable | Value |
| --- | --- |
| `NSCB_TEST_DIRECT_SPLIT_JSONL_SOURCE` | the source path in the fixture table above |
| `NSCB_TEST_DIRECT_SPLIT_JSONL_BUNDLE` | `<mount>/H72FJNL5` |
| `NSCB_TEST_DIRECT_SPLIT_JSONL_ARCHIVE_STATUS` | `external_finalization_required` |
| `NSCB_TEST_DIRECT_SPLIT_HUMAN_SOURCE` | the source path in the fixture table above |
| `NSCB_TEST_DIRECT_SPLIT_HUMAN_BUNDLE` | `<mount>/H72FHUM4` |
| `NSCB_TEST_DIRECT_SPLIT_HUMAN_ARCHIVE_STATUS` | `external_finalization_required` |

Both tests ran and passed:

1. `cli::split_cli_tests::split_cli_human_output_preserves_native_archive_attribute_status`
2. `cli::split_cli_tests::split_cli_jsonl_preserves_native_archive_attribute_status`

The output bundles independently matched the source, ordered segment, manifest, reconstructed stream, and exact inventories. Both reports show only `history-source.nsp` and `history-source.nsp.nscb-split.json` in the outer bundle and only `00` in the inner Split directory. Each deterministic report has SHA-256 `4b150f44827d66ba21a2fc828de5b018548b634b01e55df33061249d87917764`.

## 3. Limits and failed invocation

The passing native invocation observed `external_finalization_required` from a successful Split. It does not establish end-to-end CLI or restarted-history propagation of `attribute_read_failed`; that acceptance case remains UNVERIFIED.

An earlier pinned attempt supplied `/home/daniel/...` destinations from Apex to the macOS tests. Both tests returned exit code 3, and no output was created on the Mac fixture. That failed log remains at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-72fefd4/coverage/coverage-pinned.log` with SHA-256 `495c64dc461472e18bd31287f9174e07a80bad273db37484e3ff4bb64a8ba0ad`. The corrected invocation used the Mac mount paths shown above.
