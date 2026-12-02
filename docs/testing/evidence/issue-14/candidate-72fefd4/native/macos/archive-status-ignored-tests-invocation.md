# Native archive-status tests with explicit fixture admission

## 1. Candidate and fixture

| Property | Value |
| --- | --- |
| Production base revision | `72fefd4fa93031da5bbf0a599b169dbf479ecd72` |
| Working `src/cli.rs` diff SHA-256 | `3c5fa77758060b0f58e1921c8bf8e1e7ecde475e74f8a136ffd502e4c36cb816` |
| Source | `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-72fefd4/native/macos/history-restart/history-source.nsp` |
| Source length and SHA-256 | `2,097,152`; `15d80ba308304e391a817479e20a3922787105dfdff12e2251e83d80f8c32195` |
| Destination filesystem | `/dev/disk19s1`, `MS-DOS FAT32`, volume `NSCB-D14`, `Disk Image` protocol |
| Mount | `/Users/daniel/.codex/worktrees/issue-14-direct-fat32-publication/NSCB/target/issue14-native-qualification-d11a23f/mount` |
| Ordinary user | `daniel` |
| Expected archive status | `external_finalization_required` |

This is the authorized disposable file-backed image. No physical removable media was used.

## 2. Invocation and result

The two tests carry `#[ignore = "requires an authorized native FAT32 fixture"]`. A normal test run reports them as ignored. An explicit fixture invocation without the required environment variables fails at the missing-variable assertion instead of passing without executing the checks.

The tests were run with Rust `1.98.1`, `RUST_TEST_THREADS=1`, and a dedicated durable target directory:

```text
cargo test --locked --all-features --bin nscb -- --ignored preserves_native_archive_attribute_status
```

Environment values:

| Variable | Value |
| --- | --- |
| `NSCB_TEST_DIRECT_SPLIT_JSONL_SOURCE` | the source path in the fixture table above |
| `NSCB_TEST_DIRECT_SPLIT_JSONL_BUNDLE` | `<mount>/H72FJNL6` |
| `NSCB_TEST_DIRECT_SPLIT_JSONL_ARCHIVE_STATUS` | `external_finalization_required` |
| `NSCB_TEST_DIRECT_SPLIT_HUMAN_SOURCE` | the source path in the fixture table above |
| `NSCB_TEST_DIRECT_SPLIT_HUMAN_BUNDLE` | `<mount>/H72FHUM5` |
| `NSCB_TEST_DIRECT_SPLIT_HUMAN_ARCHIVE_STATUS` | `external_finalization_required` |

Both tests passed: human CLI and JSONL. The full log is retained at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-72fefd4/native/macos/archive-status-ignored-tests.log`, SHA-256 `73a25012a4e0f6ca85bc7f5a23d79b6964c5c2efb777188de13e10b5129ea258`.

Independent readback matched the source, manifest, ordered segment, reconstructed stream, and exact inventories. Each report has SHA-256 `4b150f44827d66ba21a2fc828de5b018548b634b01e55df33061249d87917764`:

1. [`h72fjnl6-readback.json`](h72fjnl6-readback.json)
2. [`h72fhum5-readback.json`](h72fhum5-readback.json)

The only outer entries were `history-source.nsp` and `history-source.nsp.nscb-split.json`; the inner Split directory contained only `00`.

These tests establish end-to-end output only for `external_finalization_required`. They do not establish `attribute_read_failed` propagation through all public surfaces or restarted history.
