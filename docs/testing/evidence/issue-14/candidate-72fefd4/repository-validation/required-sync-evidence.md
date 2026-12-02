# Direct FAT32 synchronization evidence

## 1. Required calls

The production path in `src/split_operation/direct_fat32.rs` requests these synchronization operations before it can issue a receipt:

1. Each segment file is written, checked against the bound mount, then passed to `sync_direct_file` (`1602`). That helper calls `File::sync_all` (`4460-4471`).
2. After segment verification, the inner Split directory, outer bundle directory, and destination parent are synchronized in that order (`1673-1682`).
3. The manifest is written and synchronized as a file (`1726`), then the outer bundle and destination parent are synchronized (`1738-1746`).
4. After archive finalization, the inner Split directory, outer bundle, and destination parent are synchronized again (`1941-1950`). The code then verifies the output contents before continuing toward receipt issuance.
5. Journal updates synchronize the journal file and its parent directory (`src/split_operation/direct_fat32.rs:3230-3245`).

`sync_directory` checks that the open handle still identifies the expected path before and after synchronization. Unix calls `File::sync_all` on the directory handle. Windows opens the directory for synchronization and calls `sync_all` (`4433-4448`).

## 2. Failure handling and tests

The deterministic `direct_injected_sync_errors_preserve_unqualified_output_without_issuing_receipts` test covers required file and directory sync failures. `attribute_failure_and_required_sync_failure_remain_distinguishable` injects `attribute_read_failed` together with the required finalization-directory sync failure. It asserts `PublicationUncertain`, preserves the archive status, leaves receipt commit `NotAttempted`, reports `CompleteUnreceipted`, and retains the affected artifacts.

These tests exercise the injected call boundaries and failure outcomes. They do not trace the native kernel calls on every target and do not prove survival of physical power loss. Those remain separate limits in TAC-D5 and Issue #47.
