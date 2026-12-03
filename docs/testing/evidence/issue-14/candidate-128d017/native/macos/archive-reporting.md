# Archive attribute reporting qualification

This run verifies that the exact native status `attribute_read_failed` survives the human CLI, public JSON, JSONL, and standalone history after a child process reopens the database.

The final rerun used the source diff from candidate `128d01781cdcf7fe77f9b9114306fd3c049169a3`. Its source-only diff SHA-256 was `fdd77db19d28caab4089df727a1a4dff9b90c78f64129ec1b38062c6bdf6bee6`.

## Fixture

The final writable 512 MiB FAT32 image is a fresh copy of the existing file-backed `fat32-readonly.dmg`. The original and the first reporting-test copy were left unchanged. The final copy was mounted at `native/macos/archive-reporting-128d017/mount-final` as `/dev/disk20s1`, with the OS reporting MS-DOS FAT32 and read/write access.

The synthetic source is 131,072 bytes with SHA-256 `2af5d3dffc8442daccee445639ed726c2148eb693ee20407214076bc65c14fc3`. The original image SHA-256 was `4b7bb865393ff79d13bf25d525702609d186dc40cdaee4bc6a442b6be7f8d3d2`. The final image SHA-256 after the tests completed and the image was detached is `d958622e6d220ce9617c30e8c644084178d1eba4b3e2325b852e1c64d1b03716`.

## Results

| Path | Result | Assertion |
| --- | --- | --- |
| Human CLI | PASS, 1 test | Output contains `archive attribute: attribute_read_failed`. |
| Public JSON | PASS, 1 test | Terminal result has `split_archive_attribute_status: attribute_read_failed`. |
| JSONL | PASS, 1 test | The final `job.result` record has `split_archive_attribute_status: attribute_read_failed`. |
| Standalone history | PASS, 1 test | A child process reopened the history database and verified the same status. |

The history report records `state=succeeded`, `split_publication_state=source_backed_qualified`, `split_receipt_commit=confirmed_committed`, and 39,025 retained bytes. The database copied after the child-process restart is 143,360 bytes with SHA-256 `0acf2397c836dfaabb7dd3435d34ef97a8ac20af083eb05f437312c4fa963e06`. Its archived path is `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/native/macos/archive-reporting-128d017/history-final/history-after-restart.sqlite3`. The captured result is at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/native/macos/archive-reporting-128d017/history-final/history-run.json`.

Final raw test logs, the image copy, source fixture, history database, and test report remain outside the implementation worktree under `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/native/macos/archive-reporting-128d017/`. The result index is `archive-reporting-results-final.json` (SHA-256 `e9194323a24a53062b16c6d7d5a6b62c917e6b4a33c83ab865ebfa9a04cce2f0`). The earlier run against source diff `8ef2557d…` remains archived separately and is not substituted for this final rerun.

The fault injector is available to the debug test harness so the reporting path can be exercised without manufacturing a filesystem failure. A downstream debug-profile consumer compiled against the hook. The same consumer failed to compile under `--release` because the method is absent when debug assertions are disabled. There is no CLI switch or environment-variable injection path.
