# F486 native FAT32 reruns

The production binary remained candidate `f486ec06e1380d7ff135932ff05f788aac0ccf18`. Its SHA-256 matched the maintained value on each target. All three runs used the same independently generated 4 GiB source, SHA-256 `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`.

| Target | Fixture identity | Split and resolve | Receipt and archive result | Independent readback |
| --- | --- | --- | --- | --- |
| macOS ARM64 | FAT32 UUID `EA89EC7F-F34B-3AF5-A65E-AAB3A456FA2F`, mounted at the recorded file-backed image path; process UID 501. | Both exited 0. Publication state was `source_backed_qualified`. | Attribution `confirmed_after_issue_attempt`; commit `confirmed_committed`; archive attribute status `external_finalization_required`. | Exit 0; source, reconstructed stream, ordered segments, and manifest matched. |
| Linux x86_64 | `vfat` UUID `6B82-500B`, `/dev/loop28`, backed by `/home/daniel/nscb-fat32-a2.7q6co7/fixture.img`; process UID 1000. | Both exited 0. Publication state was `source_backed_qualified`. | Attribution `confirmed_after_issue_attempt`; commit `confirmed_committed`; archive attribute status `unqualified_platform`. | Exit 0; source, reconstructed stream, ordered segments, and manifest matched. |
| Windows x86_64 | G: FAT32, label `NSCB`, serial `1ED8-A8D8`; account `OBIGAMING\nscb-test` was not an administrator. | Both exited 0. Publication state was `source_backed_qualified`. | Attribution `confirmed_after_issue_attempt`; commit `confirmed_committed`; archive attribute status `set`. | Exit 0; source, reconstructed stream, ordered segments, and manifest matched. |

The per-target directories retain preflight and postflight records, command outputs, standalone readback JSON, output inventories, and the native executable. The macOS and Windows runs also retain their transaction journal. The Apex journal was copied after the run from the exact path reported by `split-result.json`; its length was 47,519 bytes. The Windows journal was copied from the path reported by `split-result.json`; its length was 57,966 bytes.

These runs establish the positive 4 GiB publication path on the three fixtures. They do not cover native alias conflicts, negative FAT identification, cancellation and interruption boundaries, capacity failures, short writes, readback mismatch injection, process loss, or disconnection. The fresh ARM64 workflow run and its standalone readback report are still pending.
