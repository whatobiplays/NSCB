# F486 disposable fixture cleanup

On 2026-12-01, the owner authorized removal of the earlier F486 output bundles to make room for fresh 4 GiB runs. Each cleanup rechecked the destination identity and removed only the named bundle after confirming its contents.

| Target | Verified fixture | Removed path | Contents and reclaimed space |
| --- | --- | --- | --- |
| macOS | FAT32, UUID `EA89EC7F-F34B-3AF5-A65E-AAB3A456FA2F`, mounted at `/Users/daniel/.codex/worktrees/issue-14-direct-fat32-publication/NSCB/target/issue14-native-qualification-d11a23f/mount` | `nscb-f486ec06.bundle` under that mount | `qualification-source.nsp/00`, `qualification-source.nsp/01`, and `qualification-source.nsp.nscb-split.json`; 4,294,967,822 file bytes. Available space rose from 4,277,075,968 to 8,572,055,552 bytes. |
| Apex Linux x86_64 | `vfat`, UUID `6B82-500B`, mounted from `/dev/loop28` at `/home/daniel/nscb-fat32-a2.7q6co7/mount`; the loop device used `/home/daniel/nscb-fat32-a2.7q6co7/fixture.img`. The command ran as UID 1000. | `/home/daniel/nscb-fat32-a2.7q6co7/mount/nscb-f486ec06.bundle` | The same two segments and manifest; 4,294,967,822 file bytes. Available space rose from 4,278,104,064 to 8,573,083,648 bytes. |
| OBIGAMING Windows x86_64 | G: was FAT32, label `NSCB`, serial `1ED8-A8D8`. The authenticated `OBIGAMING\nscb-test` process was not an administrator. | `G:\NSCB-D14-f486ec06.bundle` | The same two segments and manifest; 4,294,967,822 file bytes. The fresh run's preflight recorded 8,371,650,560 bytes free before publication. |

The removed bundles were the only fixture data deleted. The prior inventories, command results, independent readback reports, transaction journals, receipt records, and qualification scripts remain under `native/macos/raw/`, `native/linux-x86_64/raw/`, and `native/windows-x86_64/raw/`. The fresh run artifacts are under `native/rerun-61598569c6587357/`. The three new readbacks match the original source and manifest. No source fixture, binary, historical report, or journal was removed. Apex remained file-backed throughout; the physical microSD card and `/boot/efi` were not accessed.
