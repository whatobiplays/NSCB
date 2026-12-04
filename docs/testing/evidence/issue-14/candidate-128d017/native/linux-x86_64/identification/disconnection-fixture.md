# Linux x86_64 disposable mount status

Apex mount and loop-device identity were rechecked read-only on 2026-12-02 as UID 1000. All three file-backed FAT32 mounts remained present, read/write, and mapped to the expected images:

| Mount ID | Device and backing image | Capacity and current state |
| ---: | --- | --- |
| 6415 | `/dev/loop35`, `second-source.img` | 8 GiB image; 4,261,150,720 bytes free; existing 4 GiB output remains on the volume. |
| 6452 | `/dev/loop36`, `ambiguous.img` | 32 MiB image; 64,496 blocks of 512 bytes; candidate rejection is recorded separately. |
| 6489 | `/dev/loop37`, `disconnect.img` | 512 MiB image; 535,797,760 bytes free; still mounted. |

The loop mappings report offset 0, no size limit, and read/write mode. The full `findmnt`, `df`, `stat -f`, and `losetup` capture is archived at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/native/linux-x86_64/identification/current-mount-recheck-20261202.txt` (SHA-256 `a7167bb2b4f341130feb63794f7968e1952ca6a8a853e4dc991864f7110e81f9`).

No volume was disconnected. Loop37 therefore does not satisfy the interruption or disconnection case. No forced unmount, lazy unmount, loop detach, or write to the physical microSD was performed. The 4 GiB output on loop35 was preserved; its current free space is insufficient for another 4 GiB output plus filesystem overhead.
