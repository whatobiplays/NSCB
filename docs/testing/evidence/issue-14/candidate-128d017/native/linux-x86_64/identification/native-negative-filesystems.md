# Linux x86_64 filesystem rejection

The owner mounted four disposable loopback images read-only on Apex. The kernel accepted all four mounts, so these are NSCB rejection results, not native mount failures.

| Image | Mount ID and device | Kernel type | `statfs` geometry | NSCB result |
| --- | --- | --- | --- | --- |
| FAT12 | 261, `/dev/loop26` | `vfat` | magic `0x4d44`, 8,192-byte blocks, 2,043 blocks | `unsupported_capability`, exit 3 |
| FAT16 | 7117, `/dev/loop40` | `vfat` | magic `0x4d44`, 2,048-byte blocks, 32,695 blocks | `unsupported_capability`, exit 3 |
| exFAT | 7156, `/dev/loop41` | `exfat` | magic `0x2011bab0`, 4,096-byte blocks, 15,872 blocks | `unsupported_capability`, exit 3 |
| ext4 | 7195, `/dev/loop42` | `ext4` | magic `0xef53`, 4,096-byte blocks, 14,325 blocks | `unsupported_capability`, exit 3 |

NSCB ran as UID 1000. Each case used its own home directory and destination path. FAT12, FAT16, and exFAT destination roots were empty before and after execution. The ext4 image contained `lost+found` before the probe; it remained unchanged. No output, lock, or journal appeared on the mounted volumes. The only home-directory entries created by startup were `config.lock` and `config.toml`; no trust store, receipt, or history file appeared.

The probe used executable SHA-256 `1044be169b806e6c142799063c2408d41dd350973f6986c5d1958abcccaa8c03` and the 65,536-byte source with SHA-256 `7daca2095d0438260fa849183dfc67faa459fdf4936e1bc91eec6b281b27e4c2`. The executable came from base `128d01781cdcf7fe77f9b9114306fd3c049169a3` with test-only source diff `fdd77db19d28caab4089df727a1a4dff9b90c78f64129ec1b38062c6bdf6bee6`. The final correction diff is also test-only and does not touch Linux filesystem identification; the run is therefore relevant to that unchanged production path, but it is not a binary rebuilt from the final source diff.

The raw probe record is retained outside the worktree at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/native/linux-x86_64/identification/native-negative-probe-20261202.txt` (SHA-256 `ae0312d6970fa2a732e3638521ab563adbdfeb1639289e6fe6ec397642b4dd85`). The original image signatures are recorded in the neighboring archive file `negative-image-signatures-20261202.txt`.

The separate ambiguous-geometry probe and the missing-mount-ID and mount-replacement cases are recorded in [the Linux identification reports](ambiguous-geometry.md) and [the missing-mount-ID evidence](missing-statx-mnt-id/README.md). These Linux results do not complete the exact-candidate macOS and Windows cases in TAC-D1.
