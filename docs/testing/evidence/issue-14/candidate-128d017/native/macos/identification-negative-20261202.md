# macOS filesystem rejection results

The probes used the release executable built from candidate `128d01781cdcf7fe77f9b9114306fd3c049169a3` plus test-only source diff `6f335778003fd402e775820384932f22458b3b379f09478fe9f8018f40cdf80f`. Its SHA-256 is `bd9042e3dbb157def0f0d9e4109506dba76a1915999f7fbb174ceb2d96d0b843`. The reviewed diff does not change the production publication path.

Each disposable image was attached read-only using macOS Disk Images. The OS mounted all five images. NSCB then returned `unsupported_capability` with exit 3 for each case. The destination inventory was identical before and after each probe. `.fseventsd` entries on FAT12, FAT16, exFAT, and HFS+ were present before NSCB ran; the read-only FAT32 volume was empty before and after.

| Image | macOS filesystem | Device | Volume UUID | OS mount | NSCB |
| --- | --- | --- | --- | --- | --- |
| FAT12 | MS-DOS FAT12 | `/dev/disk21s1` | `4EB20729-A77B-331A-B874-2E9CAA2F4052` | Accepted, read-only | `unsupported_capability`, exit 3 |
| FAT16 | MS-DOS FAT16 | `/dev/disk22s1` | `1424A445-77FF-311E-BC9C-2B0DF4D59503` | Accepted, read-only | `unsupported_capability`, exit 3 |
| exFAT | ExFAT | `/dev/disk23s1` | `5F9E9F0D-AA1E-372A-9D05-550966AD6065` | Accepted, read-only | `unsupported_capability`, exit 3 |
| HFS+ | HFS+ | `/dev/disk24s1` | `00DD9F8C-3970-3E7B-B45A-C23FD6A6A1D3` | Accepted, read-only | `unsupported_capability`, exit 3 |
| FAT32, read-only | MS-DOS FAT32 | `/dev/disk25s1` | `33FDD6BC-7615-375C-B7B4-B912300D4CBC` | Accepted, read-only | `unsupported_capability`, exit 3 |

The source was 65,536 bytes with SHA-256 `7daca2095d0438260fa849183dfc67faa459fdf4936e1bc91eec6b281b27e4c2`. The corrected machine-readable record and raw mount output are archived at `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/native/macos/identification-final-20261202/`. The initial `stat -f` capture was malformed; the archive's `capture-correction.md` identifies the affected files and corrected sources for filesystem identity. No native macOS mount rejection occurred.
