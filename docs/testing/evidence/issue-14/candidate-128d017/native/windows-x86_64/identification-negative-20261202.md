# Windows native filesystem identification tests

- **Candidate:** `128d01781cdcf7fe77f9b9114306fd3c049169a3`
- **Host:** OBIGAMING, Windows x86_64
- **Account:** `OBIGAMING\nscb-test` (`IsAdministrator=false`)
**Capture:** 2026-12-02 Pacific Time; identity records timestamped 2026-12-03 UTC

## Result

Windows mounted all four disposable VHDX volumes. The ordinary-user run queried each volume before and after the NSCB attempt using `GetVolumeInformationW`, `GetVolumeNameForVolumeMountPointW`, and `GetDiskFreeSpaceW`. The recorded volume identity and root inventory were unchanged by each attempt. NSCB returned `error/unsupported_capability`, exit code 3, for every volume. Each root retained its pre-existing `System Volume Information` directory. These are NSCB rejection results; Windows accepted and mounted each filesystem.

Windows reports the filesystem name `FAT` for both FAT12 and FAT16. The native cluster count distinguishes these fixtures: 2,980 clusters on I: and 32,152 on J:. Microsoft's FAT specification classifies counts below 4,085 as FAT12 and counts from 4,085 through 65,524 as FAT16. The cluster geometry came from an ordinary-user `GetDiskFreeSpaceW` call and is recorded with each run.

| Drive | Volume GUID path | Label and serial | Native filesystem | Cluster geometry | Cluster-addressable bytes | NSCB result |
| --- | --- | --- | --- | --- | ---: | --- |
| I: | `\\?\Volume{b5fda340-0000-0000-0000-010000000000}\` | `NSCB12`, `c42a1bf2` | FAT, FAT12 by cluster count | 2,980 × 1,024 B (512 B sectors × 2) | 3,051,520 | `unsupported_capability`, exit 3 |
| J: | `\\?\Volume{b5fda0be-0000-0000-0000-010000000000}\` | `NSCB16`, `8e2ad669` | FAT, FAT16 by cluster count | 32,152 × 2,048 B (512 B sectors × 4) | 65,847,296 | `unsupported_capability`, exit 3 |
| K: | `\\?\Volume{b5fda0bb-0000-0000-0000-010000000000}\` | `NSCBEX`, `662bbd85` | exFAT | 16,080 × 4,096 B (512 B sectors × 8) | 65,863,680 | `unsupported_capability`, exit 3 |
| L: | `\\?\Volume{b5fda0b7-0000-0000-0000-010000000000}\` | `NSCBNT`, `5e2c829a` | NTFS | 16,111 × 4,096 B (512 B sectors × 8) | 65,990,656 | `unsupported_capability`, exit 3 |

The archived script calls the three Win32 APIs as `OBIGAMING\nscb-test`; it does not elevate NSCB or alter volume permissions. Microsoft documents the [filesystem and volume fields](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationw), [volume GUID lookup](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumenameforvolumemountpointw), and [cluster geometry outputs](https://learn.microsoft.com/en-us/windows/desktop/api/fileapi/nf-fileapi-getdiskfreespacew). The [Microsoft FAT specification](https://www.scs.stanford.edu/~zyedidia/docs/_other/fat.pdf#page=15) defines the variant thresholds.

## Candidate and input binding

- NSCB executable SHA-256: `a3c70e78f56c5797379bd14002f26170c9c8bacf8429e9220c885e5bfe6a41a6`
- Source fixture: 2,097,152 bytes; SHA-256 `5647f05ec18958947d32874eeb788fa396a05d0bab7c1b71f112ceb7e9b31eee`
- All four identity-bound run records report `IdentityUnchanged=true` and `NamespaceUnchanged=true`.
- The identity probe script SHA-256 is `e9c84a7548c9db2588624dc3fa16afcd5232fef211641d2cc30ef556bcde1a4e`. It records the candidate, account, source and executable hashes, native identity before and after, exit status, structured result, and before/after inventory.
- The 33 identity-bound raw files (29,528 bytes) were copied from Windows and verified file by file against the originals. The external archive record `native/windows-x86_64/identification-negative-20261202/copy-verification-native-identity-20261203.json` lists each size and SHA-256.
- The initial 21-file capture remains preserved and was independently rechecked against its Windows originals. The external archive record `native/windows-x86_64/identification-negative-20261202/copy-verification-candidate-128d017.json` lists each size and digest.

Raw evidence is retained in the external candidate archive under `native/windows-x86_64/identification-negative-20261202/`. The archive manifest binds the scripts, results, and copy-verification records.
