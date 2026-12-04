# Apex Linux x86_64 preflight

Read-only recheck on 2026-11-30 confirmed the designated fixture identity:

| Field | Observed value |
| --- | --- |
| SSH host alias | `apex` |
| Ordinary account UID | `1000` |
| Mount | `/home/daniel/nscb-fat32-a2.7q6co7/mount` |
| Device | `/dev/loop28` |
| Backing file | `/home/daniel/nscb-fat32-a2.7q6co7/fixture.img` |
| Mounted filesystem | `vfat` |
| Filesystem UUID | `6B82-500B` |
| Total bytes | `8,573,161,472` |
| Available bytes | `4,277,960,704` |
| Existing bundle | `nscb-issue14-143c304-apex.bundle` |

A fresh C3 output needs 4,294,967,296 segment bytes and a 526-byte manifest, before filesystem allocation and transaction metadata. Available space is short by at least 17,007,118 logical bytes. The existing bundle and fixture image remain intact. No C3 production write was attempted on Apex, and no physical microSD or `/boot/efi` path was accessed.

The C3 Linux x86_64 binary build passed in workflow run `46483032064`, job `142075148848`. Artifact `15409001913` has digest `sha256:3ce27cbf89bacf6a2a2555a9d57fa733aa18fdb2ba081ff7ab5fc4e5795c1fcc`. That build result does not qualify a native production split.
