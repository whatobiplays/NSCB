# Missing Linux mount-ID capability

The production binary was candidate `128d01781cdcf7fe77f9b9114306fd3c049169a3`, SHA-256 `1044be169b806e6c142799063c2408d41dd350973f6986c5d1958abcccaa8c03`. It ran as UID 1000 on Apex against the file-backed FAT32 fixture mounted at ID 6489 from `/dev/loop37`.

The external `LD_PRELOAD` shim delegates to libc `statx`, then clears `STATX_MNT_ID_UNIQUE` from the response for the descriptor-bound empty-path request. The host kernel supplies this bit during ordinary calls. This run tested the missing-bit response through deterministic API injection. The shim source and production result are retained in this directory; the compiled shim and full run archive are listed in the external evidence manifest.

NSCB returned `unsupported_capability` with exit code 3. The requested output remained absent, the isolated XDG state directory contained no files, and the mounted fixture had no entries. The run exercised the production rejection path without creating a bundle or receipt. It does not establish behavior on a kernel that lacks the capability natively.
