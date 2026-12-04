# Linux ambiguous-geometry rejection

On 2026-12-02, the ordinary Apex account (UID 1000) ran candidate 128d017 against the disposable FAT32 image mounted at `/home/daniel/nscb-issue14-a2-native/mount-ambiguous`.

The mount was ID 6452 on `/dev/loop36`. Linux reported vfat magic `0x4d44`, 512-byte blocks, and 64,496 total blocks, which is too small to distinguish FAT32 safely from FAT16. The candidate returned `unsupported_capability` with exit code 3 before creating a bundle, journal, lock entry, or trust record. The destination inventory was empty before and after the call.

The executable SHA-256 was `1044be169b806e6c142799063c2408d41dd350973f6986c5d1958abcccaa8c03`. It was built from the 128d017 worktree with source-only diff SHA-256 `fdd77db19d28caab4089df727a1a4dff9b90c78f64129ec1b38062c6bdf6bee6`; the diff adds test-only checkpoints and regressions. The 65,536-byte probe source SHA-256 was `7daca2095d0438260fa849183dfc67faa459fdf4936e1bc91eec6b281b27e4c2`.

The copied run record and its hashes are in the external evidence archive at `native/linux-x86_64/identification/ambiguous-geometry-20261202/`. The source fixture remains mounted and unchanged. The additional FAT12, FAT16, exFAT, and ext4 cases are now recorded in [the negative-filesystem report](native-negative-filesystems.md): the kernel mounted each image read-only, then NSCB rejected it without changing the destination inventory.
