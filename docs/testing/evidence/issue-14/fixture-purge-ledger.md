# Disposable fixture cleanup record

The owner authorized cleanup of old qualification outputs to make room for new
4 GiB runs. On 2026-11-30, only the named old bundle directories and their
associated transaction journals were removed from the three designated
file-backed FAT32 fixtures. No source fixture, trust snapshot, physical
microSD card, or `/boot/efi` path was changed.

| Target | Fixture identity | Removed bundle | Bundle bytes | Removed journal | Journal bytes | Retained journal evidence |
| --- | --- | --- | ---: | --- | ---: | --- |
| macOS arm64 | `/dev/disk19s1`, FAT32 image, UUID `EA89EC7F-F34B-3AF5-A65E-AAB3A456FA2F` | `nscb-f2e4b34-reuse.bundle` | 4,294,967,822 | `.nscb-split-direct-a190a8365256743d6c09175a1c02aa68829cef734efde4d311159fff3053951f.journal` | 45,255 | Byte-for-byte match with `native/macos/raw/transaction-journal-reuse.bin`. |
| Linux x86_64 (Apex) | `/dev/loop28`, mounted at `/home/daniel/nscb-fat32-a2.7q6co7/mount` | `nscb-f2e4b34.bundle` | 4,294,967,822 | `.nscb-split-direct-6e71487ebbd7db56366157f1ed462db648eb61e85abbd649c900b80a74c77ab0.journal` | 47,251 | SHA-256 matched `native/linux-x86_64/raw/transaction-journal.bin`. |
| Windows x86_64 (OBIGAMING) | G:, accessed as non-administrator `nscb-test` | `NSCB-D14-f2e4b34.bundle` | 4,294,967,822 | `.nscb-split-direct-08072f7aa76b4cae42f5cd38b132064eb5e84887a438498a579c8753df187f8f.journal` | 57,468 | SHA-256 matched `native/windows-x86_64/raw/transaction-journal.bin`. |

macOS's first f2e4b34 bundle had already been removed before this cleanup.
Its output inventory, readback records, trust snapshots, and 47,301-byte
transaction-journal snapshot remain in the candidate evidence directory. That
earlier fixture journal was not re-read for a checksum comparison during this
cleanup.

The deleted bundle bytes are not retained. Their exact file sizes, manifest
hashes, segment hashes, and independent logical-stream readback records remain
in the candidate evidence. No required record is known to have been lost. This
manual cleanup was authorized for these disposable fixtures and grants no
deletion authority to production recovery.

After cleanup, available space was 8,572,104,704 bytes on the macOS image,
8,573,132,800 bytes on Apex, and 8,371,798,016 bytes on G:. The ordinary
OBIGAMING account's Administrators SID was absent. The account could query
volume free space; elevated volume metadata access remained denied.
