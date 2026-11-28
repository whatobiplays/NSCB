# Canonical Split sets and FAT32 transfer

## Implemented behavior

The canonical Split layout stores a selected byte stream in contiguous, two-digit members beside a `*.nscb-split.json` manifest. The default producer keeps the established canonical naming and local trust-receipt behavior. The production segment limit is `0xFFFF0000` bytes; one-member and multipart sets use the same manifest rules.

The producer publishes through the supported local APFS path. Its FAT32-compatible member sizes and filenames describe a portable layout; they do not mean the producer writes directly to a FAT32 volume. It also does not set the FAT32 archive attribute during publication.

## Transfer and finalization requirements

Transfer the completed bundle with ordinary filesystem APIs. Do not write raw volume data, or automatically unmount or remount a volume. For a source larger than one segment, verify the ordered member names, lengths, and hashes on the destination, then reconstruct the byte stream and compare its length and SHA-256 with the original. Confirm that unrelated files and directory attributes remain unchanged. An interrupted or incomplete transfer cannot be reported as successful.

Archive-attribute finalization applies only to the selected inner directory. A finalizer may add the archive bit when supported, must preserve other attribute bits, and must read back the result. A host-side attribute change does not establish that the target device accepts the file, prove source completeness, or create a local trust receipt.

## Status and limits

Repository tests exercise local Split production, manifest validation, publication, and recovery. They do not qualify copying to an actual FAT32 volume, Windows attribute behavior, or consumption by Horizon on a physical device. Those checks remain separate release requirements. Record the target filesystem, host and tool versions, source and output lengths and digests, ordered member inventory, finalization result, and any failed or interrupted transfer.

Canonical FAT32 transfer is independent of legacy `.xcN` and `.nsN` consumer compatibility. Passing local Split tests does not establish either external interoperability path.
