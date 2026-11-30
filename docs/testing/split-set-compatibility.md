# Split set compatibility

Split output has a canonical layout and two legacy layouts. Canonical output remains the default. Select a layout with `nscb split <source> [bundle-directory] --layout canonical|legacy-xc|legacy-ns`.

## Supported layouts

Canonical output keeps its existing member naming, manifest, and rename behavior. New APFS canonical transactions continue to write journal version 1.

`legacy-xc` writes `.xcN` members for an XCI source. Eligibility requires valid XCI container structure and inspection of every partition member for NCZ evidence. NCZ data and malformed NCZ structures are rejected. An unsupported nested NCA filesystem profile alone does not establish compression, so it does not make an otherwise valid XCI ineligible. Global content recognition remains unchanged.

`legacy-ns` writes `.nsN` members for a PFS0 source with no established NCZ compression. The source extension is used for member naming; it does not determine the content family.

Legacy manifests use schema version 2 and require a local trust receipt before resolution. Member stems must match the inner split-directory basename. Moving the outer bundle preserves resolution when the inner directory and declared members remain intact. Canonical version 1 retains its existing directory-and-sidecar rename behavior.

The producer supports at most ten legacy members, numbered 0 through 9. The trusted resolver supports numbered members through 99. Virtual readers expose the concatenated source bytes exactly, including reads and seeks across member boundaries. Recovery validates layout-specific journal member names before publishing or recovering files.

Canonical version 2 journal records are rejected. The repository has no canonical version 2 writer, fixture, or established compatibility requirement. New canonical transactions continue to emit version 1 records.

## Verification in the repository

The regression suite covers canonical defaults and layout selection, deterministic member naming, producer limits, trusted resolution through index 99, exact-byte virtual reads, inner-directory stem checks, outer-bundle relocation, NCZ evidence, malformed XCI structures, trust revocation, and layout-specific recovery and failure injection. The tests live in `src/split_manifest.rs`, `src/split_operation.rs`, `tests/input_resolution.rs`, `tests/split_operation.rs`, and `tests/split_resolution.rs`.

## Direct FAT32 production

FAT32 may report a new identity for an empty file after storage allocation. The producer keeps its exclusive-create descriptor open through readback. After receipt lookup, the writer, reopened reader, and destination path must identify the same file before completion with an active receipt or admission of a new receipt. Only DirectFat32 journal transitions may record the post-allocation identity. A matching active receipt can qualify a complete, exact reverified output under its earlier evidence. Identity mismatch fails the current operation and leaves the existing receipt unchanged.

The approved direct canonical FAT32 path reserves the final outer bundle directory exclusively and uses it as destination-local staging. Files may be visible before the transaction completes. NSCB writes and validates the existing canonical members, synchronizes them, then installs the existing manifest last. The manifest does not block external readers from seeing the reserved directory or its contents.

This provisional-visibility rule applies only to direct FAT32 publication. APFS keeps atomic staged publication. Legacy layouts keep their current naming, trust, resolution, and recovery behavior. A direct FAT32 operation reports success only after its own source-backed checks and journal completion are confirmed. It either verifies a matching active prior receipt and reports `existing_active_receipt`, or admits and confirms a new receipt and reports `confirmed_after_issue_attempt`. A prior receipt remains attributed to its earlier operation and does not prove that the current attempt finished.

Cancellation remains available through streaming, readback, manifest installation, archive finalization, synchronization, and receipt-lock acquisition. For a new receipt, `session.begin_receipt_commit()` is the admission cutoff; cancellation is rejected after admission. When a matching active receipt already exists, no new receipt commit is admitted and cancellation remains available through final verification and journal completion. Failed or interrupted FAT32 destinations are retained, and recovery is preservation-only; it cannot resume, adopt, delete, issue trust, or revoke trust.

Direct FAT32 production is required and NOT QUALIFIED until native evidence exists for macOS arm64, Windows x86_64 OBIGAMING `G:`, Linux x86_64 Apex, and Linux aarch64 `ubuntu-24.04-arm`. Checkpoint A2 capability probes do not satisfy this gate. [Canonical FAT32 Split qualification](canonical-fat32-split-qualification.md) maintains the target matrix and evidence requirements.

## Limits

Compatibility with the external NSC_BUILDER v0.99 join path remains unverified. Release qualification must compare reconstructed bytes against the original source for both legacy layouts. The required Windows consumer qualification record is maintained separately from this implementation documentation.

APFS-to-FAT32 transfer, external-consumer compatibility, and physical-device qualification remain separate gates. Their results do not establish direct FAT32 production, and direct-production results do not establish consumer interoperability.
