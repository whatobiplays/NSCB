# Split set compatibility

Split output has a canonical layout and two legacy layouts. Canonical output remains the default. Select a layout with `nscb split <source> [bundle-directory] --layout canonical|legacy-xc|legacy-ns`.

## Supported layouts

Canonical output keeps its existing member naming, manifest, and rename behavior. New canonical transactions continue to write journal version 1.

`legacy-xc` writes `.xcN` members for an XCI source. Eligibility requires valid XCI container structure and inspection of every partition member for NCZ evidence. NCZ data and malformed NCZ structures are rejected. An unsupported nested NCA filesystem profile alone does not establish compression, so it does not make an otherwise valid XCI ineligible. Global content recognition remains unchanged.

`legacy-ns` writes `.nsN` members for a PFS0 source with no established NCZ compression. The source extension is used for member naming; it does not determine the content family.

Legacy manifests use schema version 2 and require a local trust receipt before resolution. Member stems must match the inner split-directory basename. Moving the outer bundle preserves resolution when the inner directory and declared members remain intact. Canonical version 1 retains its existing directory-and-sidecar rename behavior.

The producer supports at most ten legacy members, numbered 0 through 9. The trusted resolver supports numbered members through 99. Virtual readers expose the concatenated source bytes exactly, including reads and seeks across member boundaries. Recovery validates layout-specific journal member names before publishing or recovering files.

Canonical version 2 journal records are rejected. The repository has no canonical version 2 writer, fixture, or established compatibility requirement. New canonical transactions continue to emit version 1 records.

## Verification in the repository

The regression suite covers canonical defaults and layout selection, deterministic member naming, producer limits, trusted resolution through index 99, exact-byte virtual reads, inner-directory stem checks, outer-bundle relocation, NCZ evidence, malformed XCI structures, trust revocation, and layout-specific recovery and failure injection. The tests live in `src/split_manifest.rs`, `src/split_operation.rs`, `tests/input_resolution.rs`, `tests/split_operation.rs`, and `tests/split_resolution.rs`.

## Limits

Compatibility with the external NSC_BUILDER v0.99 join path remains unverified. Release qualification must compare reconstructed bytes against the original source for both legacy layouts. The required Windows consumer qualification record is maintained separately from this implementation documentation.

Direct FAT32 transfer and physical-device qualification are also separate work. This document does not claim that either has passed.
