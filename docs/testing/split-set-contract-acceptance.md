# Split-set contract acceptance scenarios

These scenarios define the local implementation contract for publishing and resolving Split sets. They describe regression coverage in NSCB; they do not qualify an external consumer, direct FAT32 publication, or physical-device behavior.

## Publication and trust

- A Split request without an explicit layout selects the canonical representation.
- A completed operation records the source length and digest, ordered member names and per-member evidence, and a local trust receipt. A partially written or interrupted set is never treated as successfully qualified.
- Canonical version-1 member naming remains independent of the containing directory basename. Renaming the directory and its adjacent sidecar together preserves the existing resolution behavior.
- New canonical transactions emit journal version 1. Canonical version-2 journal records are rejected because no writer, fixture, or established compatibility requirement exists for that shape.
- Receipt lookup, revocation, unavailable state, and corrupt state remain distinct. An unsigned sidecar or a copied receipt file does not create trust on another host.

## Legacy layouts

- `legacy-xc` accepts structurally valid XCI input only when the operation finds no NCZ representation or malformed NCZ structure in any partition member. An unsupported nested NCA filesystem profile, by itself, is not compression evidence and does not make an otherwise valid XCI ineligible.
- `legacy-ns` accepts a PFS0 source only when its content has no established NCZ compression. The source extension supplies a naming stem; it does not establish the content family.
- Legacy version-2 member stems match the file stem of the inner split-directory basename. Moving the intact outer bundle preserves resolution. Renaming the inner directory without renaming its members does not satisfy the version-2 relationship.
- The producer accepts at most ten legacy members, numbered 0 through 9. The trusted resolver independently supports indexes 0 through 99.
- Canonical and legacy layouts retain their separate member-name, journal, and relocation rules. A record for one layout cannot authorize recovery under another layout's naming rules.

## Resolution and virtual reads

- Selecting any recognized member or the containing directory identifies one manifest and one logical input.
- Resolution rejects missing, duplicate, competing, malformed, unlisted Split-like, symlinked, aliased, changed, or digest-mismatched members. Unrelated metadata follows the documented inventory policy.
- The manifest and local receipt must bind the same ordered member list, member identities, total source length, and full-stream SHA-256. Fixture ground truth and hashes calculated only from the visible files are not trust evidence.
- Virtual reads and seeks return exactly the source byte stream across member boundaries, including short reads, exact-boundary seeks, EOF, and reads beginning in later members.

## Recovery and failure handling

- Recovery validates journal version, layout, declared member names, destination identity, and authoritative receipt state before completing or cleaning a transaction.
- A committed transaction can be recovered only when its journal and manifest agree on the declared members for that layout.
- Failures before trust commit do not issue a receipt. Failures with uncertain receipt or publication state preserve possibly committed or unowned data rather than deleting it.
- Missing, malformed, torn, or layout-inconsistent journals cannot authorize publication, trust issuance, or removal.
- Failure injection covers both legacy layouts for staging, publication, receipt commit, cancellation, and recovery boundaries. Unknown or substituted artifacts remain preserved.

## Evidence locations and limits

The behavior is exercised by unit and integration tests in `src/split_manifest.rs`, `src/split_operation.rs`, `src/input_resolution.rs`, `src/split_reader.rs`, `tests/input_resolution.rs`, `tests/split_operation.rs`, and `tests/split_resolution.rs`. [Split set compatibility](split-set-compatibility.md) summarizes the current behavior and supported boundaries.

These local tests do not show that the pinned external `.xcN` or `.nsN` consumer reconstructs exact bytes. That requires a separate consumer run for both layouts. They also do not establish direct FAT32 publication, archive-attribute transfer, or physical-device consumption.
