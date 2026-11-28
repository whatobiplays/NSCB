# Split-set contract acceptance scenarios

These scenarios define local behavior for publishing, resolving, reading, and recovering Split sets. They are an acceptance contract, not a claim that every scenario has been executed on every supported host or filesystem. External-consumer compatibility, direct FAT32 publication, archive-attribute transfer, and physical-device use require separate qualification.

## Evidence and fixture truth

A fixture's expected member count and original bytes are ground truth for the test author. The resolver can observe only filesystem entries, member identities and bytes, manifest contents, and the local trust receipt. A manifest or digest made only from the visible members cannot prove that no later member was omitted. Successful qualification requires independently captured source evidence bound to the exact published manifest and complete ordered stream.

## Publication and trust

- A Split request without an explicit layout selects canonical output.
- A completed source-backed operation records the original length and digest, ordered member names and per-member evidence, and a local trust receipt. An interrupted or partially published set is never reported as qualified.
- Canonical v1 member names remain independent of the containing directory basename. Renaming the inner directory and adjacent sidecar together preserves the established canonical resolution behavior.
- New canonical transactions emit journal version 1. Canonical version-2 journal records are rejected; the repository has no writer, fixture, or demonstrated compatibility requirement for that shape.
- Receipt lookup, revocation, unavailable state, and corrupt state remain distinct. An unsigned sidecar or copied receipt file does not create trust on another host.
- A request to replace an occupied, nonmatching destination fails before staging or mutation. An already qualified identical destination may return `AlreadyUpToDate`; a different valid set follows the explicit skip or conflict policy.

## Legacy layouts

- `legacy-xc` requires valid XCI structure and scans every partition member for NCZ evidence. NCZ representations and malformed NCZ structures are rejected. An unsupported nested NCA filesystem profile alone does not establish compression and does not make an otherwise valid XCI ineligible for byte-preserving splitting.
- `legacy-ns` requires a recognized PFS0 source with no established NCZ compression. The source extension contributes to member naming; it does not determine the content family.
- Legacy schema-v2 members use contiguous, unpadded indexes. Their filename stem matches the inner split-directory basename. Moving the intact outer bundle preserves resolution. Renaming the inner directory to a different stem without matching member names and a newly bound manifest is invalid. Canonical v1 rename behavior remains unchanged.
- The producer accepts at most ten legacy members, indexes 0 through 9. The trusted resolver accepts indexes through 99. These are separate limits and do not claim external consumer support beyond index 9.
- Canonical and legacy layouts retain separate member naming, journal validation, and relocation rules. A record for one layout cannot authorize recovery using another layout's member grammar.

## Resolution acceptance matrix

| Scenario | Expected result |
| --- | --- |
| Complete single-member canonical set with matching manifest and active receipt | One qualified logical input, even when the source bytes are not recognized Nintendo content |
| Complete multipart set selected by any declared member or by its Split directory | One logical input with the declared ordered members and the same manifest and receipt |
| Ordinary original file with no Split representation | Existing single-file behavior; no Split receipt required |
| Missing first, middle, or declared final member | Typed incomplete-set or integrity failure; never partial success |
| Manifest absent while numbered members remain | Typed missing-manifest failure; do not infer the terminal member |
| Manifest matches visible parts but no independent receipt exists | Untrusted-set failure |
| Manifest derived after the fact from visible parts | Remains untrusted even if all calculated hashes match |
| Receipt revoked while manifest and members remain unchanged | Untrusted-set failure |
| Manifest bytes edited, including whitespace or optional metadata | Exact-byte receipt binding fails |
| Declared source length differs from the checked member-length sum | Invalid-manifest failure |
| Member changes without changing its length, or reconstructed stream digest differs | Typed changed-input or integrity failure |
| Extra unlisted numbered member or competing Split member | Incomplete or ambiguity failure; do not silently choose one representation |
| Unrelated metadata such as `.DS_Store` or `notes.txt` | Follow the inventory policy; unrelated entries are not treated as members or deleted |
| A declared member is a symlink, special file, duplicate hardlink identity, or unsafe alias | Typed failure; do not open an external target or count one identity twice |
| Explicit directory symlink under the permitted traversal policy | Resolve the canonical target and derive its adjacent sidecar from that target |
| Explicit directory symlink outside the permitted traversal policy | Reject according to the directory-root traversal policy |
| Multiple selections resolve to the same logical set | Duplicate-selection failure; never process it twice |
| Duplicate JSON keys, unsupported schema or required feature, unsafe path, or malformed UTF-8 | Versioned typed failure; do not guess or normalize an ambiguous declaration |
| Index outside ASCII `00`–`99`, path escape, cumulative-length overflow, or configured resource limit | Typed invalid-input or limit failure; no wraparound or partial success |
| Empty source, zero-length part, or smaller configured segment size | Reject empty or zero-sized outputs; use a smaller size only when an explicit compatibility profile allows it |

## Virtual reader

The segmented reader exposes one `Read + Seek` stream over already qualified physical members; it does not need to concatenate the complete source into a temporary file. Acceptance covers reads across boundaries, short reads, exact-boundary and later-member seeks, `Start`/`Current`/`End` positioning, EOF, checked offsets, cumulative-length overflow, and revalidation of opened member identities and content. Parser metadata, entry, name, read, and work limits apply across the logical stream and must not reset at member boundaries.

For both legacy layouts, round-trip tests compare the complete virtual-reader output byte-for-byte with the original synthetic source and exercise a cross-boundary seek/read. These local tests do not qualify the pinned external join implementation.

## Recovery and failure handling

- Recovery validates journal version, layout, declared member names, destination identity, and authoritative receipt state before publication or cleanup.
- A committed transaction is recoverable only when journal and manifest agree on the members declared for that layout.
- Failures before receipt commit do not issue trust. Uncertain receipt, publication, identity, or ownership state preserves potentially committed or unowned artifacts.
- Missing, malformed, torn, or layout-inconsistent journals cannot authorize publication, receipt issuance, or deletion.
- Layout-specific recovery tests cover both legacy layouts. Failure injection exercises legacy cancellation before publication, promotion failure, receipt-commit uncertainty, and journal-layout mismatch; canonical tests separately exercise staging, synchronization, sidecar publication, and rename failures. Recovery must retain substituted or unknown artifacts and must not infer trust from orphaned members.
- Cleanup is permitted only with durable ownership evidence and an exact-manifest lease proving that trust was never committed. Permission bits, destination locks, and an earlier inode check are not sufficient proof by themselves.

## Current regression locations and limits

Repository tests exercise manifest and layout validation, production and recovery, input resolution, and virtual reading in `src/split_manifest.rs`, `src/split_operation.rs`, `src/input_resolution.rs`, `src/split_reader.rs`, `tests/input_resolution.rs`, `tests/split_operation.rs`, and `tests/split_resolution.rs`. [Split set compatibility](split-set-compatibility.md) summarizes implemented behavior.

These host tests do not show that the pinned external `.xcN` or `.nsN` consumer reconstructs exact bytes. That remains a separate release qualification for both layouts. Direct FAT32 publication, archive-attribute transfer, and physical-device consumption are separate obligations as well.
