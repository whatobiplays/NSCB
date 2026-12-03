# Split-set contract acceptance scenarios

These scenarios define local behavior for publishing, resolving, reading, and recovering Split sets. They are an acceptance contract, not a claim that every scenario has been executed on every supported host or filesystem. Native direct FAT32 production, external-consumer compatibility, archive-attribute transfer, and physical-device use have separate qualification gates.

## Evidence and fixture truth

A fixture's expected member count and original bytes are ground truth for the test author. The resolver can observe only filesystem entries, member identities and bytes, manifest contents, and the local trust receipt. A manifest or digest made only from the visible members cannot prove that no later member was omitted. Successful qualification requires independently captured source evidence bound to the exact published manifest and complete ordered stream.

## Publication and trust

- A Split request without an explicit layout selects canonical output.
- A completed source-backed operation records the original length and digest, ordered member names and per-member evidence, and a local trust receipt. A direct FAT32 attempt can complete after a new receipt commit is confirmed or after exact source and output checks establish that an active prior receipt qualifies the matching bytes. Results attribute a reused receipt to its earlier transaction; the receipt does not prove that the current attempt wrote it.
- Canonical v1 member names remain independent of the containing directory basename. Renaming the inner directory and adjacent sidecar together preserves the established canonical resolution behavior.
- New canonical transactions emit journal version 1. Canonical version-2 journal records are rejected; the repository has no writer, fixture, or demonstrated compatibility requirement for that shape.
- Receipt lookup, revocation, unavailable state, and corrupt state remain distinct. An unsigned sidecar or copied receipt file does not create trust on another host.
- A request to replace an occupied, nonmatching destination fails before staging or mutation. An already qualified identical destination may return `AlreadyUpToDate`; a different valid set follows the explicit skip or conflict policy.

## Direct FAT32 publication acceptance

The approved direct FAT32 protocol reserves the final outer bundle directory with an exclusive create and uses that namespace as destination-local staging. Its contents may be visible before completion. This is a Split-specific exception to the coherent-publication guarantee for FAT32. APFS publication remains staged and atomic, and legacy layouts keep their existing behavior.

The canonical bundle retains its existing shape:

```text
output.bundle/
  game.nsp/
    00
    01
  game.nsp.nscb-split.json
```

The producer writes the segments directly to exclusive destination files, validates and synchronizes them, then installs the existing manifest last. It does not make a second full payload copy. Manifest-last orders NSCB metadata after the segments; it does not hide the reserved directory or its files from other processes. An external consumer can see partial segments during streaming and complete segment bytes before the manifest or receipt is committed.

### Direct publication transitions

On FAT32, the initial `Prepared` journal record may omit its identity. After writing and synchronizing that record, NSCB must verify that the held descriptor matches the journal path, then append and synchronize a second `Prepared` record with the identity. If interruption occurs before this binding record is durable, recovery preserves the unbound journal and does not reclaim its artifacts.

| State | Paths and durable evidence | Filesystem, NSCB, and consumer visibility | Receipt and cancellation |
| --- | --- | --- | --- |
| S0: preflight | Source and destination are resolved; the final outer bundle and sidecar are absent. No transaction output exists. | Nothing is published. | No receipt change. Cancellation is accepted. |
| S1: intent recorded | The existing transaction journal records the planned destination and bound identity. The final outer bundle and sidecar remain absent. | No output path is visible. | No receipt change. Cancellation is accepted. |
| S2: reservation | Exclusive creation has made `output.bundle/` visible. The inner directory and sidecar are absent. | The filesystem exposes the reserved outer directory. NSCB cannot resolve a complete Split set. External processes can observe the reservation. Emit `ProvisionalOutputVisible` and report `ProvisionalDestination`. | No receipt change. Cancellation is accepted; the reservation and journal are retained if canceled. |
| S3: streaming | `output.bundle/game.nsp/` and segment files appear as they are exclusively created and written. The sidecar is absent. | Partial bytes are visible. NSCB must not qualify the set. External consumers may open incomplete files. | No current receipt. Cancellation is accepted; all direct FAT32 artifacts are retained. |
| S4: data verified | All declared segment bytes are written, synchronized, read back, and matched to independent source evidence. The sidecar is absent. | Complete payload bytes are visible, but NSCB lacks the canonical manifest. External consumers can read the payload before NSCB publication finishes. | No current receipt. Cancellation is accepted; artifacts are retained. |
| S5: manifest and finalization | The existing sidecar is installed after data verification. Archive finalization and required synchronization are checked. | The set may now be recognized by NSCB if its exact manifest and members have an applicable active receipt. A matching prior receipt may qualify those bytes independently. It does not establish completion of this attempt. External consumers can see the manifest and payload; the manifest is not a visibility barrier. | Current receipt admission has not occurred. Cancellation is accepted and the destination is retained. |
| S6: new receipt admission, when needed | If no matching active receipt exists, the operation reaches `session.begin_receipt_commit()` before recording or attempting a new receipt commit. | The complete provisional bundle remains visible. | This is the cancellation cutoff for a new receipt commit. Before admission, cancellation is accepted; afterward, NSCB reports confirmed completion or commit uncertainty. If a matching active receipt already exists, the operation skips S6 and keeps cancellation open through final verification. |
| S7: receipt attribution and transaction completion | The exact manifest and payload pass final verification, and the journal records completion. A newly committed receipt or a matching active prior receipt is attributed to its transaction. | NSCB can qualify the exact source-backed set. External consumers could already observe its contents at earlier states. | The result identifies whether the receipt was committed by this attempt or reused from an earlier one. Direct FAT32 does not emit the `Published` milestone, whose meaning remains atomic promotion. |

Filesystem visibility begins at S2. NSCB recognition depends on the manifest, exact member inventory, and an applicable receipt. The current attempt is source-backed qualified only after exact source and output verification, final receipt attribution, and journal completion. A matching prior receipt can qualify the bytes without proving that this attempt issued it. External-consumer visibility is independent of these checks.

The direct producer keeps each exclusive-create descriptor open through readback. After receipt lookup, source and output verification and the writer, reopened reader, and path identity checks must pass before completion with an active receipt or admission of a new receipt. A matching active receipt may qualify a complete, exact reverified output under its earlier evidence. Identity mismatch fails the current operation and leaves the existing receipt unchanged.

### Reservation and conflict cases

| Case | Required result |
| --- | --- |
| Final outer path already exists with unrelated files or a sentinel | Exclusive reservation fails. Every existing name, byte, identity, and attribute remains unchanged; no check-then-rename path may overwrite it. |
| Two cooperating writers reserve the same destination concurrently | Exactly one obtains the exclusive reservation. The other reports a conflict and writes no output. Destination-scoped and manifest-scoped coordination remain in force. |
| Two path spellings or filesystem aliases resolve to the same destination | Identity binding detects the collision. The aliases cannot produce independent reservations or receipts for the same namespace. |
| Mount or volume identity changes after preflight | Revalidation fails closed before further mutation; no output is qualified. |
| Existing destination is an exact, currently qualified match | Return `AlreadyUpToDate` without changing files or archive attributes. |
| Existing destination contains a different qualified set and policy is `Skip` | Return `Skipped` without mutation. |
| Existing destination differs and policy is `Replace` | Return the existing unsupported-replacement result without mutation. |
| Existing destination differs and policy is `Fail` | Return a destination conflict without mutation. |

### Failure, cancellation, receipt, and recovery cases

| Event | Required result and preserved evidence |
| --- | --- |
| A segment or manifest path is replaced after receipt lookup and before new-receipt admission, even with identical bytes | Detect the writer/path identity mismatch. Do not attempt a new receipt; return failure and retain the bundle and journal. |
| A matching active receipt exists, but a segment or manifest path identity changes after lookup | Fail before journal completion, retain the bundle and journal, leave the existing receipt unchanged, and make no new receipt attempt. |
| Capacity exhaustion, short write, source mutation, identity mismatch, or file/directory synchronization failure before receipt admission | No success or new current receipt. Report failure or uncertainty, retain the journal and every direct FAT32 artifact, and do not set `CleanupIncomplete` solely for intentional retention. |
| Process loss or volume disconnection at any transition before confirmed receipt commit | Recovery does not resume publication or reclaim files. Preserve the journal, manifest if present, partial or complete members, and unknown entries. Do not infer trust from an older receipt. |
| Cancellation before `session.begin_receipt_commit()` when a new receipt is needed | Accept cancellation, return a canceled result, and retain the direct destination and journal. |
| Cancellation after `session.begin_receipt_commit()` | Reject cancellation and finish the admitted receipt commit. Report confirmed completion or commit uncertainty truthfully. |
| A prior active receipt matches the exact manifest and complete members | It may qualify those bytes under its own recorded evidence. Result and history identify its earlier transaction; cancellation remains accepted through final verification because no new receipt commit is admitted. |
| Current receipt commit is uncertain | Preserve all artifacts, report attribution/publication uncertainty, and do not issue a replacement receipt or revoke a prior receipt. |
| Journal is missing, torn, malformed, or disagrees with observed output | Preserve all observed artifacts. Recovery cannot publish, issue or revoke trust, delete, adopt, repair, or resume them. |
| Retained-storage report includes a successful output | Do not count ordinary successful output bytes as retained storage. Count each retained provisional artifact identity once, including a retained journal; report size as unknown when reliable measurement is unavailable. |

Direct FAT32 recovery is preservation-only. It does not adopt existing output or automatically resume an interrupted attempt. A deliberately retained destination is non-pruneable under existing history rules.

### PAC-D and TAC crosswalk

Candidate-specific results are recorded in [Issue #14 Slice D candidate 128d017](evidence/issue-14/candidate-128d017/acceptance-reconciliation.md). The dispositions below apply to that evidence set.

Each gate is required. The status remains NOT QUALIFIED until its acceptance evidence is recorded. Mocked fault injection, compilation, and Checkpoint A2 capability probes do not qualify direct production on a native target.

| PAC | Required outcome | TAC coverage |
| --- | --- | --- |
| PAC-D1 | Direct canonical production accepts only supported, positively identified FAT32 destinations. | TAC-D1, TAC-D9 |
| PAC-D2 | Canonical names, segment sizes, manifest schema, and receipt contract remain unchanged. | TAC-D3, TAC-D6 |
| PAC-D3 | The complete ordered output matches independent source evidence byte for byte. | TAC-D4, TAC-D5 |
| PAC-D4 | Direct production writes to destination-local staging without a complete APFS bundle copy. | TAC-D3 |
| PAC-D5 | Exclusive reservation protects existing destinations, sources, and unrelated data, including aliases and competing writers. | TAC-D2, TAC-D5 |
| PAC-D6 | Interruption and uncertainty never create false completion or unauthorized trust. | TAC-D5, TAC-D6, TAC-D7 |
| PAC-D7 | Unsupported hosts, FAT subtypes, ambiguous identity, and unavailable capabilities fail closed. | TAC-D1, TAC-D9 |
| PAC-D8 | Archive-attribute, source-backed, NSCB-recognition, and external-consumer results remain distinct. | TAC-D8, TAC-D9 |
| PAC-D9 | APFS publication and both legacy layouts retain their existing behavior. | TAC-D10 |

| TAC | Required acceptance evidence | Status |
| --- | --- | --- |
| TAC-D1: Identification | Accept mounted FAT32 on each supported target; reject FAT12, FAT16, exFAT, unsupported filesystems, insufficiently identified volumes, missing metadata, stale identity, and mount replacement. Linux identification must fail closed for cluster counts that cannot distinguish FAT32 from FAT16. | Required / PASS: Linux rejected FAT12, FAT16, exFAT, and ext4; ambiguous geometry, missing mount-ID capability, and mount replacement also failed closed. macOS rejected mounted FAT12, FAT16, exFAT, HFS+, and read-only FAT32. Windows' identity-bound ordinary-user runs recorded native FAT/FAT12, FAT/FAT16, exFAT, and NTFS volume identity and cluster geometry, then returned `unsupported_capability` with exit 3 and unchanged inventories. See the [Linux](evidence/issue-14/candidate-128d017/native/linux-x86_64/identification/native-negative-filesystems.md), [Mac](evidence/issue-14/candidate-128d017/native/macos/identification-negative-20261202.md), and [Windows](evidence/issue-14/candidate-128d017/native/windows-x86_64/identification-negative-20261202.md) reports. |
| TAC-D2: Reservation | Test exclusive create against pre-existing sentinel data, simultaneous writers, case and filesystem aliases, destination changes, and all existing `AlreadyUpToDate`, `Skip`, `Replace`, and `Fail` outcomes. Verify no unrelated entry changes. | Required / PASS |
| TAC-D3: Canonical output and one-copy path | Verify exact canonical names and manifest schema, segment boundary, direct destination-local writes, and absence of a complete APFS intermediate bundle. | Required / PASS |
| TAC-D4: Source-backed bytes | Run the maintained exact 4 GiB fixture below. Compare independent source hash, each ordered segment hash, reconstructed output length and hash, and final manifest evidence. Inject source mutation and verify rejection. | Required / PASS |
| TAC-D5: I/O and synchronization | Inject capacity exhaustion, short writes, readback mismatch, file and directory sync errors, archive-finalizer errors, disconnection, and process loss at each durable transition. Require truthful failure and preservation. | Required / UNVERIFIED: actual volume disconnection |
| TAC-D6: Receipt and cancellation | Test actual session cancellation through streaming, readback, manifest installation, finalization, synchronization, and receipt-lock acquisition. For a new receipt, verify cancellation is accepted before `session.begin_receipt_commit()` and rejected after admission. When a matching active receipt is reused, verify cancellation stays accepted through final verification and journal completion. Test current and prior receipt attribution, including a prior active receipt during manifest installation. | Required / PASS |
| TAC-D7: Recovery and accounting | Verify recovery preserves partial, substituted, modified, unknown, and unowned artifacts and never adopts, resumes, deletes, issues, or revokes trust. Count retained identities once; exclude successful output bytes; report unknown size honestly. | Required / PASS |
| TAC-D8: Visibility and reporting | Check filesystem visibility, NSCB recognition, current-attempt source-backed qualification, archive-attribute result, and external-consumer visibility separately. Verify no atomic `Published` milestone is emitted for provisional direct output. | Required / PASS |
| TAC-D9: Native FAT32 qualification | Complete the ordinary-user direct-production procedure on all four targets in [Canonical FAT32 Split qualification](canonical-fat32-split-qualification.md). Keep physical-device and external-consumer evidence separate. | Required / PASS with provenance qualification: 4 GiB production and independent exact-inventory readback are recorded for macOS ARM64, Windows x86_64, Linux x86_64, and Linux ARM64. The Linux x86_64 binary was built with the test-only source diff `fdd77db19d28caab4089df727a1a4dff9b90c78f64129ec1b38062c6bdf6bee6`; the later reviewed source diff `6f335778003fd402e775820384932f22458b3b379f09478fe9f8018f40cdf80f` also contains test-only changes and no production publication-path changes. This qualifies the production behavior but is not a claim that the Linux x86_64 binary was rebuilt from the final test source tree. |
| TAC-D10: Existing behavior | Run APFS publication and cancellation regressions, canonical trust and receipt regressions, and `legacy-xc`/`legacy-ns` naming, resolution, recovery, and failure tests. Preserve result serialization and historical-record compatibility. | Required / PASS |

The maintained boundary fixture is an independently measured source of 4,294,967,296 bytes with SHA-256 `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`. Segment `00` is 4,294,901,760 bytes with SHA-256 `7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d`. Segment `01` is 65,536 bytes with SHA-256 `eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed`. The concatenated destination must match the full source length and digest. The manifest must be generated by the normal source-backed producer path.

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

These host tests do not show that the pinned external `.xcN` or `.nsN` consumer reconstructs exact bytes. That remains a separate release qualification for both layouts. Direct FAT32 production also requires its four-target native gate. Archive-attribute transfer, external-consumer compatibility, and physical-device use remain separate qualifications.
