# Split-set completeness evidence and qualification rationale

## Purpose and status

This research records why a resolver cannot infer that a numbered set is complete from the files it happens to find. Its filesystem observations and parser review were first recorded at baseline `4b5b77a7cd240227b8cc22f1f48764e155b1973a`, before source-backed Split resolution was implemented. The experiment conclusions about visible names, sizes, hashes, and filesystem markers remain relevant. Current production behavior and regression coverage are summarized separately below and in [Split set compatibility](../testing/split-set-compatibility.md).

The central counterexample is simple: a complete set ending at member `01` and an incomplete set missing member `02` can expose identical names and bytes. A resolver without an independent expected end must make the same decision for both. It either accepts an incomplete stream or rejects a set whose completeness it cannot establish. The [evidence matrix](split-set-completeness-evidence-matrix.md) records this and other observed or source-reviewed cases.

## Evidence terms

These terms separate what a fixture author knows from what a resolver can observe:

1. **Fixture ground truth** is the scenario label assigned by a test or experiment, such as the expected member count. The resolver cannot use that label as evidence.
2. **Direct observations** are facts available from the selected filesystem and bytes: names, entry types, identities, observed lengths, hashes, attributes, and parsed fields.
3. **Structural consistency** means the observed members follow an allowed shape and parsed byte ranges remain within their bounds. It does not prove that the final member is present.
4. **Terminal completeness evidence** independently states the expected end of the logical stream or the expected member count, and is checked against observed members.
5. **Authenticity** establishes who or what vouched for terminal evidence. A digest shows equality to an expected digest; it does not establish who supplied that digest or whether it describes the intended complete source.
6. **Source stability** establishes that later reads use the same qualified bytes. Path and size observations alone do not provide this guarantee.

If two cases expose identical names, bytes, sizes, and relevant metadata but have different ground truth, a deterministic resolver has no observation that distinguishes them. Any claimed terminal proof must come from an independently established source.

## Findings from the initial investigation

### Numbered members and observed sizes

Contiguous numbering can reveal an internal gap once a naming grammar is selected. It cannot reveal a missing final member. A short or full-sized final-looking member does not help without an independently qualified size rule for that producer and format. Member counts, file lengths, and hashes calculated from the visible files describe those files; they do not establish that no later member was omitted.

The initial filesystem experiment constructed a complete two-member set and a truncated three-member set with the same visible members. It also confirmed that a same-size in-place modification changes content while leaving path and size observations unchanged. In that experiment the four-byte file's digest changed from `e12e115acf4552b2568b55e93cbd39394c4ef81c82447fafc997882a02d23677` to `21e32f5321cad49ab4cf78ba5ed231e0f36d0c78d34108fda1be939f33fba149`.

### Filesystem markers and FAT32 concatenation directories

The reviewed libnx filesystem API describes `FsCreateOption_BigFile` as creating a concatenation directory with the Archive attribute. The reviewed nxdumptool helper creates the directory at size zero before subsequent writes. GCDumpTool documents numbered members and also sets the attribute when creating the directory. These observations show that the marker can identify a representation while output is still being produced. It is not a completion record.

The reviewed creation path supplies neither an expected final member count nor the full logical byte length to the filesystem creation call. This does not prove that no other producer or format version records such evidence. Attribute preservation across operating systems and transfer tools also requires its own test; a host-side Archive bit is not a portable completeness signal.

### Legacy `.xcN` and `.nsN` readers

The pinned [NSC_BUILDER v0.99 source](https://github.com/julesontheroad/NSC_BUILDER/tree/92690c0137f520b6ee4d6c20b6f5abe8a3ce5738) provides behavioral evidence for the `.xc0`, `.xc1`, and `.ns0`, `.ns1` naming families. Its reviewed `File_chunk.py` reader searches for matching numbered siblings, sorts the files it finds, and chains those streams. The reviewed path contains no independently recorded terminal suffix, total length, or set digest. This is source inspection of one pinned reader, not a format standard or proof that all consumers behave the same way.

Reconstructing the files a reader finds does not show that no later member is missing. Other producers and consumers require separate, pinned review. External compatibility remains unestablished until a qualifying consumer run compares reconstructed output with the original source bytes.

### Container structure and candidate XCI end-address evidence

The PFS0 probe checks each declared range against the observed payload bounds. It does not require declared ranges to cover all bytes through EOF, so trailing data can remain after structurally valid entries. See the [PFS0 probe](../../src/pfs0.rs) and [container probe contract](../container-probe.md).

The XCI recognizer checks bounded HFS0 structure against the observed size. It does not verify the XCI header signature. For ordinary XCI it does not use `ValidDataEndAddress` as an exact EOF check. For compressed card images the field contributes a geometry bound, not independent evidence that a multi-file set is complete. See [content recognition](../../src/recognition.rs).

The [Switchbrew XCI reference](https://www.switchbrew.org/wiki/XCI) describes `ValidDataEndAddress` in 0x200-byte gamecard units and places it in the signed card header. The pinned [hactool verifier](https://github.com/SciresM/hactool/blob/1d64a83450e025622f3468c28fc4164dad2c5ef6/xci.c) verifies a header signature when requested, and its [header definition](https://github.com/SciresM/hactool/blob/1d64a83450e025622f3468c28fc4164dad2c5ef6/xci.h) uses an older field name. This makes the field a possible proof source only for a narrowly defined, authenticated profile. Its version mapping, endpoint semantics, padding rules, ordered member grammar, and payload-integrity scope must all be specified. No authenticated fixture was available for the initial investigation, so this remains a research lead rather than an acceptance rule.

## Why the current contract uses source-backed evidence

The accepted [evidence architecture](../adr/0028-evidence-backed-split-set-qualification.md) uses an ordered manifest bound to independently measured source length and SHA-256, per-member lengths and digests, and a local receipt issued only after a completed NSCB operation. Resolution checks the manifest, receipt, member identities, ordered stream, and reconstructed digest. A copied unsigned sidecar does not establish trust on another host. This approach gives the resolver an explicit terminal count and integrity expectation without treating filenames, parser prefixes, or filesystem attributes as a trust anchor.

The trust boundary is intentional. A hash proves that the checked bytes match a recorded value; the receipt establishes that this host recorded the value after its own qualified producer operation. This protects against accidental loss and corruption. It does not claim adversarial source authenticity, signature verification, installability, or full Nintendo content verification.

## Proof-policy alternatives

Three general approaches clarify why the accepted boundary is useful:

1. **Layout-native terminal evidence.** A format can supply an independently verifiable end address, but only for a profile whose field version, units, signature policy, padding rules, ordered-member grammar, and integrity coverage are defined. The XCI end-address field remains a research lead for such a narrow profile. It cannot be generalized to PFS0, `.xcN`, `.nsN`, compressed data, or arbitrary numbered directories.
2. **Trusted manifest evidence.** A producer that observes a complete source can record its exact length and digest, verify all output members and their reconstructed stream, and publish the manifest only after those checks. The host-local receipt binds the exact manifest bytes to that completed operation. A manifest synthesized from the currently visible members would merely describe a possibly truncated prefix and is not independent proof.
3. **Fail-closed handling.** If neither a qualified layout-native rule nor trusted source evidence establishes the terminal member and logical bytes, reject the candidate. Numbering, part size, hashes computed from visible members, parsed prefixes, and filesystem attributes cannot fill that gap.

The manifest is separate from `nscb.input_list`, which remains path-selection data. It does not select an operation, authorize writes, override policy, or act as an executable plan. Any new manifest version or trust source needs its own schema, required-feature behavior, duplicate-key policy, resource limits, typed failures, and compatibility review.

## Streaming-reader constraints

A bounded `Read + Seek` adapter over already-qualified open files lets existing parsers read a logical stream without making a full temporary concatenation. The current implementation adds real file handles and regression coverage, but these requirements still define its safety boundary:

1. Compute prefix offsets and total length with checked arithmetic; enforce the resolver's segment-count and cumulative-resource limits.
2. Cover reads across boundaries, short reads, zero-length requests, exact-boundary seeks, EOF, `Start`/`Current`/`End`, negative offsets, and overflow.
3. Open only regular files under the selected directory policy. Reject symlinks, aliases, and identity changes; revalidate opened members and the directory while consuming bytes.
4. Aggregate parser metadata, entry, name, read, and work budgets across the logical stream rather than resetting them for every member.
5. Treat stable handles as protection against path retargeting, not as immutable content. Detect same-size replacement or in-place mutation through the qualified evidence and revalidation path.

## Public-contract and operation boundaries

The resolver preserves ordered physical segments and selection provenance. Non-Split input behavior remains intact, while Split qualification is explicit in the Rust and JSON result and uses stable typed failures. The JSON input list remains a list of selected paths; it is not extended to carry integrity or execution authority.

Legacy eligibility belongs to the operation that consumes the bytes. `legacy-xc` requires established XCI structure and examines every partition member for NCZ evidence. A malformed NCZ structure or NCZ representation is rejected; an unsupported nested NCA filesystem profile alone is not compression evidence. This targeted policy does not change global content recognition or impose a conversion-profile requirement on byte-preserving splitting. `legacy-ns` requires recognized PFS0 structure without established NCZ compression. Both legacy layouts still require a schema-v2 manifest and active local receipt for resolution.

Canonical Split journal writes remain version 1. The reader rejects canonical version-2 records because the repository has no writer, fixture, or demonstrated compatibility requirement for that shape. This journal decision is separate from schema-v2 manifests used by legacy layouts.

## Current implementation and regression evidence

Production supports the canonical layout and trusted schema-version-2 `.xcN` and `.nsN` layouts. Legacy member stems must match the inner split-directory basename. The canonical version-1 names retain their directory-rename behavior; legacy resolution continues when the outer bundle is relocated intact. The producer accepts up to ten legacy members, numbered 0 through 9; the trusted resolver supports indexes through 99. Virtual readers return the concatenated source bytes across member boundaries.

Legacy XCI eligibility is operation-specific: the operation establishes valid XCI structure and scans every partition member for NCZ evidence. An unsupported nested NCA filesystem profile alone does not establish compression. Global content recognition remains unchanged. Canonical journal writers continue to emit version 1; canonical version-2 journal records are rejected because the repository has no writer, fixture, or established compatibility requirement for that shape.

Regression coverage is located in [manifest and layout validation](../../src/split_manifest.rs), [Split production and recovery](../../src/split_operation.rs), [input resolution](../../src/input_resolution.rs), and [virtual reading](../../src/split_reader.rs). Tests cover resolver indexes through 99 and outer-bundle relocation, producer member limits, exact-byte reads, stem matching, NCZ evidence, unsupported nested NCA profiles, layout-specific journal member rules, and failure injection during recovery and publication. The test locations are `tests/input_resolution.rs`, `tests/split_operation.rs`, and `tests/split_resolution.rs`.

These host tests establish the documented local behavior. They do not establish compatibility with the external `.xcN`/`.nsN` join path. That remains a separate release qualification requiring exact byte reconstruction against the original source for both layouts.

## Proof obligations and remaining limits

| Obligation | Required evidence | Current boundary |
| --- | --- | --- |
| Segment discovery | Bounded enumeration under a defined layout grammar | Implemented for canonical and trusted legacy manifests |
| Sequence consistency | Reject gaps, duplicates, illegal sizes, ambiguous order, and aliases | Enforced against manifest order, names, lengths, hashes, and file identities |
| Terminal completeness | An independent expected member count or logical endpoint | Supplied by trusted source-backed manifest evidence; visible numbering alone is insufficient |
| Logical-file integrity | Expected digest covering the complete ordered byte stream | Checked against local receipt and manifest evidence during resolution |
| Source stability | Ensure reads use the qualified member identities and content | Checked by the existing bounded open and revalidation paths; a digest is not an authenticity claim |
| External consumer behavior | A pinned consumer reconstructs every required case byte-for-byte | Not established; requires its own Windows isolation and output comparison |
| Direct FAT32 and device behavior | Transfer, attribute, and physical-consumer evidence on the target path | Separate qualification; local tests do not establish it |

Compressed and trimmed representations may have format-specific physical and logical lengths. No generic part-size rule can be applied across them. Any future layout needs an explicit manifest, authenticated layout-native terminal evidence, or a continued fail-closed decision. A visible sequence, a short member, a container prefix, or a filesystem marker cannot substitute for that evidence.

## Source references

These references record the evidence reviewed for the initial investigation; source behavior is bounded to the cited version where a commit is shown.

1. [libnx filesystem API at `20cbcfd`](https://github.com/switchbrew/libnx/blob/20cbcfd90567f7bf84df7725f27e345e2164fa6b/nx/include/switch/services/fs.h) — concatenation-directory creation semantics.
2. [nxdumptool helper at `ade1a48`](https://github.com/DarkMatterCore/nxdumptool/blob/ade1a481121498ec649fbc832afe733050790acd/source/core/nxdt_utils.c) — directory creation before subsequent writes; [maintainer discussion](https://github.com/DarkMatterCore/nxdumptool/discussions/143) — usage context.
3. [GCDumpTool README at `211cca9`](https://github.com/DDinghoya/gcdumptool/blob/211cca9945f5849940376347509d10c0151f380b/README.md) — numbered members, early Archive marking, and producer-specific part sizing.
4. [NSC_BUILDER v0.99 reader at `92690c0`](https://github.com/julesontheroad/NSC_BUILDER/blob/92690c0137f520b6ee4d6c20b6f5abe8a3ce5738/py/ztools/lib/File_chunk.py) — one pinned reader implementation, not a universal format contract.
5. [hactool CLI at `1d64a83`](https://github.com/SciresM/hactool/blob/1d64a83450e025622f3468c28fc4164dad2c5ef6/README.md), [XCI header](https://github.com/SciresM/hactool/blob/1d64a83450e025622f3468c28fc4164dad2c5ef6/xci.h), and [XCI verifier](https://github.com/SciresM/hactool/blob/1d64a83450e025622f3468c28fc4164dad2c5ef6/xci.c) — single-file interface and signed-header verification path.
6. [Switchbrew XCI reference](https://www.switchbrew.org/wiki/XCI) — end-address units and signed-header placement.
7. NSCB implementation references: [input resolution](../../src/input_resolution.rs), [PFS0 probe](../../src/pfs0.rs), [content recognition](../../src/recognition.rs), and [input-selection contract](../input-selection.md).
