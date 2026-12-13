# XCI trimming architecture

## Scope and command

`xci-trim` is an explicit, standalone operation for a supported ordinary
version-0 XCI file. It copies the authenticated retained prefix to a new
destination. It does not run during recognition, conversion, compression, or
another operation. Compact partition exclusion, combined trim/exclusion,
in-place changes, and image restoration remain out of scope.

The command requires all four paths:

```text
nscb xci-trim --source PATH --output PATH --workspace PATH \
  --xci-verification-key FILE [--json | --jsonl]
```

`--json` and `--jsonl` are mutually exclusive. The operation always uses the
existing Mac publication boundary and fail-only destination policy. It never
replaces an existing destination.

## Fixed verification identity

The user supplies one public-key file for each invocation. NSCB accepts one
complete SPKI PEM, SPKI DER, PKCS#1 public-key PEM, or PKCS#1 public-key DER
object. It rejects private keys, certificates, extra objects, trailing bytes,
incomplete reads, and noncanonical DER. The input must be a regular file no
larger than 16 KiB. The reader checks the file identity and metadata before and
after reading it. Diagnostics do not include the path or key contents.

The parsed key must be RSA-2048 with exponent 65537 and match both pinned
production identity fingerprints:

| Value | SHA-256 |
| --- | --- |
| Canonical 256-byte big-endian modulus | `95ba3d476078cc5af2ff41a8545daa1d4346cc67d4694914b6ddd3cd6d81ccf3` |
| Canonical DER SubjectPublicKeyInfo | `03234160223d4e9d2eca7a7481b4c761324d8bb4b84fb47f980c6ba87335e443` |

The validated key object is bound to the immutable operation plan. Execution
does not reread the key path. The XCI signature is verified as RSA PKCS#1
v1.5 with SHA-256 over file bytes `0x100..0x200`; the 256-byte signature is at
`0x000..0x100`. This is separate from NCA RSA-PSS verification. Missing,
malformed, substituted, or incorrect key material fails closed. No trust
selection comes from the image, a caller-supplied fingerprint, configuration,
or an environment override. Synthetic keys exist only in test builds. NSCB
does not acquire, bundle, commit, package, or distribute Nintendo key bytes.

### Local identity confirmation

Before relying on the historical retail-reference investigation, the owner
can compare the public key used by that local verifier with the pinned
production identity without opening or copying any private image. Run the command for the actual encoding of the
locally held public key file. Keep the file and command output local; do not use
shell tracing or redirect key bytes into logs.

For SPKI PEM:

```sh
openssl pkey -pubin -inform PEM -in "$KEY_FILE" -pubout -outform DER 2>/dev/null | shasum -a 256
openssl rsa -pubin -inform PEM -in "$KEY_FILE" -noout -modulus 2>/dev/null | sed 's/^Modulus=//' | xxd -r -p | shasum -a 256
```

For SPKI DER, change `-inform PEM` to `-inform DER` on both commands. For
PKCS#1 public-key PEM or DER, use `openssl rsa -RSAPublicKey_in -pubin` instead
of `openssl pkey -pubin`, and set `-inform` to the file encoding. The first
pipeline must match the canonical SPKI fingerprint above; the second must
match the modulus fingerprint. A mismatch means the historical signature
result cannot be attributed to the pinned production identity. This check establishes key identity only;
it does not requalify the earlier image result or establish a manufacturer
trust chain.

## Admission and endpoint

The typed XCI-trim planner checks the native platform boundary before either
trim disposition. It rejects combined requests before source or key planning.
The ordinary profile uses the signed CardHeader at `0x100` and requires:

1. `HEAD` at `0x100` and backup-area page `0xFFFFFFFF` at `0x108`.
2. Version zero at `0x10E`; only CardHeader flag bits 0 through 4 may be set.
3. A serialized `RomSize` code of `0xFA`, `0xF8`, `0xF0`, `0xE0`, `0xE1`, or
   `0xE2`, declaring 1, 2, 4, 8, 16, or 32 GiB. The valid-data-end field at
   `0x118` is an unsigned little-endian 32-bit page index. The adjacent
   reserved 32-bit field at `0x11C` is zero.
4. A widened, checked exclusive byte endpoint
   `E = (u64(VDE) + 1) * 512`. `VDE < C` and `E <= C * 512`, where `C` is the
   recognized capacity in pages. Require `E <= L`, where `L` is the observed
   file length.
5. Root HFS0 at `0xF000`. Verify SHA-256 over the entire declared root-header
   region, including its padding, against the digest at `0x140`.
6. Unique `update`, `normal`, and `secure` root partitions; `logo` is optional.
   Require page-aligned root partition starts. Check every root and nested
   span for bounds and overlap, then require the independently computed final
   referenced byte `P` to equal `E`.
7. Strict HFS0 reserved fields and nonzero, in-range prefix-hash lengths with
   matching SHA-256 values. Payload data outside those hashed prefixes remains
   opaque; trimming adds no conversion-specific member-count or NCA-content
   rules.

NCZ-compressed members, extended-header and prefixed images, reconstructed
layouts, and other unsupported, malformed, or inconsistent profiles are
rejected. Arithmetic widens before addition and multiplication. The existing
parser limits remain in force: 16 MiB metadata, 256 MiB cumulative parser
reads, 65,536 entries, and 1,000,000 work units.
Parser, full-file, and suffix reads use bounded buffers and observe
cancellation. This contract does not infer physical cartridge extent or claim
full-payload authenticity.

For `L > E`, every byte in `[E, L)` must be `0xFF`. The endpoint comes only
from the authenticated metadata; scanning never selects it. The original
source is never rewritten.

## Source observation and execution

Planning acquires the existing cooperative shared source lock and captures a
full-file identity, metadata snapshot, and SHA-256. It verifies the signature,
profile, endpoint, partition spans, hashes, and discarded suffix against that
same open file, then rechecks the complete evidence and the named path. A
same-length content change or path replacement invalidates the plan. A
cooperative lock and repeated file checks do not claim isolation from every
noncooperating concurrent writer.

The plan records one of two typed dispositions:

| Disposition | Execution | Publication effects |
| --- | --- | --- |
| `AlreadyTrimmed` | Revalidate identity, full content, signature, profile, endpoint, and suffix immediately before success. | None. The required output and workspace arguments are inert. |
| `Trimmed` | Copy exactly `[0, E)` into the private stage. Revalidate the staged profile and signature, compare every staged byte to the source prefix, and revalidate the complete source before promotion. | Existing Mac fail-only staged publisher; no replacement. |

The no-op decision precedes destination and workspace resolution. It performs
no destination alias checks, representability probes, destination locks,
staging, directory creation, or artifact inventory. If `E == L`, the typed
result is `AlreadyTrimmed`; otherwise a validated prefix is published as
`Trimmed`. Cancellation and source mutation produce a failed or cancelled
result without a successful no-op or partial destination. Staged validation
uses the endpoint as its file bound and independently parses the complete
retained prefix before the existing publisher promotes it.

## Engine and history contracts

The actual `OperationPlan` binds `XciTrim`, its disposition, endpoint,
verification key, prefix evidence, and source lock. Publishing filesystem
authority remains a separate private optional value. The public snapshot is
inspection-only and contains no key path or private image hash. Standalone
destination/workspace selection and provenance stay outside the Engine.
Existing publishing plan serialization and effects remain unchanged.

The terminal attribution is authoritative and atomic:

| Operation kind | Outcome | Job state | Applicability | History |
| --- | --- | --- | --- | --- |
| `xci_trim` | `trimmed` | succeeded | publishing | All six publication metadata fields are present. |
| `xci_trim` | `already_trimmed` | succeeded | not applicable | All six publication fields are NULL; no item destination or artifact. |

Failed or cancelled no-publication work retains `not_applicable`. A history
completion must agree on operation kind, outcome, state, applicability,
metadata, and artifacts within one transaction. XCI-trim retry is rejected.
No-publication jobs do not support batches, assigned item destinations,
parent/retry lineage, or artifacts. A verified interruption releases its
claim atomically but leaves the interrupted record nonpruneable. Missing or
contradictory ownership evidence leaves the claim in place. Publishing
uncertainty retains the existing unresolved-claim semantics.

Private image hash redaction follows the `xci_trim` operation identity, not
publication applicability. It covers admission, result, snapshot, item,
provenance, and artifact evidence for successful, failed, and uncertain jobs.
Keep path, length, filesystem identity, role, and status evidence needed for
reconciliation. Preserve unrelated publishing and Split qualification hashes
and all historical records.

The terminal history transaction commits before the CLI reports success. On a
persistence failure, human mode emits no operation success, reports a
localized history error, and exits nonzero. JSON and JSONL retain the existing
`job.result` contract and nested Engine result, include `history_error`, emit
one terminal document or record, and exit nonzero. This does not claim the
filesystem output was rolled back after a history failure.

## Qualification and private evidence

Qualification separates synthetic public controls, standalone binary tests,
public facade/subprocess rejection tests, and genuine private production
verification. A test-only key injection cannot be reached through a production
interface. Synthetic tests qualify parser boundaries and lifecycle behavior;
they do not establish production identity use, retail-image results, or
native Mac publication.

Genuine private qualification requires owner-supplied local public verification
material for the pinned identity, the existing trimmed reference, and the acquired full
XCI. Exercise the actual production verifier on the exact candidate, compare
source and output lengths and private hashes locally, validate output with an
independent format reader, and verify retained-prefix equality. Keep fixtures,
key files, raw image hashes, and detailed results on approved local hosts.
Nothing private is sent to hosted CI, GitHub, MCP, or public evidence.

Private-image transfer remains conditional. Before any transfer, complete a preflight
for a temporary authenticated read-only SMB share limited to the designated
source directory. Verify negotiated SMB3 encryption, disabled guest access,
firewall restriction to the Mac address, a private non-sync destination, free
capacity, source preservation, and local length/SHA-256 comparison. Unmount
and remove temporary configuration after success or failure. The prior
name-resolution failure must be resolved by preflight. Do not configure SMB or
transfer the image until the route and destination have passed preflight and
the Owner confirms them. An encrypted removable drive requires separate
authorization.

Compact partition exclusion remains blocked and outside this operation. The
four-target release qualification remains mandatory; previously adjudicated
investigations retain their existing dispositions, and device qualification
coordination remains in force. Integrate this work serially with the existing
Windows device-adapter and native-settlement changes. Physical Switch evidence
remains excluded.
