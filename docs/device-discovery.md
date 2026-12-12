# Device discovery

The Engine and CLI share a read-only contract for listing, inspection,
explicit selection, capability negotiation, and plan revalidation. A native
DBI MTP adapter is built for macOS arm64 and Windows x64 MSVC. Other targets
return `AdapterUnavailable` with exit code 5. A successful empty result means
discovery completed and found no supported device.

On macOS arm64, `device list` performs passive USB enumeration and does not
claim an interface or open an MTP session. `device inspect --device <selector>`
requires one explicit, unique selection and performs the read-only sequence
`GetDeviceInfo`, `OpenSession`, `GetStorageIDs`, `GetStorageInfo` for the
reported storages, and one eligible `CloseSession`. It does not list objects,
read files, change device data, reset the device, or try to displace another
local client. Generic metadata responses add no `Qualified` capability
evidence.

On Windows x64 MSVC, `device list` uses Windows Portable Devices (WPD) manager
enumeration plus passive Configuration Manager PnP metadata to admit the
supported USB MTP profile. It does not open WPD device sessions during
discovery. `device inspect --device <selector>` opens only the explicitly
selected WPD device with read access and shared read/write access, enumerates
at most 16 storage functional objects, and queries an allowlist of their
properties. It does not enumerate device-root objects, recurse, read file
contents, or modify device content. Storage metadata is positive `Observed`
inventory evidence when present; an empty collection returns
`ProbeUnavailable`. Storage metadata does not qualify transfer capabilities.
The profile resolver obtains the configured root devnode independently with
Configuration Manager before walking the resolved devnode ancestry. It accepts
`CR_NO_SUCH_DEVNODE` as normal termination only at that independently
identified root; a successful presence check on another node is insufficient.
Root lookup and incomplete or ambiguous ancestry failures fail closed.

The Windows adapter registers for USB-interface notifications when the adapter
is created and retains that registration across successive discovery and
inspection calls. Each call owns and settles its COM apartment, WPD manager or
session, worker, cancellation dispatcher, and per-device lease. Adapter
teardown stops new calls, unregisters on the owner thread outside the callback,
waits for admitted callbacks and active calls to settle, then releases callback
context. A failed unregister or quiescence check is surfaced and callback
ownership remains retained.

An unchanged attachment keeps its generation across calls. Every USB interface
notification conservatively invalidates current generations. Enumeration
failure, cancellation during reconciliation, a notification racing a scan,
synchronization failure, or another known monitoring gap also invalidates
generations. The next complete reconciliation assigns new tokens from a
process-wide monotonic clock, so tracker reinitialization cannot reuse a token.
Generation exhaustion fails closed. If a full snapshot cannot be trusted, the
adapter returns an error instead of carrying an earlier attachment identity
forward.

Windows selectors are domain-separated hashes of the supported VID/PID and a
non-port-derived USB instance component. The instance component is a candidate
physical serial, not proof by system uniqueness alone that the selector is
stable across physical reconnects. The single approved qualification host
campaign must establish selector stability on the manually launched DBI
responder before that physical claim is treated as qualified. Responder
continuity remains `Unknown`; attachment identity does not establish responder
identity.

For cancellation during a selected WPD inspection, a per-call dispatcher
marshals the opened device interface through COM's Global Interface Table and
calls the device-wide WPD cancellation method from the dispatcher thread.
Microsoft's WPD guidance recommends a separate `IPortableDevice` instance for
each thread that calls WPD, so the current cross-thread, same-session
cancellation arrangement does not establish that the worker's native request
was cancelled or settled. WPD manager refresh and enumeration are synchronous
and expose no per-operation cancellation method. WPD asynchronous bulk-property
cancellation is scoped to a queued request context and completes through its
callback; it does not cover manager operations, Open, functional-object
enumeration, or other synchronous calls. These documented limitations are
provider feasibility gates, not guarantees supplied by NSCB's invocation
deadline.

The adapter joins the operation worker, closes the WPD session, revokes COM
interfaces, and releases the device lease only after native settlement is
established. If worker or dispatcher settlement, WPD Close, or COM interface
revocation is uncertain, the public error retains the sanitized native
failure codes and ownership remains quarantined across adapter recreation;
teardown reports the outstanding settlement state. A settled cancellation
with only a cancellation-dispatch failure keeps the ordinary `Cancelled`
error disposition and also reports that failure. The schema-v1 JSON error may
include `error.native_settlement_failures`; it is omitted when the failure set
is empty. These codes report cancellation or cleanup outcomes and never prove
that native work settled.

The macOS adapter is limited to macOS arm64 and the tested DBI USB profile:
VID `0x057e`, PID `0x201d`, interface 0, alternate setting 0, MTP class tuple
`06/01/01`, bulk IN `0x81`, and bulk OUT `0x01`. It does not set the USB
configuration or alternate setting. `nusb` is pinned to 0.2.9 for this target.
The adapter uses the crate's blocking `MaybeFuture::wait()` API and does not
enable its optional Tokio or smol features. `nusb` is licensed under
Apache-2.0 OR MIT; its macOS implementation uses IOKit. NSCB does not start or
manage a separate USB service.

The adapter holds an in-process per-device lease through terminal transfer
settlement and resource release. That prevents overlapping NSCB inspections
in this process; it does not coordinate with other applications or processes.
If another client owns the interface, inspection fails with the existing
`PrerequisiteUnavailable` error. An optional diagnostic explains that another
local MTP client may own the interface. NSCB never terminates or displaces it.
Native calls and delayed completion can outlast the invocation deadline; the
adapter retains the affected resources until safe release instead of reporting
terminal cancellation early.

Guest qualification supports protocol feasibility. It does not establish
direct macOS host availability. Native-host availability and final release
qualification remain subject to the separate obligations recorded under
[Issue #47](https://github.com/whatobiplays/NSCB/issues/47).

## Identity glossary

- **Stable physical-device identity:** the explicit selector derived from the
  supported vendor/product pair and USB serial. The selector is a
  domain-separated SHA-256 digest. It is not authentication or a promise of
  anonymity.
- **Connection identity:** an opaque host-issued token for the current
  transport attachment. A new attachment can have a different connection
  identity even when the physical device and MTP responder remain the same.
- **Responder continuity:** `Known` only when the host has a positive basis to
  compare responder instances; otherwise `Unknown`. The macOS adapter reports
  `Unknown` because IOKit attachment identity alone does not establish
  responder identity.
- **Attachment generation:** a host's token for the current USB attachment. It
  is a candidate connection identity, not a responder-instance identifier.

## Identity and continuity

`DeviceIdentityEvidence::Stable` carries a selector and proof that the adapter
considers stable across connections. This is the selected physical-device
identity used by the Engine. It is cooperative local evidence, not
authentication.

`ConnectionIdentity` identifies one current transport attachment. It changes
after each physical disconnect and reconnect, even when the same device keeps
its stable selector. A changed connection identity therefore does not, by
itself, prove that the responder restarted.

`ResponderInstanceContinuity` is either `Known(marker)` or `Unknown`. Hosts
report known continuity only when they have a positive basis to compare
observations as the same responder instance. The opaque marker is separate
from the physical-device selector, connection identity, and responder label.
A host must never reuse a marker for a different instance. When it cannot
establish the comparison basis, it reports `Unknown`. This cooperative local
contract does not require cryptographic authentication or promise detection of
every restart. Markers are never serialized.

Issue #31 reports that IOKit device and interface registry-entry IDs changed
after six DBI responder restart cycles and after a cable reconnect in the
tested configuration. This supports those IDs as candidate connection
generations. It does not show that every in-place responder restart changes
USB attachment identity or establish responder identity. A responder restart
could remain undetected when attachment identity stays the same.

## Commands and selection

```text
nscb device list [--json]
nscb device inspect --device <selector> [--json] [--diagnostics]
```

`--diagnostics` is valid only for `inspect`. It writes fixed, sanitized
provider-stage and failure-category lines to stderr after the adapter has
settled and released native resources. It does not add fields to schema-v1
JSON and never prints the USB serial, selector digest, or opaque attachment
identity.

`list` reports each observation and its capability states. A selector appears
only when its stable identity is unique in that discovery result. `inspect`
uses the selector exactly as listed. It rejects a missing or ambiguous
selection and never chooses another device.

Selectors contain 1 to 256 UTF-8 bytes, with no control characters or
surrounding whitespace. They cannot begin with `-`, which the CLI reserves for
options. Localized output preserves the selector value.

Schema-v1 list and inspection JSON expose continuity only at
`capabilities.responder_continuity`. The value remains `known` or `unknown`.
`DeviceSummary::responder_continuity` and
`DeviceInspection::responder_continuity` remain convenience accessors and
delegate to `CapabilityNegotiation`. Opaque responder and connection
identifiers are omitted.

Exit code 2 reports command usage errors. Exit code 3 reports an invalid
selector. Exit code 4 reports a missing or ambiguous selection, stale binding,
or unknown responder continuity during plan binding. Exit code 5 reports an
unavailable adapter or another provider/device failure. Exit code 6 reports
cancellation or an expired invocation deadline.

## Capability states

- `Unknown`: evidence does not establish support or lack of support, or the
  evidence conflicts.
- `Observed`: the host reported capability-related information. A native
  positive probe stays in this state until the Engine defines requirements
  for that operation.
- `Qualified`: positive evidence meets the Engine's modeled requirements.
  Deterministic tests can qualify synthetic evidence when responder continuity
  is known. `Synthetic` provenance carries no physical-device claim.
- `Unsupported`: evidence establishes that the capability is unsupported.
- `Unavailable`: a probe or required prerequisite could not complete.

When continuity is unknown, fresh positive evidence that would otherwise
qualify is reported as `Observed`. Unknown continuity never produces
`Qualified`. Contradictory, unsupported, unavailable, generic, and native
evidence retain their existing interpretations. Evidence belongs to one fresh
observation; NSCB does not carry earlier capability results forward.

## Fresh observations and plan bindings

Each discovery call returns a fresh, complete snapshot of current device
state. A host returns a typed error when it cannot establish that snapshot.
Read-only discovery, inspection, explicit selection, and capability
negotiation remain available when responder continuity is unknown.

Plan bindings remain opaque, non-executable snapshots. Creation requires known
continuity in both the captured selection and the fresh observation. Revalidation
rejects unknown current continuity. A changed known responder marker returns
`ResponderChanged`; unknown continuity returns
`ResponderContinuityUnknown`. Identity and connection changes retain
precedence over responder-continuity errors. An unchanged known marker permits
comparison; known-to-unknown, unknown-to-known, and unknown-to-unknown
transitions are rejected.

## Invocation cancellation and deadlines

`DeviceDiscoveryContext` combines the existing `CancellationHandle` with a
monotonic deadline for one call. The Engine provides context-aware discovery,
inspection, capability negotiation, selection, binding creation, and
revalidation through `discover_devices_with_context`,
`inspect_device_with_context`, `negotiate_capabilities_with_context`,
`select_device_with_context`, `create_device_plan_binding_with_context`, and
`revalidate_device_plan_with_context`. A host implements `discover_with_context`
to receive those controls. Legacy hosts keep working with the existing
uncontrolled methods; a context-aware call to a legacy host returns
`DiscoveryFailed` and never calls its uncontrolled `discover` method.

The Engine checks cancellation and deadline before and after the host call.
`is_cancelled()` is true when the handle is signaled or the deadline expires;
`is_expired()` reports deadline expiry alone. A context-aware host must also
check both while discovery is in progress and settle its own resources before
returning. This contract adds no device-operation authority and keeps the
transport cancellation requirements in force.

## Compatibility and scope

`DeviceDiscoveryErrorCode::ResponderContinuityUnknown` is a new public enum
variant. Downstream exhaustive matches must handle it; the CLI classifies it as
conflict exit code 4. Empty responder markers passed through the legacy
`DeviceObservation::new` constructor now mean unknown continuity. Existing
non-empty markers keep their known-continuity behavior. Schema-v1 JSON adds
`capabilities.responder_continuity` without exposing opaque identifiers.

Issue #30's historical closeout remains intact. This revision changes the
continuity requirement for fresh read-only observations. Plan bindings retain
strict continuity checks, and the cooperative local-device threat model does
not cover deliberate substitution, malicious local processes, or authenticated
responder identity.
