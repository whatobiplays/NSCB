# Device discovery

The Engine and CLI share a read-only contract for listing, inspection,
explicit selection, capability negotiation, and plan revalidation. This build
has no native MTP adapter. Production discovery returns `AdapterUnavailable`
with exit code 5. A successful empty result means discovery completed and found
no devices.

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
nscb device inspect --device <selector> [--json]
```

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
