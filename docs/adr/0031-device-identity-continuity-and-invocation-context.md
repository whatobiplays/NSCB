# ADR 0031: Device identity continuity and invocation context

Status: Accepted

## Context

Issue #30 established the shared device-discovery contract and closed with a
requirement for every observation to identify a known responder instance.
Issue #31's passive macOS report records six DBI MTP restart cycles in which
IOKit device and interface registry-entry IDs changed. The report also records
changed IDs after a physical cable reconnect. These results apply to the
tested configuration. They do not prove that every responder restart changes
USB attachment identity or that attachment identity identifies the responder
instance. See [Issue #31](https://github.com/whatobiplays/NSCB/issues/31) for
the reported feasibility evidence and its limitations.

Read-only discovery can still provide useful current information when a host
cannot establish responder continuity. Requiring a universal responder
generation identifier would block those observations and would treat a
platform attachment token as stronger evidence than it provides.

## Decision

NSCB models three separate identity facts:

1. **Stable physical-device identity.** `DeviceIdentityEvidence::Stable`
   carries a caller-visible selector and the proof source. The selector
   supports explicit selection across connections. It is cooperative local
   evidence and does not authenticate a physical device.
2. **Current transport connection identity.** `ConnectionIdentity` belongs to
   one current attachment and changes after disconnect and reconnect. An
   attachment change can occur without a responder restart.
3. **Responder-instance continuity.** `ResponderInstanceContinuity` is
   `Known(ResponderInstanceIdentity)` or `Unknown`. A host reports known
   continuity only when it has a positive basis to compare observations as the
   same responder instance. The opaque marker is separate from selector,
   connection identity, and descriptive responder label, and must never be
   reused for a different instance. Report unknown when the comparison basis
   cannot be established. This cooperative contract does not require
   cryptographic authentication or promise detection of every restart.

Windows profile resolution establishes normal ancestry termination
independently: it obtains the configured root devnode with
`CM_Locate_DevNodeW` using a null device-instance ID, then accepts
`CR_NO_SUCH_DEVNODE` only when the current node is that root. A successful
presence check on another node does not prove that traversal reached the root.
Lookup failure or incomplete ancestry fails closed. This bounds profile
admission and does not strengthen the selector's reconnect-stability claim.

Every discovery call returns a fresh snapshot. Read-only discovery,
inspection, selection, and capability negotiation remain available when
continuity is unknown. The Engine downgrades otherwise-qualifying positive
capability evidence to `Observed`, keeps unsupported, unavailable, and
contradictory evidence semantics, and never carries evidence from an earlier
snapshot into a fresh observation.

Opaque plan bindings remain non-executable. Binding creation rejects unknown
continuity in either the captured selection or the fresh observation.
Revalidation rejects unknown current continuity. When all observations have
known continuity, the same marker preserves existing behavior and a changed
marker returns `ResponderChanged`. Any comparison involving unknown
continuity—known to unknown, unknown to known, or unknown to unknown—returns
`ResponderContinuityUnknown`. Stable-device and connection changes keep their
established error precedence. A caller can make a fresh selection after the
host reports known continuity again.

Context-aware discovery uses `DeviceDiscoveryContext`, which borrows the
existing `CancellationHandle` and carries a monotonic deadline for one
invocation. Its `is_cancelled()` predicate covers both a signaled handle and
an expired deadline; `is_expired()` reports deadline expiry alone. Six
additive Engine methods accept context. The host's context-aware discovery
method defaults to `DiscoveryFailed` and does not call the legacy
uncontrolled method.

## Threat model

The contract targets ordinary disconnects, responder interruptions, device
selection ambiguity, resource contention, malformed responses, and
operational failures in a cooperative local-device environment. It preserves
explicit selection and rejects observable stale state. It does not defend
against deliberate device substitution, malicious local processes, or
cryptographically authenticate a responder.

## Native adapter implications

IOKit attachment generation is a candidate `ConnectionIdentity`. The Issue
#31 observations make that candidate useful in the tested macOS configuration;
they do not make it a responder-instance identity or an unconditional restart
detector. A responder restart can remain undetected when the attachment
identity does not change.

The reduced identity requirement materially changes only the identity part of
the earlier nusb assessment: a future read-only enumerator may report current
device and connection identities with responder continuity unknown. That
removes a universal responder-generation token as a prerequisite for fresh
read-only observations. It does not resolve native transport cancellation
settlement or any other provider findings. No USB dependency or native adapter
is approved by this decision.

### Subsequent Issue #31 implementation disposition

Issue #31 later approved a bounded production adapter for the experimentally
tested DBI profile. The macOS arm64 build pins `nusb` 0.2.9 as a target-specific
dependency and uses its blocking API without enabling Tokio or smol. Passive
discovery reports unknown responder continuity. Explicit inspection checks
the selected attachment and performs only the approved read-only MTP metadata
sequence, with session cleanup and terminal resource settlement. The adapter
does not change USB configuration or alternate settings, reset the device, or
displace an interface owner.

This later implementation does not change the shared identity contract above.
IOKit attachment facts remain connection evidence, not responder identity.
The per-device lease coordinates this process only. Guest qualification
supports provider and protocol feasibility but does not prove direct macOS
host availability. Direct-host availability and final release qualification
remain open under Issue #47. The standalone qualification crate remains
experimental and is not a production dependency.

A future operation could establish sufficient continuity within one
invocation by obtaining a fresh explicit selection and an adapter-owned
session for that exact connection, then checking its state before and after
the operation and settling its resources before return. Separate invocations
would each establish their own session; they would not need to share a
persistent responder-generation identifier. This is an architectural option
for later review. It grants no operation or mutation authority here.

## Compatibility and migration

Two compatibility exceptions are approved for the shared contract revision:

1. `DeviceDiscoveryErrorCode::ResponderContinuityUnknown` is a new public enum
   variant. Downstream exhaustive matches must add an arm. The CLI maps it to
   conflict exit class 4.
2. Empty markers passed to the legacy `DeviceObservation::new` constructor now
   normalize to unknown continuity. Such observations remain available for
   read-only use, but their positive capability evidence is `Observed` and
   they cannot create or revalidate a plan binding.

Schema-v1 list and inspection JSON expose continuity only at
`capabilities.responder_continuity`, with value `known` or `unknown`.
Summary and inspection accessors delegate to `CapabilityNegotiation`;
opaque responder and connection identifiers remain absent. Consumers that
reject unknown fields should update their decoders.

Issue #30's historical closeout remains intact. This ADR revises only the
known-responder requirement for fresh read-only observations. Plan-binding
continuity, parser bounds, session ownership, cancellation settlement, and
prohibited recovery requirements remain in force. Final physical qualification
under [Issue #47](https://github.com/whatobiplays/NSCB/issues/47) remains
required.

## Rejected alternatives

- Requiring every platform to detect every in-place responder restart would
  reject useful read-only observations without evidence that attachment IDs
  provide that guarantee.
- Treating a USB attachment ID, responder label, or fabricated marker as a
  responder-instance identity would conflate separate evidence sources.
- Carrying capability evidence across observations with unknown continuity
  would allow stale evidence to qualify a current device.
- Permitting executable plan bindings under unknown continuity would weaken
  existing stale-state rejection.
- Adding a separate cancellation trait or binding-error API would duplicate
  the existing `CancellationHandle` and discovery error contract.
