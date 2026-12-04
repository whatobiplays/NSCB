# Device discovery

The Engine and CLI use one contract for listing, inspection, explicit
selection, capability negotiation, and plan revalidation. This build has no
native MTP adapter. Production discovery returns the typed
`AdapterUnavailable` provider/device error with exit code 5. A successful
empty result means discovery completed and found no devices.

## Commands

```text
nscb device list [--json]
nscb device inspect --device <selector> [--json]
```

`list` reports each observation and its capability states. A selector appears
only when its stable identity is unique in that discovery result. `inspect`
uses the selector value exactly as listed. It rejects a missing or ambiguous
selection and never chooses a different device.

Selectors must contain 1 to 256 UTF-8 bytes. They cannot contain control
characters or surrounding whitespace. A selector cannot begin with `-`
because the CLI reserves that prefix for options. Localized output preserves
the selector value exactly.

Exit code 2 reports command usage errors. Exit code 3 reports an invalid
selector. Exit code 4 reports a missing or ambiguous selection. Exit code 5
reports an unavailable adapter or another provider/device failure. Exit code
6 reports cancellation.

## Capability states

- `Unknown`: evidence does not establish support or lack of support, or the
  evidence conflicts.
- `Observed`: the host reported capability-related information. A native
  positive probe stays in this state until the Engine defines requirements
  for that operation.
- `Qualified`: positive evidence meets the Engine's modeled requirements. In
  this contract, deterministic tests can qualify explicitly synthetic
  evidence. Its `Synthetic` provenance marks test evidence and carries no
  physical-device claim.
- `Unsupported`: evidence establishes that the capability is unsupported.
- `Unavailable`: a probe or required prerequisite could not complete.

`NativeAdapter` provenance identifies the observer. It cannot qualify an
operation on its own. This contract does not establish a native adapter or
production qualification profile.

## Current observations and bindings

Each `DeviceDiscoveryHost::discover` call returns a fresh, complete snapshot
of current device state. If an adapter cannot establish that snapshot, it
returns a typed error. Cached observations never stand in for current state.

`ConnectionIdentity` changes after every disconnect and reconnect.
`ResponderInstanceIdentity` changes when a responder is replaced or
restarted, even when its name and version stay the same. Keep the marker stable
for the current instance and do not reuse it for another instance on the same
connection. Capability evidence belongs to the connection and responder
instance that produced it.

An Engine selection retains its discovery host borrow. A plan binding captures
the selected device and its current connection, responder instance, transport,
protocol, evidence, and required capability. The binding is opaque and carries
no device-operation authority. Revalidation queries the host captured by the
selection and rejects changed or stale state.
