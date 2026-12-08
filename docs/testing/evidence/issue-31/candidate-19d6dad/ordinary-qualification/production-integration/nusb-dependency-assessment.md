# Issue #31 nusb dependency assessment

This assessment records the dependency and provider limits for the macOS MTP
adapter. It does not qualify a production release or extend the approved
device profile.

## Dependency selection

`Cargo.toml` selects `nusb = "=0.2.9"` only for `aarch64-apple-darwin`.
`Cargo.lock` pins that version and checksum. Locked offline metadata resolved
the following target dependency closure and declared license expressions:

| Package | Version | Declared license expression |
| --- | --- | --- |
| `nusb` | 0.2.9 | Apache-2.0 OR MIT |
| `core-foundation` | 0.10.1 | MIT OR Apache-2.0 |
| `core-foundation-sys` | 0.8.7 | MIT OR Apache-2.0 |
| `futures-core` | 0.3.34 | MIT OR Apache-2.0 |
| `io-kit-sys` | 0.5.0 | MIT OR Apache-2.0 |
| `libc` | 0.2.190 | MIT OR Apache-2.0 |
| `log` | 0.4.34 | MIT OR Apache-2.0 |
| `mach2` | 0.5.0 | BSD-2-Clause OR MIT OR Apache-2.0 |
| `slab` | 0.4.12 | MIT |

No nusb optional features are selected. The adapter does not enable a Tokio or
smol integration. These are the license expressions declared by the locked
package metadata; this inventory is not a review of license texts or a legal
opinion.

## macOS event-loop and blocking behavior

The macOS backend registers IOKit event sources on a process-wide Core
Foundation run loop. The loop thread is started when needed. Dropping a
registration removes its source; dropping the last registration requests loop
shutdown. That request is asynchronous and does not join the thread, so
dropping a registration is not evidence that the event-loop thread has
already exited.

The adapter waits synchronously for enumeration, opening, and interface
claiming futures. A native OS call can block beyond an invocation deadline or
delay cancellation observation. The approved contract requires cooperative
cancellation and safe settlement, and does not promise a wall-clock return
bound. USB transfer ownership remains with the invocation until terminal
completion and safe release are established.

## Qualified profile and evidence limits

The production adapter is restricted to Apple Silicon macOS. Its built-in DBI
descriptor profile requires VID/PID `057e:201d`, interface 0, alternate setting
0, MTP class tuple `06/01/01`, bulk IN `0x81`, bulk OUT `0x01`, and interrupt-IN
endpoint `0x82`. Production obtains the serial from the explicitly selected
passive discovery result. The private profile, including its serial selector,
belongs exclusively to the standalone experimental instrument; production
does not read it. Admission validates the interrupt endpoint descriptor but
never opens or uses it. The SD Card mapping `1: SD Card` remains profile-specific
and provisional where the responder description does not establish the mapping.

The successful read-only MTP exchange was performed in the existing UTM
macOS guest with USB passthrough. It supports protocol feasibility for the
tested Switch firmware 23.5.0 and DBI 905-ru. The earlier direct-host
interface-contention failure and the inconclusive first guest trial remain
preserved. Guest success does not establish direct-host interface
availability, behavior across other firmware or DBI versions, or support for
operations outside GetDeviceInfo, OpenSession, GetStorageIDs,
GetStorageInfo, and eligible CloseSession cleanup. Direct-host availability
and final release qualification remain open.
