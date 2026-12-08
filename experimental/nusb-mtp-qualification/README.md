# Standalone nusb MTP qualification instrument

This crate runs one read-only DBI storage-capacity probe on macOS. It has a separate manifest and `Cargo.lock`, and it is absent from NSCB's workspace, product dependencies, distribution files, and public API. The lockfile pins `nusb` to exactly `0.2.9`.

The instrument sends only these MTP operations:

1. `GetDeviceInfo`
2. `OpenSession`
3. `GetStorageIDs`
4. `GetStorageInfo` for each reported storage, so the SD Card can be found by the approved description and optional volume identifier
5. One eligible `CloseSession`

The probe is limited to those five operations. It has no object listing, file read, mutation, or recovery command.

## Build and offline checks

Run these commands from the repository root. They build and test the crate without selecting a USB device:

```sh
cargo fmt --manifest-path experimental/nusb-mtp-qualification/Cargo.toml -- --check
cargo test --locked --offline --manifest-path experimental/nusb-mtp-qualification/Cargo.toml
cargo check --locked --offline --manifest-path experimental/nusb-mtp-qualification/Cargo.toml --all-targets
cargo build --release --locked --offline --manifest-path experimental/nusb-mtp-qualification/Cargo.toml
```

The tests use fake transfer queues and byte fixtures. The CLI subprocess test runs `--help`; that path exits before loading a profile or calling nusb. No build script or test enumerates, opens, claims, or communicates with a USB device.

## Dependency and test boundary

The direct dependencies are `nusb` 0.2.9, `ctrlc` 3.5.3, and macOS-only `libc` 0.2.191. The operator gate uses `libc` to poll standard input in 100 ms intervals, so Ctrl-C can cancel the wait without leaving a blocking read behind. The instrument crate uses the repository's MIT license; dependency licenses remain those declared by each dependency.

Offline tests exercise the instrument's protocol parser and lifecycle driver with fake transfers and byte fixtures. They do not execute the nusb adapter. The CLI subprocess test runs only `--help`. Build and test commands do not enumerate, open, claim, or communicate with a USB device.

## Device selection and ownership

The command requires a profile, `--run-read-only`, and `--confirm-read-only`. Hardware admission is limited to the owner-approved DBI profile: VID `0x057e`, PID `0x201d`, interface `0`, and alternate setting `0`. The profile also needs a nonempty UTF-8 serial, verified bulk endpoint addresses, and the SD Card description. Add a volume identifier when the verified profile provides one. Keep the completed profile outside the repository because it contains the device serial.

Every device with the profiled VID/PID must have a readable, nonempty serial, and exactly one must match. A missing or duplicate serial stops selection. The instrument records the selected attachment using the macOS IOKit registry entry ID, location ID, bus, address, and port chain. It rechecks that identity after opening the device, after claiming the interface, before endpoint creation, and before session cleanup. This tuple is a candidate connection-generation identity. It provides no DBI responder-instance identity.

Before claiming an interface, the instrument requires exactly one interface-0 descriptor at alternate setting 0 and validates its MTP class tuple and bulk endpoints. It does not change configuration or alternate settings. The trace records descriptor evidence only; nusb 0.2.9's macOS `get_alt_setting()` value is cached claim state, not an independent read of the device's active setting. The instrument does not detach a driver, clear a halt, or reset the device. A busy claim is reported separately and ends the attempt without retry or recovery.

An in-process lease is keyed by the physical VID/PID and serial. It stays held across attachment changes until submitted transfers reach terminal completion, local USB handles are dropped, and the remote session state is recorded. The trace marks endpoint, interface, device-handle, and lease release separately. The lease serializes calls in this process and does not coordinate with other processes.

## Transfer and protocol limits

The driver submits one transfer at a time and polls nusb every 100 ms. Each transfer has a five-second timeout, and the invocation has a 60-second monotonic deadline. Settlement timing starts just before `cancel_all`, so time spent inside that call counts toward the five-second observation threshold. Cancellation is requested only while a transfer is pending. The driver retains the endpoint, interface, device, buffer, and lease until terminal completion. Crossing the settlement threshold records a failure but does not release those resources. A native OS call or delayed completion callback can keep the command from returning.

Each container payload is limited to 1 MiB. Parsed datasets share a 2 MiB aggregate budget. The receiver assembles fragmented containers and preserves bounded coalesced read-ahead. Zero-length packets are allowed but do not reset the five-second no-progress timer, including during cleanup reception. Storage IDs and nested arrays have count limits. Before accepting a phase, the parser checks its container type, operation code, transaction ID, declared length, response parameters, and complete dataset shape.

The driver tracks USB completion, MTP transaction completion, remote session ownership, and local handle release separately. It sends `CloseSession` at most once, after this invocation positively owns the session, the last MTP transaction completed, and the selected connection remains valid. Cleanup has its own five-second transfer timeout and may continue after the functional deadline. An ambiguous command outcome or session state prevents `CloseSession` and recovery. Local cancellation does not confirm remote rollback or session closure.

## Trace and result handling

The trace reports MTP operation codes, container type, endpoint direction, byte counts, cancellation requests, terminal transfer status, settlement time, and local resource-release events. It omits the serial, IOKit identifiers, dataset bytes, storage IDs, and object names. A successful result includes SD Card capacity and free-space bytes so they can be compared with independent on-device observations, plus the number of storages inspected.

Use these outcomes for each physical trial:

1. `PASS`: the trial's required observable completed within its limits. The ordinary probe passes only after a valid full sequence and a confirmed `CloseSession` response. A cancellation trial also requires evidence that cancellation was requested against a pending transfer, a terminal `cancelled` status, and settlement within five seconds.
2. `FAIL`: protocol data was malformed or mismatched, the profile or interface was invalid, eligible cleanup failed, or settlement exceeded five seconds.
3. `INCONCLUSIVE`: cancellation occurred before a transfer was submitted, the transfer completed before cancellation took effect, or the terminal state was not observed.
4. `NOT RUN`: no physical trial command ran. Offline build and tests leave this status unchanged.

When the trace reports `TRANSFER_CANCEL_REQUESTED ... against_pending=true` and `CANCELLATION_PENDING`, wait for `TRANSFER_TERMINAL`. A `cancelled` terminal status with `within_threshold=true` passes the local cancellation and settlement trial. If the transfer completes as the signal arrives, its positive response remains available to the protocol driver, but the cancellation trial is inconclusive because no cancellation request against a pending transfer was observed. If the trace reports `SETTLEMENT_THRESHOLD=FAIL resources_retained=true`, record a failure and leave the instrument running until terminal completion and safe release.

## Proposed physical qualification

This is a staged procedure for a later hardware checkpoint. The current authorization covers offline work only. The first separately authorized hardware trial must be the ordinary successful read-only probe below. Review its sanitized trace and compare its capacity and free-space values with independent on-device observations before authorizing any cancellation, disconnect, or contention trial.

Prepare a private profile with the owner-approved VID/PID and serial, interface 0 at descriptor alternate setting 0, the verified bulk endpoint addresses, and the SD Card mapping. Do not use `get_alt_setting()` as independent active-setting evidence. Build from the repository root:

```sh
cargo build --release --locked --offline --manifest-path experimental/nusb-mtp-qualification/Cargo.toml
```

For this first trial, confirm that the Switch is operational, the cable is connected directly, DBI is running, MTP is active, and no other host client is using the interface. Run exactly one ordinary probe:

```sh
experimental/nusb-mtp-qualification/target/release/nusb-mtp-qualification \
  --run-read-only \
  --confirm-read-only \
  --profile /absolute/path/to/private-profile.ini
```

Check the trace for the approved operation order, successful `CloseSession`, terminal transfers, and endpoint/interface/device-handle/lease release. Record the reported SD Card capacity and free-space values beside the independent on-device observations. This trial covers device information and SD Card capacity inspection for the tested DBI profile. It leaves object listing, file reads, and storage transfer unqualified. Stop here and review the result before any later trial.

Only after the ordinary-probe result has been reviewed and a separate cancellation trial is authorized, start with MTP active and run:

```sh
experimental/nusb-mtp-qualification/target/release/nusb-mtp-qualification \
  --run-read-only \
  --confirm-read-only \
  --hold-first-input \
  --profile /absolute/path/to/private-profile.ini
```

After `GetDeviceInfo` is sent, the operator gate waits before the first bulk-IN request and observes both caller cancellation and the invocation deadline. Stop DBI's MTP responder without unplugging the cable, then press Enter. When `TRANSFER_SUBMITTED endpoint=IN` appears, press Ctrl-C once. Leave the process open until terminal completion and release evidence appear. If cancellation was not requested while the transfer was pending, mark the cancellation trial inconclusive. If settlement exceeds five seconds, record a failure and keep the process open until resources settle. This trial occurs before `OpenSession`, so it does not test cleanup of an owned MTP session. Restart DBI's MTP responder after the process exits.

Only after a separate disconnect trial is authorized, run the ordinary probe with MTP active. Unplug the cable after a bulk-IN transfer is submitted and before its terminal line appears. Reconnect after terminal completion, handle-release evidence, and process exit. Record nusb's result, local resource and lease release, and remote session state as known or unknown. If no submitted transfer overlaps the unplug, mark the trial inconclusive. Do not retry a session command or claim remote session closure.

The `--contention-control` option checks the in-process lease sequentially and then runs one probe. Its `scope=in_process` result is not a physical contention trial and does not overlap another holder with an outstanding transfer. Offline tests exercise in-process lease contention across attachment identities. The lease does not coordinate processes, and this instrument has no coordinated external-holder trial. Report physical contention as `NOT RUN` until a competing-holder procedure is separately reviewed and authorized. If another application already holds the interface, record the distinct busy-claim result; do not stop that application or retry the claim.

The invocation, transfer, settlement, and container limits are qualification thresholds. They do not bound the command's wall-clock return time. Preserve traces without identifiers or payloads. Successful capacity inspection does not qualify storage transfer.
