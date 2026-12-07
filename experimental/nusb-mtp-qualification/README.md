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

The command requires a profile, `--run-read-only`, and `--confirm-read-only`. The profile holds the approved VID/PID, a nonempty serial encoded as UTF-8 hex, the MTP interface and alternate setting, both bulk endpoint addresses, and an SD Card description. Add a volume identifier when the verified profile provides one. The example file is invalid until its values are replaced. Keep a completed profile outside the repository because it contains the device serial.

Every device with the profiled VID/PID must have a readable, nonempty serial, and exactly one must match. A missing or duplicate serial stops selection. The instrument records the selected attachment using the macOS IOKit registry entry ID, location ID, bus, address, and port chain. It rechecks that identity after opening the device, after claiming the interface, before endpoint creation, and before session cleanup. This tuple is a candidate connection-generation identity. It provides no DBI responder-instance identity.

Before claiming an interface, the instrument checks the active configuration for the unique profiled MTP interface, alternate setting, and bulk IN and OUT endpoints. It leaves the configuration and alternate setting as found. It does not detach a driver, clear a halt, or reset the device. The claim targets only the verified interface. A busy claim ends the attempt without retry or recovery.

An in-process lease is keyed by the physical VID/PID and serial. It stays held across attachment changes until every submitted transfer reaches terminal completion, USB handles are released, and the remote session state is recorded. The lease serializes calls in this process. It provides no coordination with other processes.

## Transfer and protocol limits

The driver submits one transfer at a time and polls nusb every 100 ms. Each transfer has a five-second timeout, and the invocation has a 60-second monotonic deadline. Cancellation calls `cancel_all`. The driver then waits for terminal completion while retaining the endpoint, interface, device, buffer, and lease. Settlement beyond five seconds fails the qualification threshold. The driver continues waiting and keeps ownership until completion. A native OS call or delayed completion callback can keep the command from returning.

Each container payload is limited to 1 MiB. Parsed datasets share a 2 MiB aggregate budget. Storage IDs and nested arrays have count limits. Before accepting a phase, the parser checks its container type, operation code, transaction ID, declared length, response parameters, and complete dataset shape.

The driver tracks USB completion, MTP transaction completion, remote session ownership, and local handle release separately. It sends `CloseSession` at most once, after this invocation positively owns the session, the last MTP transaction completed, and the selected connection remains valid. Cleanup has its own five-second transfer timeout and may continue after the functional deadline. An ambiguous command outcome or session state prevents `CloseSession` and recovery. Local cancellation does not confirm remote rollback or session closure.

## Trace and result handling

The trace reports MTP operation codes, container type, endpoint direction, byte counts, cancellation requests, terminal transfer status, and settlement time against the threshold. It omits the serial, IOKit identifiers, dataset bytes, storage IDs, and object names. A successful result reports the SD Card capacity and the number of storages inspected.

Use these outcomes for each physical trial:

1. `PASS`: the trial's required observable completed within its limits. The base probe passes only after a valid full sequence and a confirmed `CloseSession` response.
2. `FAIL`: protocol data was malformed or mismatched, the profile or interface was invalid, eligible cleanup failed, or settlement exceeded five seconds.
3. `INCONCLUSIVE`: cancellation occurred before a transfer was submitted, the transfer completed before cancellation took effect, or the terminal state was not observed.
4. `NOT RUN`: no physical trial command ran. Offline build and tests leave this status unchanged.

When the trace reports `TRANSFER_CANCEL_REQUESTED` and `CANCELLATION_PENDING`, wait for `TRANSFER_TERMINAL`. A `cancelled` terminal status with `within_threshold=true` passes the local transfer-cancellation and settlement trial. A `completed` status means normal completion may have raced with cancellation, so that trial is inconclusive. If settlement exceeds the threshold, record a failure and leave the instrument running until completion.

## Proposed physical qualification

This procedure is for a later hardware checkpoint with separate authorization. The current authorization covers offline work only.

Prepare a private profile with the owner-approved VID/PID and serial, observed active MTP interface descriptors, bulk endpoint addresses, and verified SD Card mapping. The example contains no usable values. Build from the repository root:

```sh
cargo build --release --locked --offline --manifest-path experimental/nusb-mtp-qualification/Cargo.toml
```

Confirm the Switch is operational and directly connected. Start DBI and activate MTP. Close other MTP clients, then run one probe:

```sh
experimental/nusb-mtp-qualification/target/release/nusb-mtp-qualification \
  --run-read-only \
  --confirm-read-only \
  --profile /absolute/path/to/private-profile.ini
```

Check the trace for the approved operation order and successful `CloseSession`. This trial covers device information and the SD Card capacity path for the tested DBI profile. It leaves object listing, file reads, and storage transfer unqualified.

To test responder interruption and cancellation, start with MTP active and run:

```sh
experimental/nusb-mtp-qualification/target/release/nusb-mtp-qualification \
  --run-read-only \
  --confirm-read-only \
  --hold-first-input \
  --profile /absolute/path/to/private-profile.ini
```

After the instrument sends `GetDeviceInfo`, it pauses before the first bulk-IN request. Stop DBI's MTP responder without unplugging the cable, then press Enter. When `TRANSFER_SUBMITTED endpoint=IN` appears, press Ctrl-C once. Leave the process open until terminal completion. If the interface disconnects before submission, record a disconnect result. If the transfer reaches any terminal status other than `cancelled`, mark the cancellation trial inconclusive. This trial occurs before `OpenSession`, so it covers local transfer cancellation and settlement only. It does not test cleanup of an owned MTP session. Restart DBI's MTP responder after the process exits.

For a physical disconnect trial, run the ordinary probe with MTP active. Unplug the cable after a bulk-IN transfer is submitted and before its terminal line appears. Reconnect after terminal completion and process exit. Record nusb's result, resource settlement, and remote session state. If no submitted transfer overlaps the unplug, mark the trial inconclusive. Do not retry a session command or claim remote session closure.

The `--contention-control` option checks the same-process lease, then runs one probe. Its trace reports `scope=in_process`. Offline tests hold the lease in one thread while a second thread contends, including across attachment identities. Do not start a second process against the same Switch. The lease does not coordinate processes, and this instrument cannot establish cross-process exclusion. If another application holds the interface, record the claim result. Do not stop that application or retry the claim.

The invocation, transfer, settlement, and container limits are qualification thresholds. They do not bound the command's wall-clock return time. Preserve traces without identifiers or payloads. Successful capacity inspection does not qualify storage transfer.
