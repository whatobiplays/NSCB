# Checkpoint Correction Review

- Reviewed HEAD: `128d01781cdcf7fe77f9b9114306fd3c049169a3`
- Tree: `af0e4b9e1b23229d09a5384456053952c5259fcc`
Current source-only diff SHA-256: `6f335778003fd402e775820384932f22458b3b379f09478fe9f8018f40cdf80f`

## Receipt checkpoint

**Resolved.** `receipt-store-committed` is after the `!serialized || locked_store.is_none()` uncertainty return and only inside the `current_attempt_committed` branch (`src/split_operation/direct_fat32.rs:2392, 2408-2416`). The subprocess regression supplies an unserialized writer, expects `PublicationUncertain`, and checks that the checkpoint marker is absent (`src/split_operation/direct_fat32.rs:8296-8358`).

## Shared helper and release gating

**Duplicate marker/block helper resolved.** The direct-path adapter checks the test failpoint and delegates to the shared helper in `split_trust.rs`; environment constants and marker/block implementation are shared (`src/split_operation/direct_fat32.rs:2662-2686`; `src/split_trust.rs:1312-1334`). The adapter, constants, helper, and direct-path checkpoint call sites are `#[cfg(test)]`.

Trust-store checkpoints are confined to `#[cfg(test)]` branches. The corresponding `#[cfg(not(test))]` branches retain the original `atomic_write` and `remove_pending` behavior (`src/split_trust.rs:1263-1278, 1288-1309`). `SplitTestFailpoint` remains gated by `cfg(any(test, debug_assertions))`; the process-loss marker/block hooks are absent from release compilation. No production behavior change was found.

## Test harness

The parent waits for exact marker bytes, rechecks them, then kills and reaps the child; timeout paths also kill and reap (`src/split_operation/direct_fat32.rs:8253-8285`). The unserialized-writer subprocess exits with the expected uncertainty and no marker. The harness is sound by inspection. Tests were not run; this does not qualify real-volume disconnection or durability.
