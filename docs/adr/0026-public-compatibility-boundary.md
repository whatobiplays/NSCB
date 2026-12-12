# Govern the explicit 1.x public compatibility surface

NSCB treats its supported Rust facade, explicit CLI commands/flags and exit classes, normal JSON/JSONL schemas, JSON batch-input list schemas, extracted-content manifest schemas, configuration keys and migration expectations, stable machine-readable error semantics, and documented supported-platform floors as compatibility-governed public surfaces for the 1.x line. Breaking any of those requires a breaking release, while TUI layout/copy, diagnostics formatting, provider internals, and Plan snapshot structure are intentionally not stable APIs. Once a stable error code ships, its semantic meaning is never reassigned during 1.x; compatible releases may add new codes, and consumers must tolerate unknown newer codes within the documented error class.

Schema-v1 `--json` errors may carry the optional additive
`error.native_settlement_failures` array. The stable entries identify reported
native cancellation or cleanup failures and do not establish successful
settlement. The array is omitted when empty; existing error codes, process
exit classes, and ordinary settled-cancellation precedence retain their
existing meanings. Consumers that reject unknown object members must tolerate
this additive field.

The stable v1 device CLI hierarchy is intent-oriented: `device list`, `device inspect`, `device install`, `device transfer`, `device dump`, and `device inventory`; device selectors and transport choices are options on applicable operations rather than transport-specific command namespaces. Stable release checking is `nscb update check`, with an explicit prerelease-testing option where supported; v1 deliberately has no `update install` command.
