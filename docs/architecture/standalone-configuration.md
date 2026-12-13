# Standalone configuration architecture

## Scope and ownership

Persistent standalone state is owned by the `nscb` executable, not by the
public Engine library. The `src/standalone` binary-only module handles global
information commands, configuration, key replacement, native paths, the
implicit Copy destination, and durable Job history. Engine execution uses a
private optional publication authority. Its public immutable plan snapshot
reports publication through a separate optional value. Destination and
workspace selections, conflict-policy provenance, configuration, and history
remain in the standalone layer. The copy-through resolver also supports one
missing final destination-directory component beneath an existing canonical
anchor. Immutable planning records that state without creating or write-probing the directory;
execution revalidates the anchor and creates the directory before publication.

This boundary keeps embedded hosts in control of runtime, storage, lifecycle,
and destination policy. It also prevents an embedding application from loading
or creating a user's NSCB CLI configuration as a library side effect.

## Startup sequence

The binary handles arguments in this order:

1. If the first argument is `-h`, `--help`, `-V`, or `--version`, write the
   global information and exit without creating configuration.
2. If the command is `config` or `keys`, run the standalone command handler.
   These handlers load or initialize configuration before acting.
3. For every other normal command, including `jobs list`, `jobs show`, and
   `jobs clear`, load or initialize configuration before constructing the
   Engine or invoking CLI planning. `jobs retry` reconstructs a typed Copy
   request and replans under the loaded configuration.
4. For standalone Copy, resolve an omitted destination through the loaded
   configuration and then pass a concrete destination to the Engine.

A configuration startup failure is reported through the same human/machine
separation as a handled command failure. A requested `--json` or `--jsonl` mode
receives one versioned error document on stdout; JSONL job events are not
started before a Copy job is admitted. Human diagnostics use stderr.
Configuration failures use exit class 2. A path that cannot be represented as
UTF-8 for the standalone contract uses exit class 3. Configuration path
representation is checked before loading, locking, or first-use creation, so
`config path`, `config show`, and ordinary command startup fail without
creating or changing configuration state when that path is unrepresentable.

## Native path policy

The path resolver has four independent results:

- The per-user configuration file is `<per-user config base>/NSCB/config.toml`.
- The per-user Job database is `<platform-local data base>/NSCB/jobs.sqlite3`.
- The conventional key file is `<user profile>/.switch/prod.keys`.
- The default output base is `dirs::document_dir()/NSCB_output`.

The configuration and profile bases must be absolute before NSCB appends the
`NSCB` or `.switch/prod.keys` product path. Normal startup creates the
configuration parent directories when needed. A configured key path is stored
without requiring the key file to exist; commands that use or replace the file
handle its availability.
On Linux, `dirs` supplies XDG configuration semantics and reads the
`XDG_DOCUMENTS_DIR` user-directory definition. On Windows, `APPDATA` and
`USERPROFILE` select the configuration and key-file bases when those standard
environment values are present. If either is absent, NSCB uses the matching
native known-folder result. The default output continues to use the native
Documents known folder. On macOS, configuration uses Application Support and
the default output uses Documents under the home directory.

Output policy is separate from configuration path policy. An unresolved
configuration root is a configuration failure. The Documents resolver has its
own availability rules: an implicit Copy destination requires an absolute,
existing Documents directory. `NSCB_output` may be missing. Planning records an
existing canonical anchor without creating or write-probing the child;
execution creates that one final child after source preflight and before atomic
publication. NSCB does not recursively create a missing Documents path or
choose a fallback. This resolution is needed only when `output_dir` is unset and
a command needs the default. An explicit `output_dir` lets `config show` render
configuration without resolving Documents.

## Job history state

SQLite history is owned only by the standalone executable and lives beside
standalone state under the platform-local application-data root. The database
uses NSCB's SQLite application ID, a checked integer schema version, foreign
keys, WAL journaling, full synchronization, restrictive Unix permissions, and
a bounded busy timeout. A cross-process schema-initialization lock serializes
first use and migration. It prevents two processes from racing while creating
the database, changing journal mode, or applying a schema migration.

The current schema is version 6. A single Copy keeps its filesystem path in
`jobs.source`; an independent batch leaves that column `NULL`. A tagged
`batch_intents` row stores the ordered batch plan. The separate tagged
`batch_source_intents` row stores each item's source path and selection
provenance, so the Job source column never exposes serialized intent as a path.
Ordered `job_items` rows retain each stable key and path.

`batch_item_checkpoints` stores one sequence, terminal item state, outcome,
failure, publication classification, and evidence document per item. Batch
`job_artifacts` rows carry their `item_key` and use a composite foreign key to
the owning Job item; single-Copy artifacts remain Job-owned. Checkpoint evidence
is authoritative, and the relational artifact rows project the same per-item
evidence. Checks constrain intent schema and kind, item states, publication
states, and checkpoint sequence. Composite foreign keys bind checkpoints and
artifacts to their ordered Job items. Owner triggers reject batch intent or
source intent on a single-Copy Job and reject artifacts whose owner type does
not match the submission kind. Three v5 triggers require every checkpoint to
belong to an `independent_batch` Job, including direct inserts, checkpoint
updates, and changes to a checkpoint-owning Job's submission kind. Health
validation checks both the trigger definitions and existing checkpoint owners.

Schema v6 allows exactly `not_started`, `unknown`, `uncertain`,
`published_unresolved`, `completed`, `not_completed`, and `not_applicable` as
publication states. Each of the six publishing states requires non-NULL values
for `destination`, `destination_selection`, `workspace`, `workspace_selection`,
`conflict_policy`, and `conflict_policy_provenance`. `not_applicable` requires
all six fields to be NULL. SQL enforces this state and presence contract; it
does not add value-domain or provenance-pair restrictions. Typed admission and
actionable-intent reconstruction validate values before execution or retry.
History inspection preserves legacy values, and migration does not normalize
them. Invalid actionable retry inputs continue to fail before admission.

Jobs also carry a typed operation kind. `xci_trim` is valid only for XCI trim
outcomes: `trimmed` requires a successful publishing Job with all six
publication fields, while `already_trimmed` requires successful
`not_applicable` completion with all six fields absent and no artifacts. The
history completion transaction checks kind, state, outcome, applicability,
metadata presence, and artifact consistency together. XCI-trim retry is
rejected before admission.

After planning succeeds, the process locks one persistent entry in the fixed
slot registry before opening the admission writer transaction. The admission
transaction stores the new Job and an opaque claim token in SQLite and links
that claim to the slot, along with the per-item planning intent. Each V3 slot
file contains only its immutable opaque slot ID. A released legacy V2 record is
rewritten in place to that identity-only form only after SQLite confirms that
no blocking claim remains and the process holds the exclusive slot lock. The
version marker is made durable before the legacy suffix is truncated, so an
interrupted conversion remains parseable. Slot files are never unlinked or
replaced. The transaction commits before filesystem execution may begin. The
process transitions the Job to `running` only after admission, and a failure
prevents workspace mutation.
The operating system releases the slot's advisory lock when the owning process
exits; PID values, timestamps, and pathname presence are not ownership proof.

Recovery and history commands scan admitted/running records. They try to lock
the recorded slot without waiting and verify its stable slot ID against the
SQLite slot mapping. The Job ID and claim token are stored in SQLite and
rechecked in the recovery transaction; legacy V2 owner fields, when present,
must match those values. Lease acquisition failure, token mismatch, missing
slot evidence, or ambiguity preserves the current state. Lock release proves
the previous owner exited; a publishing claim whose outcome is unresolved
remains blocking until a separately justified reconciliation transition.
History retains common source intent, completion snapshots, and item evidence
needed for reconciliation. Publishing Jobs also retain selected destination and
workspace, conflict-policy provenance, and returned publication artifacts.
Retry Jobs retain their parent and conflict-policy lineage.

Publication applicability comes from the immutable typed plan, not from the
operation outcome. A no-publication admission creates one Job with no assigned
item destinations, batch or batch-source intent, parent or retry lineage, or
artifacts. An unassigned item destination uses the existing unassigned
representation. The Job does not resolve or inspect destination or workspace
paths, acquire destination locks, stage files, or publish output. No-publication
batch, retry, failed-item retry, and artifact support are excluded.

The no-publication Job keeps `not_applicable` through admission, execution,
terminal success, failure, cancellation, and interruption reconciliation. Its
claim remains active during execution and is released in the same transaction
as terminal completion. Interruption reconciliation releases the claim only
after acquiring the slot lease and verifying the stable slot ID, exact Job ID,
claim token, outstanding claim, and registry ownership. It then marks the Job
interrupted and releases the claim atomically. The interrupted record remains
nonpruneable. Missing or contradictory ownership evidence fails closed without
changing the Job or claim. Publishing interruption retains the existing
`unknown` state and unresolved claim behavior.

Completion updates are committed before terminal JSON/JSONL or human delivery.
If that update fails after filesystem execution, the CLI reports a stable
history error and keeps the prior running record available for later
interruption/reconciliation; it never reports an untracked success silently.
History never stores copied content bytes, keys, credentials, helper output,
or secret values.

Private-image redaction follows the `xci_trim` operation identity, regardless
of whether the Job publishes. Remove private source and derived output hashes
from admission, result, snapshot, item, provenance, and artifact evidence,
including failed and uncertain publishing attempts. Preserve path, length,
filesystem identity, role, and status evidence needed for reconciliation.
Existing unrelated publishing and Split qualification hashes keep their
current representation. The v5-to-v6 migration copies existing JSON unchanged;
historical records remain inspectable as stored.

For an independent batch, the host checkpoint is committed after every item
before the next item starts. The item checkpoint transaction updates its
`job_items` row and inserts one evidence row with a strictly increasing
sequence. Aggregate completion verifies every item against its checkpoint,
writes the terminal result and artifacts in one transaction, and preserves
prior checkpoints if that aggregate transaction rolls back. A failed checkpoint
on the current result is persisted during finalization when its evidence is
complete. An interrupted batch keeps committed item results and marks only
unfinished items as interrupted; NSCB never resumes the batch automatically.

The `standalone-job-history` Cargo feature is opt-in and required by the
standalone binary. It alone activates the optional `rusqlite` dependency;
standalone build and test commands enable it explicitly. The embedded library
default graph excludes the standalone history modules and SQLite. The
equivalent dependency-free build remains covered by
`cargo check --locked --lib --no-default-features`.

Automatic pruning runs after terminal completion and retains the newest 1,000
terminal Jobs with `pruneable = 1`. Interrupted Jobs and Jobs with uncertain
publication, cleanup retention, or retained artifact evidence use
`pruneable = 0` and do not count against that ordinary cap. Unresolved
protected evidence may raise the total above 1,000 until reconciliation.
Settled, artifact-free terminal no-publication Jobs may use `pruneable = 1` and
count toward the same cap; interrupted no-publication Jobs remain nonpruneable.
Parent linkage is a textual Job ID, so a child remains inspectable if its
parent record is pruned.
`jobs clear` deletes terminal history rows and cascading item/artifact rows in
one transaction and preserves admitted/running and unknown future-state rows.
Before that transaction, opening history may initialize or inspect the
persistent database, SQLite sidecars, schema lock, and fixed lease-slot files.
The clear operation does not delete published outputs, workspaces,
configuration, caches, keys, or operation artifacts. The deletion predicate is
an explicit terminal-state allowlist.

A result without an outcome but with an actual returned
`PublishedDestination` artifact is recorded as `published_unresolved` and is
nonpruneable. An explicit publication-uncertain failure is recorded as
`uncertain`. Neither state is interpreted as `not_completed` or used as proof of
cleanup ownership.

For a nontrivial history migration, NSCB writes and verifies a recovery copy
before applying schema changes. The v2-to-v3 migration opens an immediate
transaction to coordinate writers and check legacy owners, then creates or
validates its backup before executing schema statements in that transaction.
The v3-to-v4 migration still creates or verifies `jobs.sqlite3.v3.bak` against
the committed v3 database before running its schema statements. Verification
checks SQLite integrity, the NSCB application ID and schema version, schema
definitions, and every table's rows.

The v4-to-v5 migration holds an immediate writer transaction across validation,
backup, trigger installation, and the version change. It rejects existing
cross-kind checkpoint rows without deleting or reclassifying them. Before the
DDL runs, NSCB creates or verifies `jobs.sqlite3.v4.bak` against the v4 schema
and all logical rows. A pending v4 database created by an older binary can
still have `user_version = 0`; NSCB accepts that marker only for a complete
pending v4 schema without v5 triggers. Its backup keeps marker 0 while using
the `.v4.bak` name. Fresh v6 schema creation commits `user_version = 6` with
the schema, before lease-slot initialization. The registry remains pending
until slot initialization finishes. Both ready and pending v5 databases carry
marker 5, so a v4 binary rejects them. A v5 binary rejects v6 databases.

Backup verification compares the schema and logical table rows. SQLite may
create or update journal, WAL, and SHM files during ordinary database work;
those sidecar changes are not evidence that the logical rows changed.

If backup creation, backup verification, or directory synchronization fails,
the migration stops before committing schema changes. A DDL or transaction
failure rolls back the triggers and version marker; SQLite leaves the v4
database readable, and the verified backup remains available. A process crash
before commit has the same schema result. On restart, NSCB validates the
database's version and registry state, then retries migration or finishes
pending lease-slot initialization.

The v4 backup is a snapshot from before migration, not a lossless downgrade.
Restoring it after v5 has accepted new history can discard those later writes;
reconcile that activity before resuming. Stop all NSCB processes first. Keep
the current `jobs.sqlite3` and any matching `-wal` and `-shm` files together as
a retained set. Do not place those v5 sidecars beside the restored v4 file,
where SQLite could replay the v5 WAL into it. Preserve the persistent lease
slot registry and its files; do not regenerate slot IDs, clear claims, or
reset lease authority. Before reopening history, reconcile the restored claim
rows with the preserved slot mapping and files. Leave the database offline if
any claim is unresolved or the mapping does not agree. A v3 binary rejects v4,
v5, and v6 databases; a v4 binary rejects v5 and v6. Restoring a matching
pre-migration snapshot is required before using an older binary.

### Version 5 to version 6 migration

The v4-to-v5 migration always writes schema marker 5 and validates a v5
schema. A pending v4 database with marker 0 remains eligible for the existing
recovery path: validate it as pending v4, migrate it to v5, then apply v5-to-v6.
The v5-to-v6 migration makes a durable, verified `jobs.sqlite3.v5.bak` before
changing the database and preserves the v5 source marker in that backup.

The v5-to-v6 Jobs-table rebuild runs transactionally. Configure foreign-key
enforcement outside the transaction as SQLite requires. Inside the migration
transaction, temporarily remove the eight inherited child-table owner
triggers that query `jobs`: the insert and update triggers on `batch_intents`,
`batch_source_intents`, `job_artifacts`, and `batch_item_checkpoints`. Rebuild
`jobs`, then restore those triggers and all Jobs-owned triggers, indexes, and
other inherited schema objects from version-controlled v6 migration
definitions. Do not replay arbitrary SQL from the live catalog. Use the
catalog to validate the resulting schema, including inherited constraints,
indexes, foreign keys, trigger definitions, and trigger attachment tables.
Run `PRAGMA foreign_key_check` before commit and again after foreign-key
enforcement is restored. The replacement Jobs definition retains its inherited
checks, unique constraints, and foreign keys; the migration recreates inherited
indexes and triggers from the version-controlled definitions.

Before commit, validate the v6 state and metadata-presence contract, artifact
ownership, registry state, and every inherited row. Preserve all v5 metadata
and JSON evidence exactly; do not normalize historical values. The migration
adds no SQL value-domain restriction for selection or provenance metadata. A
DDL or validation failure rolls back the table replacement, removed triggers,
and version marker together. Initialization, migration dispatch, health
validation, recovery backups, and registry finalization recognize version 6;
the registry becomes ready only after lease-slot initialization succeeds.
Migration regressions use the actual inherited cross-table triggers to verify
successful replacement and inject a post-replacement failure to confirm full
rollback of the Jobs table, data, trigger set, and version marker.

On Unix, directory creation, lock-file opens, and database or backup preflight
opens use directory descriptors and no-follow opens for path components. The
SQLite database and recovery-backup operations still use pathname-based SQLite
interfaces, including `VACUUM INTO`; those calls do not remain bound to a
previously opened parent directory. Parent-directory substitution during those
SQLite operations is therefore not closed by this implementation.

## Configuration state

The loaded state contains the file path, the original source schema version,
and a parsed `toml_edit::DocumentMut`. Keeping the editable document allows an
explicit save to preserve tables, values, comments, and formatting that schema
version 1 does not interpret.

Schema version 1 recognizes only:

- `schema_version = 1`
- Optional absolute `keys_path`
- Optional absolute `output_dir`

Known values are type checked on every load. Unknown values remain available to
the editable document and to `config show`. A missing `schema_version` is read
as schema version 0. A version newer than the binary supports is rejected
without fallback, rewrite, or reset.

## Mutation and migration

`config set` edits the in-memory document and then performs an atomic save. It
preserves unrecognized values in compatible files. `config reset` intentionally
constructs a fresh schema-version-1 document, so it does not preserve previous
manual or unknown values.

An explicit save from schema version 0 first writes the exact original bytes to
`config.toml.v0.bak`. The backup is written through the same atomic replacement
primitive. If the backup path already contains identical bytes, NSCB reuses it;
if it contains different bytes, the save stops with `config_backup_failed` and
neither file is changed. Symlink and non-regular backup targets are rejected
without modifying the backup or configuration. Only after a durable backup
succeeds does the explicit save write schema version 1.

No load path performs an automatic migration. A compatible older file can be
shown or used as-is until an explicit set or reset asks NSCB to save it.

## Atomic replacement and locking

Configuration commands open `config.lock` and hold an exclusive file lock for
the complete read-modify-write sequence. The lock coordinates NSCB processes;
it cannot prevent a separate editor from changing the file.

Configuration and key saves use `atomic_replace_io`:

- Create the destination directory with mode `0700` on Unix.
- Create a temporary file in the destination directory with mode `0600` on
  Unix so replacement never passes through a permissive new file.
- Write all bytes and synchronize the temporary file.
- Replace the destination atomically with `rename` on Unix or
  `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` on Windows.
- On Unix, keep a same-directory hard link to an existing regular destination
  until the replacement and parent-directory synchronization succeed. If the
  post-replacement sync fails, restore the previous file and synchronize the
  rollback before returning an error; remove a newly created destination on
  that failure path. If restoring the hard link itself fails, retain it as a
  `.nscb-rollback-*` recovery file in the destination directory. The destination
  may still contain the new bytes; the retained, pre-synchronized link holds
  the previous bytes for manual recovery. User-facing errors remain redacted.

The configuration path itself must be an ordinary file. Symlinks and other
non-regular entries are rejected. Configuration is limited to 1 MiB. A partial
temporary file cannot become the visible destination.

## Redaction classification

`config show` renders each unknown TOML value with its dotted path. A path
segment containing `access_key`, `api_key`, `credential`, `password`,
`private_key`, `secret`, or `token`, case-insensitively, is classified as
sensitive. The fragment rule covers conventional compound identifiers such as
`aws_access_key` without treating the recognized `keys_path` setting as a
credential. Regular tables, inline tables, and nested tables in arrays are
traversed recursively, so only sensitive leaves are replaced with `[REDACTED]`;
their machine records have `sensitive: true`. Classification affects display
only: unknown values remain accepted and preserved.

The classification mechanism exists so compatible future configuration can be
displayed safely. Version 1 does not implement translation credentials or add
new sensitive settings. Error documents carry only stable error codes and never
echo TOML values or operating-system error text.

## Complete key replacement

`keys set <source>` reads and validates the selected complete file, then writes
those exact bytes to the conventional key path. The standalone command and
provider share a pure header-key parser. The provider serializes the parsed
header into its reduced temporary helper input; `keys set` uses the parser only
for validation and persists the untouched source bytes, including comments,
unrelated entries, and original whitespace.

Validation requires an ordinary source no larger than 1 MiB with at least one
valid `header_key` or `nca_header_key`. Duplicate aliases must agree. The parser
validates a bounded in-memory copy and zeroes that copy before returning.
Destination path representation and parent discovery complete before the
complete file is read. After the read, a local owner holds the bytes through
validation and atomic installation and uses volatile writes to zero the entire
buffer on every return or unwind. The destination replacement then uses the
common atomic primitive, creating the `.switch` directory with user-only
permissions on Unix.

A rejected source returns before destination creation or replacement. A failure
while preparing the temporary destination leaves the previous key file in
place. Key values never appear in command arguments, human output, JSON, error
codes, or diagnostics. The command always targets the conventional path; it
does not edit `keys_path`.

## Key and output resolution

Inspection and Verification receive a resolved key source from the CLI:

1. Explicit `--keys` path.
2. Configured `keys_path`.
3. Conventional `~/.switch/prod.keys`.

Once a configured path exists, a missing file fails closed; the conventional
path is not a fallback. Embedded callers continue to pass their key selection
in the typed operation request.

Copy destination resolution is also standalone-only:

1. Explicit positional destination.
2. Configured absolute `output_dir`, followed by the source file name.
3. Native `Documents/NSCB_output`, followed by the source file name.

The implicit directory may be missing and is not created or write-probed during
planning. The resolved path becomes the concrete Engine request destination.
The immutable plan records one missing final component beneath an existing
canonical anchor. Execution revalidates that anchor, performs source preflight,
creates only that final component, and then continues through conflict policy,
staging, validation, and atomic publication. There is no fallback. No
`--output` alias is introduced.

Copy is a normal standalone command, so startup loads or initializes the
standalone configuration before planning. Copy does not persist per-job source,
destination, workspace, or replacement choices back into that configuration;
after admission, those choices and their selection provenance are recorded in
standalone Job history.

## Job history commands and retry

`jobs list` orders newest admission first and uses the Job ID as the final
deterministic tie-breaker. `jobs show` reads one record and its ordered items.
`jobs clear` removes only non-active history records. Unknown IDs, active retry
targets, unsupported failed-item selections, and invalid flags map to stable
typed errors and do not create or mutate a Job unnecessarily.

`jobs retry` does not deserialize or replay the stored plan snapshot. It reads
the source intent and selection provenance, reconstructs a typed request, and
calls the current planner again. Explicit destination and workspace selections
retain their stored paths. Configured and native destination selections are
resolved again from current configuration. A host-default workspace is selected
under the current host environment. Missing source or invalid current
prerequisites fail before admission.

No-publication Jobs remain ineligible for retry. `jobs retry` rejects them
before planning or admission, and failed-item retry remains limited to
independent batches.

Every admitted Job stores its invocation directory. Relative explicit paths in
an older Job are anchored to that stored directory, while implicit destination
and workspace choices are resolved again. The retry records the directory of
the retry invocation and stores the anchored paths in its new intent, so
subsequent working-directory changes cannot retarget them.

Single Copy retry accepts only a terminal `copy_through` record with `single`
submission and `all` scope. Independent batch retry uses `--failed-items` and
validates the tagged intent, exact plan order, and terminal predecessor states.
It selects only stored item rows in state `failed`, preserving their keys,
sources, destinations, path bases, and order without re-expansion. Unsupported
kinds, malformed intent, invalid successor states, empty selections, and
missing absolute invocation context are rejected before planning or admission.
For a failed qualified Split item, provenance stores the exact manifest digest
and public qualification metadata. Publishing Split qualification hashes keep
their existing representation; no-publication hash redaction does not apply to
them. Retry resolves the saved logical path under the current trust store,
checks the receipt, manifest, and member set, then uses the current
qualification for planning. It rejects the whole batch when a check fails.
Retry does not reopen the input list or add selections.

Each retry is a fresh request and starts with the refuse policy, recording
`retry_default` regardless of the parent's policy. It does not inherit
`--replace` or `--skip`. Previous outputs remain untouched unless the user
supplies one of those options again, which records `retry_explicit_replace` or
`retry_explicit_skip`. Supplying both is a usage error.
A newly admitted retry stores its parent Job ID, parent conflict policy, and
that policy's original provenance. Prior Job records remain immutable.
Failed-item selection is limited to independently admitted batches. Successful,
skipped, cancelled, uncertain, interrupted, and not-started rows are not retried
by this path; they remain part of the parent record and its prior filesystem
effects.

## Machine contract

Configuration and key commands support only human mode and a single-document
`--json` mode; they do not use JSONL. Success documents use schema version 1
and kinds `config.path`, `config.show`, `config.set`, `config.reset`, or
`keys.set`. Handled failures use schema version 1 and `kind: "error"` with a
sanitized code. Job history success kinds are `jobs.list`, `jobs.show`, and
`jobs.clear`; retry emits the standard `job.result` or `job.event` documents.
Standalone Copy adds top-level `job_id`; `history_error` appears only when
completion persistence fails after the authoritative operation result exists.
Copy-batch adds top-level `submission_kind: "independent_batch"` to its event
and terminal envelopes. Its terminal result contains the aggregate state and
the ordered per-item evidence. JSON mode emits one aggregate `job.result`;
JSONL emits ordered `job.event` records and one aggregate terminal result.

Exit class 0 means success. Exit class 2 covers invalid command usage and
configuration failures. Exit class 3 covers key validation, input or
prerequisite failures, and paths that cannot be represented. Exit class 4 is a
destination conflict or change, 6 is cancellation, and 7 is an internal,
session, publication, persistence, or reporting failure. Exit class 8 is used
for `CompletedWithIssues` when a batch has at least one actual copy success
(`Copied` or `AlreadyUpToDate`) and a failed item, unless an item has an
internal failure, which exits 7. Skipped items do not count as actual
successes. A cancelled batch exits 6 unless an item has an internal failure,
which exits 7. A failed batch selects the highest-ranked aggregate or item
exit: internal 7 > cancellation 6 > conflict 4 > input 3. Every current failure
code selects one of the four exits. A failed batch with no recorded failure
exits 7. A succeeded batch exits 0. Human success goes to stdout and human
failure to stderr. Machine stdout
contains exactly one document and no human diagnostics. Existing Probe records
and base Copy event semantics remain compatible.

## Qualification limits

Real-binary tests execute on the build host and use isolated HOME, XDG, APPDATA,
cache, key, and output paths. The current native qualification host is macOS.
Path composition tests cover representative macOS, Linux, and Windows base
directories, and integration tests exercise the current host's native path
resolver. Those checks do not qualify native Linux XDG discovery, Windows
Documents resolution, or Windows replacement behavior. Cross-platform
qualification requires running the real binary and relevant failure cases on
each platform.

Job-history integration evidence currently comes from the macOS qualification
host. Standalone CLI tests there cover history, retry, recovery, concurrency,
migration, retention, clear, and output. They also verify that an unsupported
failed-item retry is rejected before admission. Portable schema and
path-composition tests keep other targets compiling but do not qualify their
native SQLite locking, permissions, crash durability, or filesystem behavior.

## XCI trim lifecycle

`xci-trim` is a standalone command. It accepts the source, required output and
workspace operands, and a per-invocation `--xci-verification-key` path. The
Engine retains filesystem execution authority in a typed XCI-trim plan;
inspection snapshots contain no key path or private image digest. Standalone
selection provenance remains outside the Engine. A completed trim reports
`trimmed`; a validated source whose exclusive endpoint equals its file length
reports `already_trimmed` without resolving or touching output or workspace
paths.

No-publication admission is limited to one `xci_trim` Job with no assigned item
destination, batch intent, parent or retry lineage, or artifact. The
`not_applicable` state persists through execution, terminal completion,
cancellation, and verified interruption reconciliation. A no-publication Job
claim is released atomically after verified interruption reconciliation, and
the interrupted record remains nonpruneable. Missing or contradictory
ownership evidence leaves the claim unresolved. Publishing uncertainty keeps
the established claim and recovery semantics.

Private test fixtures exercise authenticated XCI planning, execution, history,
and failure paths through the production typed representation using synthetic
test keys. Synthetic key injection exists only under test configuration.
Public facade and subprocess tests confirm that a synthetic key cannot satisfy
the fixed production identity. Those tests do not replace genuine private
production verification or native staged-publication qualification.

`tests/job_history_cli.rs` retains the existing publishing persistence-failure
and human, JSON, and JSONL assertions. XCI-trim completion is committed before
terminal output. On a persistence failure, human mode suppresses success and
returns a localized error; JSON and JSONL retain the established `job.result`
envelope and nested operation result, add `history_error`, and exit nonzero.
The prior running Job remains available for interruption reconciliation.

## XCI trim assurance applicability

The production XCI trim scope applies to the approved obligations as follows.
Applicability does not change any obligation's original level or gate.

| Approved assurance obligation | Original level | Original gate | XCI trim applicability |
| --- | --- | --- | --- |
| XCI format and partition semantics | L1 | Integration-required | Synthetic controls cover the strict ordinary version-0 profile; genuine private verification remains outstanding. |
| Explicit typed requests and immutable planning | L2 | Integration-required | Applies to the typed XciTrim plan, fixed-key binding, and separate publication authority. |
| Deterministic trimming and partition exclusion | L2 | Integration-required | Exact-prefix XCI trimming is in scope; compact partition exclusion remains blocked. |
| Retained-content integrity and structural postconditions | L2 | Integration-required | Synthetic prefix and staged-profile checks apply; genuine private verification remains outstanding. |
| Malformed inputs, invalid boundaries, and unsupported profiles | L2 | Integration-required | Synthetic parser, key, signature, suffix, and boundary regressions apply. |
| Cancellation, stale inputs, and destination conflicts | L2 | Integration-required | Synthetic cancellation and mutation checks apply; existing publishing conflict coverage remains mandatory. |
| Native staged publication | L2, L3 | Integration-required | The existing fail-only Mac publisher is reused; native staged qualification remains required. |
| CLI, Engine facade, and machine-output contracts | L2 | Integration-required | Applies to XciTrim attribution, inert no-op paths, localization, and terminal-output compatibility. |
| Existing conversion and compression regressions | L2 | Integration-required | Existing regression coverage remains mandatory; conversion and compression behavior stays unchanged. |
| Canonical validation and the eight existing CI jobs | L2 | Integration-required | Run canonical `make all` and all eight jobs. |
| Independent review and integration overlap review | L1 | Integration-required | Required at integration, including review with the existing device-adapter and native-settlement changes. |
| Final four-target release qualification | L3 | Release-required | Remains outstanding as a release gate. |
| Physical Switch testing | — | Excluded | Excluded evidence; it cannot replace another obligation. |

PAC/TAC IDs remain unassigned. Users may provide the fixed production public
verification identity per invocation. The established trust boundary remains
in force: NSCB does not distribute key material or accept alternate
production anchors, synthetic keys, or verification bypasses. XCI trimming
is an independent implementation slice; compact partition exclusion remains
blocked. The approved policy reference remains [PROCESS at the pinned
commit](https://github.com/danielbyon/development-process/blob/cf0537b14343b64f4080ff0c5c5b809ca64fd776/docs/PROCESS.md).
