# Cumulative independent review record

## 1. Scope and candidate identity

| Property | Value |
| --- | --- |
| Repository | `whatobiplays/NSCB` |
| Baseline | `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44` |
| Production implementation | F486, commit `f486ec06e1380d7ff135932ff05f788aac0ccf18`, tree `ab57139c9f15838bfbd319f0ec53a6ae805b94cb` |
| Native ARM64 qualification | Commit `9231eb110ff59c2aa26527be9c9feb6df495f597`, tree `1836167b13c6d125f7301f45fc440f636c6f79c0` |
| Test and coverage candidate | Commit `685550488006d60d52bd0c71717eff2a80f627c9`, tree `ce0f6a88a87c982c8e41e37c3174b5c5cd3323fa` |
| Latest source candidate reviewed | Commit `f7ab373c6cf8e31d44c98c0cef5e590a3f7e6b65`, tree `997ed8a2f6f77ffeeef0793f29e0886d9d7d75ab` |
| Latest evidence snapshot reviewed | Parent `fccb9cc177f5db8b97977ac292094fb6eead1e8d`; staged tree `7b017ee46dbb99e9d0f9d7cf4ee7739faafcf052`; diff SHA-256 `edd12e98ce89c130b26ab97ad15e38b6a0cf50c9bc778169aee14456da8ec386` |
| Branch | `codex/issue-14-direct-fat32-publication` |
| Policy pin | Release `2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78` |

## 2. Review history

| Reviewer | Revision and scope | Record |
| --- | --- | --- |
| Eevee | Historical F486 review notes; exact commit and tree were not retained | Unbound notes are kept as context and are not counted as candidate-bound review evidence. |
| Bulbasaur (tool nickname Kant) | F486 correction delta, staged paths, qualification evidence, and naming | [`bulbasaur-correction-delta-review.md`](bulbasaur-correction-delta-review.md) |
| Squirtle (tool nickname Boole) | Candidate `9231eb1`, test watchdog, coverage records, and correction delta | [`squirtle-correction-delta-review.md`](squirtle-correction-delta-review.md) |
| Pikachu (tool nickname Heisenberg) | Candidate `6855504`, implementation, correction records, acceptance matrix, and native evidence | [`pikachu-cumulative-review.md`](pikachu-cumulative-review.md) |
| Umbreon (tool nickname Dalton) | Candidate `a084a88`, source and test claims, PAC-D/TAC-D mapping, readback gaps | [`umbreon-cumulative-review.md`](umbreon-cumulative-review.md) |
| Espeon (tool nickname Hume) | Candidate `a084a88`, evidence integrity, candidate bindings, purges, naming, and status claims | [`espeon-evidence-audit.md`](espeon-evidence-audit.md) |
| Umbreon and Espeon | Candidate `d3b5e6b`, correction delta and evidence claims | [`c3-correction-delta-review.md`](c3-correction-delta-review.md) |
| Umbreon and Espeon | Candidate `5a01548`, resolution of the C3 correction findings | [`c4-correction-delta-review.md`](c4-correction-delta-review.md) |
| Umbreon | Candidate `f7ab373`, Linux Clippy dead-code correction | [`c7-correction-delta-review.md`](c7-correction-delta-review.md) |
| Charmander (tool nickname Locke) | Evidence correction snapshot over `fccb9cc`; coverage log reference and commit attribution | [`charmander-evidence-correction-review.md`](charmander-evidence-correction-review.md) |
| Charmander (tool nickname Locke) | Evidence correction snapshot over `fccb9cc`; ARM64 workflow job attribution | [`charmander-job-attribution-review.md`](charmander-job-attribution-review.md) |

All reviews were read-only. Reviewers did not run tests, builds, GitHub actions, or GitHub/Cubic review requests.

## 3. Findings and dispositions

### Receipt attribution and active-receipt reuse

The shared-store race uses two destination parents and distinguishes current-attempt receipt issuance from the competing writer's active receipt. The private journals record predecessor revision, admission, issue result, and confirmation. Separate tests distinguish definite stale-evidence rejection from uncertain confirmation. New-output and AlreadyUpToDate cases cover revocation after lookup and serialization through completion. No receipt is restored or issued as a recovery workaround. The reviews found no confirmed production defect in these paths.

### Recovery accounting and trust preservation

`production_execution_preserves_unfinished_and_untrusted_journal_artifacts` exercises production execution with unfinished, malformed, unbound, and identity-mismatched journals beside partial output. It checks unchanged journal and output identities and bytes, an unchanged active receipt, failure without an outcome, and unknown aggregate retained bytes. When child enumeration is incomplete, recovery reports the retained bundle root. Durable standalone history across process restart and native recovery interruption remain untested.

### Archive outcomes and synchronization

Typed archive outcomes keep attribute-only failures separate from integrity failures. Attribute-only failures continue only after required synchronization and exact content checks; integrity failures block qualification. Required-sync failures do not issue a new receipt and preserve uncertainty when publication may already be visible. Host tests cover attribute-only and required-sync failures separately. A combined injected attribute failure followed by required-sync failure is not covered. Native per-call synchronization tracing and power-loss durability remain unproven.

### Skip and destination coordination

`transferred_bundle_skips_without_mutating_destination_namespace` verifies a transferred bundle in a new parent with no pre-existing lock namespace. It checks namespace entries and identities and confirms no lock namespace, journal, or other destination entry is created. Skip with a shared lock namespace already present but no destination-specific marker is not covered. The native alias and competing-writer matrix also remains open.

### Independent logical-stream readback

The independent Python verifier hashes the source, reads the manifest-declared segments in order, reconstructs the stream, and checks each declared segment and source metadata. It does not enumerate the inner directory for unmanifested files. The Windows verifier uses PowerShell and .NET `IncrementalHash` and checks for exactly `00` and `01`. All four retained reports match the 4 GiB source hash, ordered stream, both declared segments, and the 526-byte manifest. The reports establish the recorded positive logical-stream readback path; they do not establish exact inner-directory contents on Python targets, external-consumer visibility, or power-loss durability.

### Native evidence and retained history

Four ordinary-user 4 GiB production runs passed on macOS ARM64, Linux x86_64, Windows x86_64, and Linux ARM64. ARM64 run `46635908226`, job `142602215504`, artifact `15481454657`, is bound to `9231eb1`; its readback passed and its verified artifact copy is retained in the repository. The test-only compile guard was added in `f7ab373`, which scopes the helper to its macOS-only caller. Candidate F486 remains the production implementation. Later evidence commit `fccb9cc` includes that correction; final-head CI run `46658219186` and Linux ARM64 run `46658219247`, job `142680354214` (`Linux ARM64 direct FAT32 production`), artifact `15494605639`, both passed on that commit. GitHub's recorded job details confirm the ARM64 job name and successful conclusion.

The earlier three-target `run-summary.md` still said ARM64 was pending. It is now labeled as a historical snapshot and links the completed follow-up. The earlier Eevee entry lacked a retained review identity; it is now explicitly marked unbound. The `a084a88` review and evidence audit are preserved in the linked records above.

The purge record documents removal of old output bundles from Mac, Apex, and OBIGAMING while retaining reports, hashes, binaries, journals, scripts, and logs. The earlier candidate `60d4dbc` Mac journal was not rechecked before purge, so its integrity at that time remains unknown. The audit checked retained purge records, not the fixtures' current contents.

### Watchdog, coverage, CI, and naming

The test reporting timer begins after child spawn; the five-second production reporting budget begins after operation completion. Candidate `9231eb1` used a ten-second outer test watchdog; `6855504` raised it to fifteen seconds. That test-only bound does not measure the production deadline. The existing unit assertion covers the five-second budget.

Rust 1.98.1 and LLVM 22.1.8 all-target coverage completed on `6855504`: 34 targets, 1,502 passed, 0 failed, and 4 ignored. Overall coverage was 89.47% of lines and 88.60% of regions; these values are measurements, not a threshold pass. The summary records tool paths, versions, report checksums, and all 76 raw profile inputs. The full compressed report remains outside the repository because the uncompressed report exceeds the content-policy scan budget.

CI run `46635907766` failed content policy in jobs `142602215463` and `142602215507`. Both listed the same five unregistered compressed logs. Their paths and failure excerpts are retained in [`../ci/ci-run-46635907766-content-policy-failure.md`](../ci/ci-run-46635907766-content-policy-failure.md), and the registry now includes those paths. Local content-policy validation passed for the current index and working tree. Final-head CI is a separate required PR gate; results are attached to the matching PR head revision.

The earlier final-head run `46656174967` failed Linux Clippy because the test-only `has_one_qualified_candidate` helper was compiled on Linux although its only caller was in the macOS-only producer test module. C7 scopes that helper to macOS test builds. Its correction record includes the exact CI job, local test and Clippy results, and independent review. Final-head CI run `46658219186` then passed, including `validate` and the macOS full-repository validation job.

The pinned naming supplement is applied to the maintained ARM64 workflow and implementation-owned names. The naming audit found no task-number-specific names in permanent workflow or implementation infrastructure; task identifiers remain in qualification records.

## 4. Remaining limitations

The full PAC-D/TAC-D gate remains incomplete. Native negative FAT32 identification, aliases and competing writers, cancellation and interruption boundaries, capacity exhaustion, short writes, injected readback mismatch, process loss and disconnection, native per-call synchronization tracing, durable history after restart, external-consumer visibility, and power-loss durability remain open. The pre-existing-lock-namespace Skip case and combined archive-attribute-plus-sync failure case are also untested.

The reviewers noted the size and responsibilities of `src/split_operation/direct_fat32.rs` as a maintainability concern. No refactor was made because no confirmed behavior finding required an architecture change within this correction scope.

The pinned policy revision exists in the local `development-process` repository, but its `docs/PROCESS.md` does not contain release string `2026.11.27`. The approved pin remains unchanged; the release-to-revision association is not independently confirmed by retained local policy bytes.

The initial status fetch showed Issue #14 and PR #95 open but did not expose PR draft state. A follow-up `whatobiplays` PR fetch on 2026-12-01 confirmed PR #95 is open and draft; Issue #14 remained open. No state transition, merge, or GitHub review request was made.
