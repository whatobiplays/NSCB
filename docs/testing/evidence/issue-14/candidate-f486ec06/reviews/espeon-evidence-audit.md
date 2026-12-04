# Espeon evidence and record audit

## 1. Review identity

| Property | Value |
| --- | --- |
| Reviewer | Independent read-only reviewer (assignment codename Espeon; tool nickname Hume) |
| Reviewed commit | `a084a888ad2495493ff8d55781b1f50c3a5e4cff` |
| Reviewed tree | `2297e4996fdd0cea1f453ce6727a089b0d79af44` |
| Scope | Candidate bindings, validation records, native evidence, registry, purges, naming, and status claims |
| Actions | Read-only. No edits, tests, builds, or GitHub actions. |

## 2. Findings and dispositions

### Stale ARM64 status, P2

The three-target `run-summary.md` still said ARM64 was pending, although later records showed the run and independent readback had completed. The original observations are retained. A note at the top now labels it a historical three-target snapshot and links the completed follow-up run `46635908226`, job `142602215504`, artifact `15481454657`, bound to `9231eb1`.

### Review traceability, P2

The prior cumulative record listed Eevee without a reviewed commit, tree, or standalone record. The current record now labels that entry as unbound historical notes and does not count it as a candidate-bound review. This audit and the Umbreon review are preserved as separate records for commit `a084a888` and tree `2297e499`.

### PR and Issue state

The reviewer did not check live GitHub state. The maintainer subsequently fetched Issue #14 and PR #95 through the `whatobiplays` GitHub connection; both are open. That fetch does not expose draft status. The PR body update will omit state fields, and draft status will be checked from the resulting PR snapshot.

## 3. Evidence checked

1. The candidate-bound C1 make-all and coverage logs identify commit `6855504` and tree `ce0f6a8`. The coverage summary records 34 targets, 1,502 passed, 0 failed, and 4 ignored. All 76 raw profile inputs were checked against their sizes and hashes in the durable manifest.
2. All five compressed paths reported by CI run `46635907766` are present and match the registry. Both C1 validation logs also match their manifest and registry hashes. The reviewer checked all 55 registered entries with no missing paths or hash mismatches.
3. Four ordinary-user 4 GiB native reports record matches for source bytes, reconstructed ordered stream, segments `00` and `01`, and the manifest. The ARM64 run is bound to `46635908226`, artifact `15481454657`, and commit `9231eb1`; its ZIP digest and all 15 member hashes match the retained manifest.
4. The purge record documents removed output bundles on Mac, Apex, and OBIGAMING while retaining reports, hashes, binaries, journals, and scripts. The reviewer checked the retained records, not the fixtures' current contents. The earlier candidate `60d4dbc` Mac journal was not rechecked before purge, so its integrity at that time remains unknown.
5. The naming audit supports that permanent workflow and implementation-owned names contain no task-number-specific identifiers. Those identifiers remain in qualification records.

## 4. Additional integration checks

The maintainer verified each independent-readback report directly. All four reported a matching 4,294,967,296-byte logical stream with SHA-256 `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`, two segment members matching the manifest, and a matching 526-byte manifest. The Python verifier uses standard-library SHA-256; the Windows verifier uses PowerShell and .NET `IncrementalHash`.

Issue #14 and PR #95 were observed open after this review. Final-head CI remains pending until the corrected review/evidence commit is pushed.

## 5. Remaining limits

The full PAC-D/TAC-D gate remains incomplete. Native negative identification, alias and competing-writer matrices, cancellation and interruption, capacity and short-write cases, injected readback mismatch, process loss and disconnection, native per-call sync tracing, durable history after restart, external-consumer visibility, power-loss durability, and final-head CI remain open. The purge record does not establish the current contents of the fixtures.
