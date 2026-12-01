# Bulbasaur correction-delta review

## Review identity

| Property | Value |
| --- | --- |
| Reviewer | Bulbasaur, delegated read-only reviewer (tool nickname: Kant) |
| Reviewed baseline | `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44` |
| Reviewed HEAD | `f486ec06e1380d7ff135932ff05f788aac0ccf18` |
| Reviewed staged tree | `61598569c6587357d4fb2ae4f31df76ed7ddf252` |
| Policy pin | `2026.11.27`, `a536fa90a473c346ac5df8b12125a6d2e877ee78` |
| Scope | 164 staged paths: recovery regression, ARM64 workflow, qualification evidence, coverage records, and validation docs |
| Actions | No edits, tests, builds, GitHub calls, or Cubic review requests |

## Findings and dispositions

1. **Production recovery accounting — addressed.** The production `execute` regression covers unfinished, malformed, unbound, and identity-mismatched journals. Each case has a partial output tree and a previously active receipt. It checks terminal failure, no outcome, unchanged path identities and bytes, and an unchanged receipt. Where the recovery report cannot enumerate children, the test expects unknown aggregate bytes. Durable standalone history across a process restart remains untested. See `src/split_operation/direct_fat32.rs`, around lines 7585–7730.

2. **Current-attempt receipt and revocation — no confirmed implementation defect.** The review found regressions for the shared-trust-store race, stale-evidence rejection, uncertain commit state, revocation after lookup for new output and AlreadyUpToDate, and completion serialization. Those tests distinguish receipt attribution from byte equality and preserve explicit revocation and the cancellation admission boundary.

3. **Archive and synchronization outcomes — no confirmed implementation defect.** The review found separate attribute-only, integrity, and required-sync failure tests. The acceptance record keeps their failure modes distinct. Native per-call synchronization tracing and power-loss durability remain open.

4. **Skip safety — addressed in host tests.** A transferred bundle in a clean parent can be skipped without adding a lock namespace, journal, or other path. The fail-closed receipt-validation case is also covered. The native Windows evidence is a small clean-parent Skip fixture, not a second 4 GiB transfer.

5. **Native 4 GiB readback — three retained reports matched.** macOS, Linux x86_64, and Windows reports identify candidate F486 and show matching source and reconstructed stream hashes, segment hashes, and manifest. The reviewer recomputed the Linux and Windows executable hashes. At review time the macOS and ARM64 executables were not retained. The current macOS rerun now retains its executable; the ARM64 workflow rerun remains pending.

6. **ARM64 standalone readback — workflow correction present, acceptance remains open.** The workflow now writes `independent-readback.json` with candidate identity, source and reconstructed lengths and hashes, segment results, manifest results, and `matches`. The old run `46591116909` predates this change and cannot close the finding. A fresh native run and durable artifact copy are required.

7. **Windows alias evidence — attribution corrected.** The case-alias and collision result belongs to historical candidate `60d4dbc`, not F486. F486's matrix claims only its clean-parent Skip check. Native alias and conflicting-writer cases remain open.

8. **Coverage provenance — acceptance gap.** The report and its sidecar hashes agree, but the report log did not record the source commit or tree. A new run bound to the committed correction tree is required before this gap can close.

9. **Overall PAC-D/TAC-D coverage — incomplete.** The review did not treat positive 4 GiB runs as full qualification. Native negative FAT identification, alias and collision cases, interruption and cancellation, capacity exhaustion, short writes, readback mismatch, process loss, disconnection, per-call synchronization, external-consumer visibility, and power-loss durability remain unqualified.

## Review result

The reviewer found no confirmed implementation defect in the correction delta. The ARM64 readback and coverage source-tree findings were open at review time. The native Windows alias gap and process-restart history gap remain open. The other review details and prior Eevee and Pikachu dispositions are summarized in `cumulative-independent-review.md`.
