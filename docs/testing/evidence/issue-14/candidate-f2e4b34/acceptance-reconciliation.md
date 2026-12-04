# Candidate f2e4b34 acceptance reconciliation

This snapshot maps the f2e4b34 records to the accepted PAC-D/TAC-D criteria.
It is historical and does not qualify the later Skip coordination correction.
The maintained contract remains `NOT QUALIFIED` until every required gate has
complete evidence.

## PAC-D

| Criterion | Status | Evidence and remaining gap |
| --- | --- | --- |
| PAC-D1 — supported FAT32 identification | Partial | Four targets accepted their designated FAT32 fixture. The native FAT12/FAT16, missing or stale metadata, mount replacement, and ambiguous-volume rejection matrix was not completed on every target. |
| PAC-D2 — unchanged names and schemas | Partial | The four recorded manifests share the canonical 526-byte manifest hash. Host tests cover manifest-last publication and receipt attribution. A complete compatibility audit for all consumers is still required. |
| PAC-D3 — exact ordered bytes | Partial | Independent source, segment, and ordered-stream hashes are retained for all four targets. macOS first-publication status capture was faulty; its clean reuse record is complete. |
| PAC-D4 — destination-local direct staging | Partial | The implementation and output inventories show FAT32-local output. The full native procedure must be repeated for the corrected candidate. |
| PAC-D5 — exclusive reservation and conflicts | Partial | Host tests cover exclusive reservation, competing writers, and Skip behavior. The current Skip correction and complete native alias/conflict matrix were not qualified on f2e4b34. |
| PAC-D6 — interruption and trust uncertainty | Partial | Host tests cover uncertain receipt commits and preservation. Native disconnection, process-loss, and power-loss behavior remain unqualified. |
| PAC-D7 — fail-closed rejection | Partial | Host tests cover rejected identity and recovery cases. Native subtype and ambiguous-identity rejection are incomplete. |
| PAC-D8 — distinct visibility and result states | Partial | Native records distinguish source-backed output and archive status. External-consumer visibility was not tested. |
| PAC-D9 — existing behavior | Partial | The archived 2,329-test host suite predates this correction. Rerun APFS publication, receipt, cancellation, and both legacy-layout regressions on the corrected candidate under TAC-D10. |

## TAC-D

| Criterion | Status | Evidence and remaining gap |
| --- | --- | --- |
| TAC-D1 — identification | Partial | Positive FAT32 identification is recorded on each target. The required negative identity and subtype matrix is not complete on every target. |
| TAC-D2 — reservation | Partial | Host tests cover existing destinations and cooperating writers. Native alias, reservation, and conflict cases are incomplete. |
| TAC-D3 — canonical output and one-copy path | Partial | Canonical segment and manifest hashes are retained. The corrected candidate requires a fresh complete run on all targets. |
| TAC-D4 — source-backed bytes | Partial | The source, segments, and independently reconstructed stream match in the retained records. macOS first-publication status capture remains a limitation. |
| TAC-D5 — I/O and synchronization | Partial | The ARM64 job ran the direct FAT32 fault tests with `TMPDIR` on vfat, including injected sync and archive-attribute failures. Actual capacity exhaustion, short writes, readback mismatch, disconnection, and process loss remain unqualified on native targets. |
| TAC-D6 — receipt and cancellation | Partial | Host tests exercise receipt admission and cancellation boundaries. The complete timing matrix was not run natively on all targets. |
| TAC-D7 — recovery and accounting | Partial | Host tests exercise production recovery for unfinished and untrusted journals. Native recovery accounting was not run on all targets. |
| TAC-D8 — visibility and reporting | Partial | The records distinguish source-backed qualification from archive status. External-consumer visibility and power-loss durability remain untested. |
| TAC-D9 — native FAT32 qualification | Not qualified | Four historical runs are retained, but a corrected-candidate run and the full native case matrix are still required. |
| TAC-D10 — existing behavior | Partial | The archived host suite reports 2,329 passing tests. A fresh full suite and regression run are required for the corrected candidate. |

The later candidate record must update this matrix using its actual test and
native results. A successful 4 GiB boundary run alone does not close the
remaining cases.
