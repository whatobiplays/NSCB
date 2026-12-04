# Candidate 7878457 PAC-D and TAC-D reconciliation

This crosswalk applies only to commit `787845764f25af177ece0598002c9cd859529899`, tree `8e10381882b18fe4fe17bfa1200b5aef413ded0f`. It uses the accepted criteria in [Split-set contract acceptance](../../../split-set-contract-acceptance.md). Later candidate results are not backdated to this revision.

## 1. PAC-D status

| Criterion | Status | Evidence and gap |
| --- | --- | --- |
| PAC-D1 — positively identify FAT32 | Partial | Native ARM64 and macOS records show FAT32 outputs. The macOS architecture was not recorded; Windows and Linux x86_64 have builds but no production run. |
| PAC-D2 — canonical names, manifest, and receipt contract | Partial | ARM64 production created `00`, `01`, and the existing manifest with a current-attempt receipt. Host tests cover manifest-last sequencing. Three native production targets remain unqualified. |
| PAC-D3 — source-backed output bytes | Partial | The ARM64 workflow independently verified source, ordered members, manifest, reconstructed stream, and resolver receipt. The macOS readback report lacks retained verifier provenance and is not counted. |
| PAC-D4 — destination-local staging and one-copy path | Partial | ARM64 workflow wrote to its mounted FAT32 fixture. The other targets lack fresh candidate-bound production evidence. |
| PAC-D5 — exclusive reservation and conflict safety | Partial | Host regressions and the ARM64 direct FAT32 fault matrix cover portions. Native Windows, macOS arm64, and Linux x86_64 production conflict cases are missing. |
| PAC-D6 — interruption and trust uncertainty | Partial | ARM64 mount replacement failed closed with no receipt and preserved partial output. Process loss and disconnection across durable transitions remain unqualified. |
| PAC-D7 — fail-closed capability handling | Partial | ARM64 exercised FAT32 identification and mount replacement. The full unsupported-filesystem, stale-identity, and replacement matrix is not established across all four targets. |
| PAC-D8 — distinct archive, source, NSCB, and consumer results | Partial | ARM64 records source-backed qualification, receipt attribution, and `unqualified_platform` archive status separately. External-consumer visibility was not tested. |
| PAC-D9 — preserve APFS and legacy behavior | Not demonstrated | The PR CI run failed in validation and macOS `make all`; no successful final-head repository validation is retained for this candidate. |

## 2. TAC-D status

| Criterion | Status | Evidence and gap |
| --- | --- | --- |
| TAC-D1 — FAT32 identification | Partial | ARM64 and macOS positive cases exist; the macOS architecture is unrecorded. Target-native FAT12/FAT16, exFAT, missing/stale identity, and mount replacement coverage is incomplete. |
| TAC-D2 — reservation and conflict policy | Partial | Host competing-writer and skip tests exist; ARM64 fault tests ran. No candidate-bound Windows or Linux x86_64 production conflict matrix is retained. |
| TAC-D3 — canonical output and direct write path | Partial | ARM64 output and manifest records are candidate-bound. The other native production results are missing. |
| TAC-D4 — independent ordered logical-stream readback | Partial | ARM64's retained workflow artifact and job log bind an independent source/member/manifest verification to this candidate. The macOS readback artifact has no retained verifier invocation, and the other targets have no output readback. |
| TAC-D5 — I/O, archive finalization, and synchronization | Partial | ARM64 fault tests and host failpoints cover selected branches. Native capacity exhaustion, short-write, readback mismatch, process loss, disconnection, and per-call synchronization traces are absent. |
| TAC-D6 — receipt attribution and cancellation | Partial | Receipt races and reuse tests exist in code, but this candidate predates the cancellation-cutoff correction. The full cancellation timing matrix remains incomplete. |
| TAC-D7 — preservation-only recovery and accounting | Partial | The ARM64 mount-replacement case retained an incomplete journal/segment without issuing a receipt. Production-path recovery accounting across all journal classes and durable history persistence is not fully qualified here. |
| TAC-D8 — visibility and truthful reporting | Partial | ARM64 records provisional visibility, source-backed qualification, receipt state, and archive status separately. External consumers and power-loss behavior remain untested. |
| TAC-D9 — four-target native qualification | **NOT QUALIFIED** | ARM64 passed fresh production. macOS lacks recorded architecture and independent-readback provenance; Windows and Linux x86_64 have build artifacts only. |
| TAC-D10 — existing APFS and legacy behavior | Not demonstrated | CI run `46521274216` failed because of lint findings. The required passing repository validation is absent for this candidate. |

## 3. Retention and limits

The ARM64 raw artifact and job log, Windows and Linux x86_64 binary archives, macOS run outputs, and candidate-specific CI failure logs are retained under this directory. The Mac output tree was later purged under owner authorization. No evidence record was deleted; the Mac independent-readback claim remains unverified because its verifier provenance was not retained.

Issue #47's physical-device and external-consumer obligations remain unchanged.
