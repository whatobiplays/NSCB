# Standards review: Issue #14 candidate 72fefd4

## 1. Review identity

| Item | Identity |
| --- | --- |
| Reviewer | Lapras, independent Standards reviewer |
| Branch | `codex/issue-14-direct-fat32-publication` |
| Reviewed HEAD | `72fefd4fa93031da5bbf0a599b169dbf479ecd72` |
| HEAD tree | `7c9ee8017032a3d4ba1fcf62718c56fb7d89078a` |
| Policy pin | `2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78a` |
| Approved baseline | `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44` |
| Full tracked working diff | Plain `git diff` SHA-256 `170bcc481469eee15baa586100ecdac48de995b44af2316bc1d9bc2e8e8b87d8` |
| `src/cli.rs` diff | Plain `git diff -- src/cli.rs` SHA-256 `3c5fa77758060b0f58e1921c8bf8e1e7ecde475e74f8a136ffd502e4c36cb816` |
| Other tracked change | `docs/testing/canonical-fat32-split-qualification.md` |

The candidate evidence directory is untracked and has no committed provenance. I checked its records for internal consistency. No tests, builds, network actions, or GitHub actions were run.

## 2. Standards findings

1. **P2 — The candidate README leaves a second source-diff digest unexplained.** The README table, coverage summary, and Mac fixture invocation record bind the reviewed `src/cli.rs` diff to `3c5fa777…`. A later README sentence calls `6cd84f8e…` the “formatted file diff” digest without stating its serialization or baseline. I found no other candidate record that explains that value, so its relationship to the reviewed patch is unclear.

   **Disposition:** Open. The evidence owner should explain how the second digest was produced or reconcile it with the candidate binding. No acceptance or evidence record was changed in this review.

2. The two added fixture tests follow the surrounding Rust test style. Their names identify the human and JSONL output surfaces; both are macOS-only and explicitly ignored with the fixture requirement in the reason. Each reads all three required environment variables with `expect`, so explicitly selecting either test without a required value panics. This was confirmed by source inspection; the tests were not run.

3. The tracked qualification-document addition is readable and links to the candidate records. Its E1/E2 summary keeps recorded results separate from the remaining limitations. The retained post-correction local Cubic record reports zero source findings. My P2 finding concerns the candidate evidence digest.

## 3. Acceptance status and limits

The candidate reconciliation marks readiness **BLOCKED** and these rows **UNVERIFIED**: PAC-D1 positive FAT32 identification; PAC-D3 complete source-backed bytes; PAC-D5 exclusive reservation and conflict safety; PAC-D6 interruption and trust uncertainty; PAC-D7 capability failure is fail-closed; PAC-D8 result distinctions; TAC-D1 filesystem identification; TAC-D2 reservation and Skip; TAC-D6 receipt and cancellation; TAC-D8 visibility and truthful reporting; TAC-D9 four-target native FAT32 qualification; and TAC-D10 existing APFS, legacy, and repository behavior.

The candidate matrix records the remaining rows as PASS. This review did not independently verify those statuses. The user's E1-E3 acceptance request remains authoritative; this Standards review does not close the blocked readiness rows.
