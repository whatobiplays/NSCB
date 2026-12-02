# Issue #14 Slice D candidate evidence

## Candidate and disposition

The correction starts from candidate `27f7cf758db3fca7a03f7494d4d166fe1d92c150` on `codex/issue-14-direct-fat32-publication`. The policy pin remains release `2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78`. The final correction commit and tree are recorded in the PR and review files after publication.

Readiness remains **BLOCKED**. The finite acceptance crosswalk is in [`acceptance-reconciliation.md`](acceptance-reconciliation.md). The fresh Apex 4 GiB run and several native and interruption cases remain open.

## Content-policy recovery

The scanner failure was the shared 256 MiB aggregate read budget (`MAX_TOTAL_BYTES`), not the 16 MiB per-file limit. The checker charges both the Git index and working-tree snapshots against one budget. The CI `RESOURCE_LIMIT` failures occurred while retained executable and coverage evidence was still in those snapshots.

The verified archive is outside the worktree at [`manifest.json`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/raw-archive-2026-12-02/manifest.json). Its SHA-256 is `3ca2430353ae5f5517c7309938287d51a0f47aa112b774eef28b352ab6095341`. The manifest records 332 files totaling 348,144,733 bytes, including sizes, SHA-256 digests, source paths, candidate provenance, and verified-copy status. All archived files were rehashed and matched the manifest. It also records the prior manifest digest and the limitation that individual coverage profiles cannot be mapped to a final-head run.

Three tracked executable duplicates were removed from Git only after their archived copies and the retained canonical copies matched by size and digest:

| Removed duplicate | Bytes | Archive record |
| --- | ---: | --- |
| Candidate 72 Windows executable | 5,542,400 | `tracked_exact_duplicate_groups` in the manifest |
| F486 rerun Linux executable | 6,429,832 | `tracked_exact_duplicate_groups` in the manifest |
| F486 rerun Windows executable | 5,520,896 | `tracked_exact_duplicate_groups` in the manifest |

No scanner rule or exclusion changed. After those removals and the registry correction, the pinned `make all` and the final content-policy scan passed. The staged scan used 263,491,762 of 268,435,456 bytes, leaving 4,943,694 bytes. No individual file reached the 16 MiB cap. Its log is [`content-policy-final-staged.log`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/content-policy-final-staged.log).

The separate Mach-O report is not reproducible in the active worktree. The tracked file `candidate-f2e4b34/native/macos/raw/nscb` remains untouched at 10,234,160 bytes, SHA-256 `0a2be1c9f980e08917dd0549a82902f41b24b45ed77716570677d00cd2f05877`. Its index tag is normal `H`, not `S` (skip-worktree). It is absent from the other registered worktree indexes checked. No protected local data was overwritten.

## Archive-failure reporting

On the authorized Mac file-backed FAT32 fixture, deterministic test injection drove the normal production result and reporting path with `attribute_read_failed`. The hook is available only in test or debug builds, has no CLI flag or environment-variable control, and is absent from release builds. `make all` passed, and a separate pinned release check passed.

The human CLI, JSON, JSONL, and standalone-history restart tests each passed. Their logs and independent readback reports are under [`reporting-test/`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/). Each readback confirms the exact outer entries, the single inner `00` entry, and a reconstructed 2 MiB stream matching the source. Source SHA-256: `a095cb3ec83a81ee83e4f38668eb366aefef7e5f70160a044994cec435295f4c`.

After the history test reopened its database in a child process, the record showed `attribute_read_failed`, `source_backed_qualified`, receipt attribution `confirmed_after_issue_attempt`, and 37,628 retained bytes. The 143,360-byte SQLite database has SHA-256 `8de5e9351e4373629b19d00d7d762767f202207db5d257c0bfe3554cd3263eb`; its read-only integrity check returned `ok`. The JSON report SHA-256 is `7d09cbd3bf6d4ec613cd5a2b84397c6fde45a989bb0ad3039bb230c4bbb211ae`.

This is test-controlled failure injection, not a claim that the native FAT32 finalizer produced that failure. The uninjected Mac run reported `external_finalization_required`; its red test log is retained alongside the passing injected runs.

## Apex fixture and prior cleanup

The `apex` SSH connection works. The read-only preflight found only the preserved F486 fixture: `/dev/loop28`, mount `/home/daniel/nscb-fat32-a2.7q6co7/mount`, `vfat`, UUID `6B82-500B`, backed by `/home/daniel/nscb-fat32-a2.7q6co7/fixture.img`. The ordinary UID 1000 process can read and write the mount; capacity is 8,573,161,472 bytes with 4,275,908,608 bytes available. The account is in the `sudo` group, but the preflight and qualification commands ran without elevation.

No second fixture was present, so no new Apex output was written. Available space is 19,059,214 bytes below the 4,294,967,822-byte logical output minimum, before allocation overhead. The old F486 output payload was removed during the earlier owner-authorized purge recorded in the historical evidence; its backing image and reports remain. This turn purged no fixture data.

An earlier broad mount listing included the `/boot/efi` mount row as metadata only. No file or block content from `/boot/efi` was opened or written. This turn queried only the authorized Apex fixture path and did not access the physical microSD card.

## Validation and remaining gates

The complete `make all` log is retained outside the worktree at [`make-all-final.log`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/make-all-final.log). It passed all targets, including 2,376 passing Rust test executions across 37 result groups, 11 ignored, zero failures, type-checking, formatting, clippy, and both Python suites. The release check is retained at [`release-check.log`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/release-check.log).

The pinned all-target coverage run used Rust 1.98.1 and LLVM tools from that toolchain. It completed 34 test targets with 1,515 passed, 0 failed, and 7 ignored. Coverage was 83.61% of functions, 89.40% of lines, and 88.53% of regions. The 98,975,094-byte JSON report and 152,801-byte log, plus the 516-entry profile manifest, are under [`coverage/`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/coverage/). The profile manifest SHA-256 is `c4d4f8624181c7dd490bfe35a48f8dd0253a7e23e0c67f0e0f35c30b4811dbec`; all 513,667,360 profile and profdata bytes verify against it. The 76 profiles initially written into the worktree were copied, verified, and removed only after their copies matched. Earlier candidate coverage reports remain preserved.

Final-head CI and the independent correction review are recorded after they finish.

The previous Apex output, earlier native runs, and historical qualification reports were preserved. Prior authorized payload cleanup is described in the existing candidate F486 and candidate 72 records; this update removes only the three verified duplicate Git copies listed above. No required evidence loss is known.

Issue #47 physical-device and external-consumer obligations remain unchanged and unqualified. No power-loss durability claim is made.
