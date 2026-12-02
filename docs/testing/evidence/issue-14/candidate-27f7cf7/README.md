# Issue #14 Slice D candidate evidence

## Candidate and disposition

The archive-reporting correction is at `eb5869ca5a2dc78a57f7924d50ffecf7296a0762` (tree `72d3f499024cbaccdf70c68db7d3fe8b7dd10d62`), on `codex/issue-14-direct-fat32-publication`. It starts from baseline `27f7cf758db3fca7a03f7494d4d166fe1d92c150`. The policy pin remains release `2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78`. That correction changes archive-failure reporting and its deterministic regression hook; it does not change the payload writer. Later release-code fixes combined a duplicate lint attribute found by Windows CI and scoped the test-only CLI injection helper to macOS. The release-code candidate remains `a4ca2feb93d07dde5d2d4af709741b4472cc5204`; this evidence update adds recovery regression coverage and acceptance records only. The Mac checks wrote outputs only to the designated FAT32 fixture; their sources, logs, and readbacks are in the external native evidence directory. The PR body and external evidence index bind each workflow to its checked-out commit.

Readiness remains **BLOCKED**. The finite acceptance crosswalk is in [`acceptance-reconciliation.md`](acceptance-reconciliation.md). The fresh Apex 4 GiB run and several native and interruption cases remain open.

## Content-policy recovery

The scanner failure exhausted the shared 256 MiB aggregate read budget (`MAX_TOTAL_BYTES`), not the 16 MiB per-file limit. The checker charges both the Git index and working-tree snapshots against one budget. The failed CI log names a 6,429,832-byte executable, below the per-file cap; the archived raw evidence totals 348,144,733 bytes. The `RESOURCE_LIMIT` failures occurred while retained executable and coverage evidence was still in those snapshots.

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

## Production-path recovery preservation

The focused test `production_execution_preserves_unfinished_and_untrusted_journal_artifacts` includes modified and substituted segment states. Each creates a small interrupted output, changes or replaces a segment before the next production execution, then verifies recovery leaves the journal, segment entries, original substituted file, and unowned `owner.bin` unchanged. For these two cases, the test requires exactly one retained artifact at each canonicalized path, requires the selected artifact to be that exact path, and checks its recorded device and inode against the pre-recovery identity. The cases also confirm there is no success outcome or trust change and that retained size is reported as unknown. The latest focused run passed 1/1; its log is [`production-recovery-final-selected-path.log`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/production-recovery-final-selected-path.log), SHA-256 `1713ed98189bd00c301819eebaffb7d6586f06e543ab453d690b4238e3ed261a`.

## Mac native alias and writer checks

The Mac native checks used production binary `eb5869ca` (SHA-256 `b5461e0cfd56a2884745431c4c84ad808f983afd68ee04f9bc010d9d86c0aa40`) as ordinary user `daniel` on the authorized file-backed FAT32 volume `NSCB-D14`, device `/dev/disk19s1`, UUID `EA89EC7F-F34B-3AF5-A65E-AAB3A456FA2F`. The later reporting and test-helper corrections through implementation candidate `a4ca2feb93d07dde5d2d4af709741b4472cc5204` did not change the publication writer. The backing sparse image and mount mapping are recorded in the native environment file.

The first case-folded alias path produced a source-backed bundle. A second source aimed at the same outer directory with different letter case returned `destination_conflict`; both spellings resolved to the same device and inode. The exact bundle inventory and independent readback hashes were identical before and after the conflict.

Two production processes then started behind a shared file barrier and targeted one previously absent output path with distinct 32 MiB sources. Writer A returned `destination_busy` with no receipt attempt. Writer B succeeded with `split_created`; independent readback matched its source, ordered segment, reconstructed stream, manifest, and exact outer and inner inventories. These checks cover Mac FAT32 case-folding and cooperating writers. They do not complete the four-target gate or establish external-consumer visibility.

The durable external evidence manifest is [`native-macos-small/manifest.json`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/native-macos-small/manifest.json), SHA-256 `22a074290aee77e270ddd1d1423bc882265a1e58201b3b9b48d8ba0e8f1a09c0`. It records the candidate, fixture, sources, results, inventories, readbacks, file sizes, and hashes.

## Apex fixture and prior cleanup

The `apex` SSH connection works. The latest read-only preflight found only the preserved F486 fixture: `/dev/loop28`, mount `/home/daniel/nscb-fat32-a2.7q6co7/mount`, `vfat`, UUID `6B82-500B`, backed by the 8,589,934,592-byte image `/home/daniel/nscb-fat32-a2.7q6co7/fixture.img`. UID 1000 can read, write, and search the mount. The account belongs to the `sudo` group; the preflight ran as UID 1000 without elevation. The [latest snapshot](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/apex-final-readonly-preflight-2026-12-02.txt) records the loop backing file, mount identity, image identity, and capacity.

No second fixture was present, so no new Apex output was written. The fixture has 4,275,908,608 bytes free, 19,059,214 bytes below the 4,294,967,822-byte logical output minimum, before allocation overhead. The old F486 output payload was removed during the earlier owner-authorized purge recorded in the historical evidence; its backing image and reports remain. This turn purged no fixture data.

An earlier broad mount listing included the `/boot/efi` mount row as metadata only. No file or block content from `/boot/efi` was opened or written. This turn queried only the authorized Apex fixture path and did not access the physical microSD card.

## Validation and remaining gates

Workflow `46879342735`, job `143453901077`, checked out candidate `8baae815ef70c85ec3986390390daa7d8af11493`. The ordinary ARM64 runner produced the maintained 4 GiB source-backed Split on a disposable file-backed FAT32 loop device. Independent ordered-stream readback matched the source, both segments, reconstructed stream, manifest, and exact outer and inner inventories. The report SHA-256 is `a15fcfa793a7d0c06293c3749504dc8e62a975b749c7b4a1e6001524c1faf43a`; artifact `15603061199` is preserved at [`github-run-46879342735/`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/github-run-46879342735/). Mount replacement returned `destination_changed`, recorded 1,507,328 observed partial bytes with unknown total retained size, and issued no receipt. The later correction scopes only a test-only CLI helper to macOS, so this Linux production run remains applicable. Apex is still the missing fourth-target run.

The pinned `make all` log after the Windows cfg-lint correction is retained at [`make-all-after-windows-clippy-fix.log`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/make-all-after-windows-clippy-fix.log), SHA-256 `8e0301fef973893d856255f0366e75e6f00cb2a5a2e9a62accb9780b3ede0d61`. That run passed 2,376 Rust test executions across 37 result groups, with 11 ignored and zero failures. The release check is retained at [`release-check.log`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/release-check.log).

After scoping the CLI test helper to macOS, pinned `make all` passed again. The log is retained at [`make-all-after-cli-cfg-fix.log`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/make-all-after-cli-cfg-fix.log), SHA-256 `9b0d616ad8dc6a12cc7e276e52d9b73398ba8940646b65cd23b9536db29a5030`. It passed 2,378 Rust test executions across 37 result groups, with 11 ignored and zero failures; content policy, formatting, Clippy, and both Python suites passed. The earlier LLVM coverage report remains preserved as prior-candidate evidence; no updated coverage percentage is claimed for the test-only delta.

The final local `make all` rerun includes the production-path recovery cases and the exact canonical-path and identity assertions. Its log is [`make-all-final-reviewed-candidate.log`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/make-all-final-reviewed-candidate.log); the external evidence index records its digest and result totals. The earlier LLVM coverage report remains preserved as prior-candidate evidence; this test-only delta does not claim a new coverage percentage.

The test-first streaming-cancellation regression uses a synthetic source one I/O buffer plus one byte long. Before the test-only cancellation hook, the operation succeeded despite the cancellation request. With the hook, it cancels after the first chunk, retains that partial segment, and leaves the manifest and receipt absent. The [red](</Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/cancellation-streaming-behavior-red.log>), [green](</Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/cancellation-streaming-green.log>), and [direct FAT32 test-module logs](</Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/direct-fat32-test-module-final.log>) are retained outside the worktree.

CI run `46863823934` on PR head `2ed62c09de490909c78ffe31af7193c45886bc57` had Windows strict Clippy and `validate` failures (jobs `143399793442` and `143399793486`) from duplicate `allow(dead_code)` cfg attributes. The conditions were combined, and Windows Clippy passed on the next candidate. Run `46879342572` then failed Linux `validate` (job `143453901274`): strict Clippy found the archive-status injection helper unused outside the macOS-only tests. The helper is now gated to macOS test builds. Its failed log is retained at [`validate-46879342572-job-143453901274-failed.log`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/reporting-test/validate-46879342572-job-143453901274-failed.log), SHA-256 `1c7aad0c010f8a083c580a66e8687f0d3194e7c37b327424b6b79c53025cfd54`. Standard CI run `46884191470` passed on implementation candidate `a4ca2feb93d07dde5d2d4af709741b4472cc5204`, including the macOS 15 ARM64 `make all` job. The final-head run for this documentation and test update will be listed in the PR description and external evidence index.

The pinned all-target coverage run used Rust 1.98.1 and LLVM tools from that toolchain. It completed 34 test targets with 1,515 passed, 0 failed, and 7 ignored. Coverage was 83.61% of functions, 89.40% of lines, and 88.53% of regions. The 98,975,094-byte JSON report and 152,801-byte log, plus the 516-entry profile manifest, are under [`coverage/`](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-27f7cf7/coverage/). The profile manifest SHA-256 is `c4d4f8624181c7dd490bfe35a48f8dd0253a7e23e0c67f0e0f35c30b4811dbec`; all 513,667,360 profile and profdata bytes verify against it. The 76 profiles initially written into the worktree were copied, verified, and removed only after their copies matched. Earlier candidate coverage reports remain preserved.

The read-only reviews are recorded under [`reviews/`](reviews/). Earlier standards and specification reviews cover the archive-status correction and Slice D contract. The independent recovery review and its correction dispositions are recorded there. Local Cubic review found that the new recovery test matched paths by suffix; the test now compares canonicalized full paths. Cubic review logs and the final diff digest are recorded in the disposition file. The test-only CLI failure-injection hook remains absent from release builds and has no normal CLI control. The durable external index and PR description bind the workflow runs to their checked-out candidates.

The final-head workflow and job IDs are listed in the PR description and the durable external evidence index. The independent review record binds the source correction to its reviewed diff; the external index binds native runs and retained artifacts to their candidate commits.

The earlier F486 output payload was purged under the prior owner authorization; the disposable image and its qualification reports remain. This turn made no fixture-data changes. Earlier native runs and historical qualification reports also remain. The Git change removes only the three verified duplicate copies listed above. No required evidence loss is known.

Issue #47 physical-device and external-consumer obligations remain unchanged and unqualified. No power-loss durability claim is made.
