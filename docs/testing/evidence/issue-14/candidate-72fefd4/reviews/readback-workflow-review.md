# Readback and workflow review — partial

## 1. Review identity and limits

Reviewed the committed candidate in `/Users/daniel/.codex/worktrees/issue-14-direct-fat32-publication/NSCB`:

- Reviewer: Snorlax (tool nickname Sartre)
- HEAD: `72fefd4fa93031da5bbf0a599b169dbf479ecd72`
- HEAD tree: `7c9ee8017032a3d4ba1fcf62718c56fb7d89078a`
- Correction-range base: `f486ec06e1380d7ff135932ff05f788aac0ccf18`
- Plain `git diff f486ec0..HEAD` SHA-256: `934e5dd9d3c693d9315726001650b9cde7c182bfaccd652b6893f4927c471a3c`
- Plain diff SHA-256 for the two verifiers, two test files, ARM64 workflow, and Makefile: `bdd9e8573b7151831f2af8da4284f10e249d59b4753c8bd5ba55064375e9d041`

The review covers only these F486-to-72fefd4 paths: `docs/testing/split_bundle_readback.py`, `docs/testing/split_bundle_readback.ps1`, `docs/testing/test_split_bundle_readback.py`, `docs/testing/test_split_bundle_readback.ps1`, `.github/workflows/direct-fat32-arm64-qualification.yml`, and `Makefile`. The uncommitted `src/cli.rs` correction delta is outside this review and excluded from both diff identities above.

The reviewed paths have no working-tree diff. The worktree overall was dirty, including the uncommitted `src/cli.rs` correction delta, `docs/testing/canonical-fat32-split-qualification.md`, untracked coverage profiles, and existing candidate evidence. Those files were left untouched. No tests were run and no GitHub or other upstream-authenticated operation was used; upstream auth connectivity was therefore not checked.

## 2. Findings and dispositions

### 2.1 Inventory rejection — no defect found in reviewed code

Python `checked_layout` requires exactly the inner directory and manifest at the outer level; `checked_segments` requires the exact canonical `00...N` inventory. It rechecks both inventories after reading. The Python tests cover missing and extra outer entries, missing and extra inner entries, and hidden inner entries (`docs/testing/split_bundle_readback.py:117-206,304-307`; `docs/testing/test_split_bundle_readback.py:356-384`).

PowerShell `Assert-ExactEntries` compares sorted names, counts, and ordinal spelling. The harness records rejection of an extra outer entry and missing/extra inner entries (`docs/testing/split_bundle_readback.ps1:89-114,227-313,396-400`; `docs/testing/test_split_bundle_readback.ps1:154-164`). **Disposition: pass by static review and retained Windows harness evidence.** The PowerShell harness does not separately exercise a missing outer entry or hidden inner entry; Python tests cover those cases, while the PowerShell helper uses the same exact comparison for both directories.

### 2.2 Source, segments, reconstructed stream, and manifest — no implementation defect confirmed

Both verifiers hash the source, hash each segment against its manifest length and digest, hash the ordered concatenated stream against the source, and compare the manifest source record with the source. They retain manifest byte length and SHA-256 and recheck relevant file identities and inventories after reading (`docs/testing/split_bundle_readback.py:209-350`; `docs/testing/split_bundle_readback.ps1:279-429`). Python tests include segment mutation and source/segment/manifest identity-change cases (`docs/testing/test_split_bundle_readback.py:100-260`).

The retained Linux ARM64 report binds candidate `72fefd4...` and reports matching 4 GiB source and reconstructed hashes, both segment hashes, the manifest hash, and exact inventories (`native/linux-arm64/candidate.txt`, `native/linux-arm64/independent-readback.json`). The corrected Windows report likewise binds `72fefd4...` and records matching source, segments, manifest, and inventories (`native/windows-x86_64/independent-readback-corrected.json`). **Open coverage limitation:** the PowerShell synthetic harness tests inventory and reparse failures, but not corrupted source/segment/manifest content or the nonmatching-report path. Its retained production report is positive-only; this is a test gap, not a demonstrated code defect.

### 2.3 Exit status and failed evidence preservation — propagation is evidenced

The Python CLI returns 1 on mismatch and 2 if it cannot write the report; tests assert both mismatch status/report creation and report-write failure (`docs/testing/split_bundle_readback.py:354-402`; `docs/testing/test_split_bundle_readback.py:293-354`). The PowerShell harness invokes the verifier in a child `pwsh`, captures `$LASTEXITCODE`, and records exit 0 for valid input and exit 1 for rejected inventories (`docs/testing/test_split_bundle_readback.ps1:61-102,142-193`; retained `native/windows-x86_64/raw/direct-fat32-readback/powershell-selftest-summary.json`).

The earlier Windows native readback with the wrong inner name remains preserved with `readback-exit-status.txt` equal to `1` and its mismatch stderr; the corrected report is separately retained and matches. The Linux ARM64 workflow uploads its evidence directory under `if: always()`. The Windows binary job uploads the readback directory after a successful build even if later test steps fail (`.github/workflows/direct-fat32-arm64-qualification.yml:138-149,462-469`). **Disposition: pass for status propagation and the reviewed artifact-upload paths; the retained failure was not overwritten by the corrected result.**

### 2.4 Candidate binding, permissions, and Makefile wiring — pass in reviewed scope

The workflow checks out the pull-request head with checkout credentials disabled and verifies `HEAD`; the ARM64 job also records and compares the candidate commit and tree before production. The independent report receives that full SHA, and retained `candidate.txt` matches the reviewed HEAD/tree and records the binary hash (`.github/workflows/direct-fat32-arm64-qualification.yml:20-44,200-216,327-367`; `native/linux-arm64/candidate.txt`). Workflow permissions are limited to `contents: read` (`:20-22`).

`test-split-bundle-readback` runs the Python verifier tests and is a prerequisite of `make test`; the workflow separately invokes the Python and PowerShell suites (`Makefile:62-66,103-105`; workflow `:69-136,306-308`). **Disposition: pass for the reviewed wiring.** The workflow path filter does not list `Makefile`; the workflow itself invokes the verifier tests directly, so this did not prevent the reviewed candidate run.

## 3. Unreviewed scope

This is a partial, path-bounded review of the readback verifier/tests, ARM64 workflow, Makefile wiring, and selected candidate evidence. It does not review the production Rust changes or the rest of the 605-file baseline-to-candidate change. I did not inspect `native/macos/**`, `native/linux-x86_64/**`, `native/linux-arm64/raw/**`, the remaining Windows raw artifacts, or `ci/runs/standard-ci-46803963317.json`. I also did not inspect workflow lines after 490 or Makefile lines after 120. Their evidence and behavior remain unreviewed here.

**Overall disposition:** no confirmed defect in the reviewed implementation paths. The PowerShell negative-content test gap remains open; all broader candidate qualification and unreviewed paths retain their prior status. This report closes only the identified readback/workflow review gap within the scope above.
