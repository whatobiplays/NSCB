# Candidate 7878457 qualification record

## 1. Candidate identity

| Field | Value |
| --- | --- |
| Issue and PR | NSCB #14, PR #95 (open, draft) |
| Candidate commit | `787845764f25af177ece0598002c9cd859529899` |
| Candidate tree | `8e10381882b18fe4fe17bfa1200b5aef413ded0f` |
| Baseline | `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44` |
| Branch | `codex/issue-14-direct-fat32-publication` |
| Policy pin | Release `2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78` |

This is a historical candidate. Its results do not qualify the later cancellation-cutoff correction.

## 2. Native evidence

| Target | Evidence | Result |
| --- | --- | --- |
| macOS | 4 GiB direct FAT32 production and resolver records under `native/macos/raw/`. The record does not preserve the host architecture. The first invocation reused a pre-existing receipt; the second reports `confirmed_after_issue_attempt`. | Production observed; cannot count as the required macOS arm64 target because architecture evidence is missing. |
| Linux arm64 | Workflow run `46521274217`, job `142210384621`, native `ubuntu-24.04-arm`, ordinary user `runner` UID 1001. Artifact ID `15427438171`, SHA-256 `9a229110d8f7d91f72ef599e5e1dfb43e49450f24863b21941c7b7e204c543b1`. Its independent Python verifier reads the source and ordered `00`/`01` segments, checks segment and manifest hashes, reconstructs the stream, and checks the resolver receipt. The artifact and job log are retained beside this record. | Fresh 4 GiB production and independent readback passed for this historical candidate. Mount replacement failed closed and retained a partial result without a receipt. |
| Windows x86_64 | Candidate-bound build artifact ID `15427657027`, SHA-256 `5ecc5e5eb3980268c072f39c1cf3f53ec63288b8d1bfd71d9a17c3bf22160866`. | Build only; no fresh production result. |
| Linux x86_64 | Candidate-bound build artifact ID `15427322685`, SHA-256 `6f8c73115f5e013f91d5dda6230c66d76bebaae8b114fed9ca39c56248559460`. | Build only; no native production result. |

The ARM64 source and reconstructed stream were 4,294,967,296 bytes with SHA-256 `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`. Segment and manifest hashes are recorded in `native/linux-arm64/raw/qualification-artifact.zip`.

The macOS file `native/macos/raw/reported-readback-provenance-incomplete.json` is retained, but no verifier invocation or script copy was recorded with that candidate. It is not counted as independent readback evidence. The output bundle was later purged under the owner's authorization; the run records remain.

## 3. Repository validation

PR workflow run `46521274216` failed. Windows and Linux x86_64 binary-build jobs passed. The validation and macOS `make all` jobs failed on three `clone_on_copy` lint findings in test code; those findings were corrected in a later source delta. The two relevant failed-job logs are retained in `repository-validation/`.

The separate ARM64 workflow succeeded, as recorded above. Its success does not change the failed CI run or qualify the three targets without native production evidence.

## 4. Acceptance status

Candidate-specific PAC-D and TAC-D status is in [`acceptance-reconciliation.md`](acceptance-reconciliation.md). The four-target gate was not complete for this candidate. Physical-device and external-consumer obligations under Issue #47 remained separate and unchanged.
