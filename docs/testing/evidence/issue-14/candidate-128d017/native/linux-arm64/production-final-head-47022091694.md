# Final-head Linux ARM64 FAT32 production

## Candidate and run

- Production behavior candidate: `128d01781cdcf7fe77f9b9114306fd3c049169a3`.
- Qualification and test commit: `4d378302ac0ed7a4e0eae0fa5cfeb2b50ec689c4` (tree `5e2d7be5aa5ff6e0d9952599278b3318a8c41bba`).
- Baseline: `2a0627fed6fb7af1761e51c4d36ccfdb08ebbc44`.
- Policy: release `2026.11.27`, revision `a536fa90a473c346ac5df8b12125a6d2e877ee78`.
- Workflow: [47022091694, attempt 1](https://github.com/whatobiplays/NSCB/actions/runs/47022091694).
- Production job: `143966068639` (**PASS**).
- Artifact: `15678509886`, 6,428 bytes, SHA-256 `8b821d415f38b90886189ddd1222e820c793dff22d4e1b941413672512349367`.
- Runner: native `ubuntu-24.04-arm`, Linux ARM64, ordinary user `runner` (UID 1001).

## Fixture and result

The workflow created a disposable file-backed FAT32 image and mounted it read/write at `/home/runner/work/_temp/nscb-direct-fat32-qualification/mount`. The kernel reported `/dev/loop0`, mount ID 63, and `vfat`. NSCB ran as the ordinary runner user.

The deterministic source was 4,294,967,296 bytes with SHA-256 `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`. Production returned `split_created` and `source_backed_qualified`; receipt attribution was `confirmed_after_issue_attempt`, with receipt state `confirmed_committed`. The reconstructed stream had the same length and SHA-256 as the source.

Independent Python readback verified the exact inventories:

- Outer bundle: `qualification-source.nsp` and `qualification-source.nsp.nscb-split.json`.
- Inner Split directory: `00` and `01`.
- Segment sizes: 4,294,901,760 bytes and 65,536 bytes.
- Segment SHA-256 values: `7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d` and `eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed`.
- Manifest: 526 bytes, SHA-256 `17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3`.

The readback record reports matching source, reconstructed stream, segment hashes, manifest, and outer/inner inventories. The archive attribute status is `unqualified_platform`; this qualification does not establish power-loss durability or external-consumer visibility. The run did not disconnect the mounted volume during a live transaction.

## Durable archive

The original artifact ZIP, extracted files, run metadata, job identities, and their hashes are stored outside the worktree under `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/ci/workflow-47022091694/`. `workflow-artifact-index.json` distinguishes the ARM64 production result from the Windows and Linux x86_64 qualification-binary artifacts. `archive-verification.json` records GitHub API size/digest matches and extracted-file hashes.
