# OBIGAMING fresh FAT32 production

The run used candidate `128d01781cdcf7fe77f9b9114306fd3c049169a3`. The `nscb.exe` SHA-256 is `a3c70e78f56c5797379bd14002f26170c9c8bacf8429e9220c885e5bfe6a41a6`. The maintained 4 GiB source on C: has SHA-256 `8931882db4b4f88fad1f9685ab5027c34f33a97b8c0b530f4e95525cd3d3b7ca`.

The owner-created dynamic VHDX was mounted as H:, label `NSCBF32`, serial `98F2-3F08`, volume GUID `\\?\Volume{b5fdaf63-0000-0000-0000-100000000000}\`, and reported as FAT32 by `fsutil`. It had 8,566,853,632 bytes free before the run. NSCB ran as non-administrator account `OBIGAMING\nscb-test`. The run targeted H: only. G: was not a destination, and this run did not capture a before/after inventory for G:.

NSCB returned `succeeded` / `split_created` for all 4,294,967,296 bytes. The result records `source_backed_qualified`, receipt state `confirmed_committed`, attribution `confirmed_after_issue_attempt`, and archive-attribute status `set`. The private journal remains on H: and reports 78,632 retained bytes. The volume had 4,271,783,936 bytes free after the run.

The maintained PowerShell verifier passed on the Windows host. The independent Python verifier passed again on the archived bundle. Both confirmed the exact outer entries (`qualification-source-4g.nsp` and its manifest), inner entries `00` and `01`, reconstructed source digest, segment digests, and manifest digest.

| Stream member | Bytes | SHA-256 |
| --- | ---: | --- |
| Source and reconstructed stream | 4,294,967,296 | `8931882db4b4f88fad1f9685ab5027c34f33a97b8c0b530f4e95525cd3d3b7ca` |
| `00` | 4,294,901,760 | `7c4ccf3d78e1e5a35900fcdaf015ba0bb8af2659176edbd2e925d9490aa6b767` |
| `01` | 65,536 | `8af0f5a9c647e9bc917a804679aa32890cb4665677b679d0ba5f2d26f8606c8c` |
| Manifest | 526 | `54f31e0764570ae32e06bcbf2cba26e68680b8f4c706fc94f793c6ff5a30cc4a` |

The account's PowerShell execution policy was `Restricted`; the authorized qualification scripts ran as in-memory script blocks from `-Command`. No execution-policy setting changed and NSCB was never elevated. The production result, Windows verifier, independent archived-copy verifier, preflight and postflight records, journal, trust state, and bundle are under `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/native/windows-x86_64/production-fresh-20261202/`.
