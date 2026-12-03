# macOS arm64 direct FAT32 production

## 1. Candidate and fixture

The run used release source diff `6f335778003fd402e775820384932f22458b3b379f09478fe9f8018f40cdf80f` over base `128d01781cdcf7fe77f9b9114306fd3c049169a3`. The release executable SHA-256 is `bd9042e3dbb157def0f0d9e4109506dba76a1915999f7fbb174ceb2d96d0b843`.

The disposable sparse FAT32 image was 8 GiB. macOS mounted it read/write at `/Volumes/NSCBFAT32A` as `/dev/disk20s1`, volume UUID `39A44D67-819B-3D0A-A1F8-21EF175AF866`. It had 8,572,112,896 bytes free before the run. The source was 4,294,967,296 bytes with SHA-256 `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`.

## 2. Production result

NSCB returned a succeeded `split_created` result for all 4,294,967,296 source bytes. The result records `source_backed_qualified`, `confirmed_committed`, and `confirmed_after_issue_attempt`. The archive-attribute status is `external_finalization_required`. The private journal records predecessor `absent` at revision 0, admission, an issued receipt, active revision 1, current-attempt confirmation, and the completed phase. Its 56,437 bytes remain on the fixture and were copied unchanged into the external evidence archive.

The shell wrapper then failed while assigning the process status to zsh's read-only special variable `status`. As a result, NSCB's process exit code was not captured, although its result JSON reports success and the retained receipt and readback evidence agree. The wrapper failure is recorded rather than treated as an NSCB failure or hidden.

## 3. Independent readback

The independent Python standard-library verifier returned `match=True`. It verified the exact outer inventory `qualification-source-canonical-49d34802.nsp` plus `qualification-source-canonical-49d34802.nsp.nscb-split.json`, and the exact inner inventory `00`, `01`. The ordered reconstructed stream matched the source length and digest. Each segment matched the manifest, and the manifest matched the source.

| Member | Bytes | SHA-256 |
| --- | ---: | --- |
| `00` | 4,294,901,760 | `7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d` |
| `01` | 65,536 | `eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed` |

Manifest SHA-256: `17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3`.

| Evidence | SHA-256 |
| --- | --- |
| Production result JSON | `8e0e0da778de8ba297f9f35dd35cd3cb81e9af1481e2665bd1cd89c73e9a4c2c` |
| Independent readback JSON | `c58f375d40db73da64d994a116c68cbae3efdd5f7fc58757e292a71e263ca8f1` |
| Private journal copy | `429540d3606bafd3cb7b9807c3ac46dcc711cc984b191320118a679b99688ca0` |
| Sparse FAT32 image | `c3c6a134ec9fe7c4740325dc7322c501f303d50fbdb475dca8cd3a8f8ca525f1` |
| Source fixture copy | `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94` |
| Production summary | `a8a479aa3454f6f1ebc46b8136de3c12ce5b426e0545d23be4ac0ba34b484520` |

The full records, image, source copy, trust store, and receipt are under `/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/`. The machine-readable [run summary](/Users/daniel/.codex/evidence/NSCB/issue-14/candidate-128d017/native/macos/production-final-6f335/production-summary.json) records their paths and hashes. The run does not qualify external-consumer behavior, physical-device use, interruption, or power-loss durability.
