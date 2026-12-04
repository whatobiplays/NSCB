# Canonical FAT32 Split qualification

## Purpose and evidence boundaries

Record manifest consistency, source-backed completeness, archive-attribute finalization, and Horizon consumption as separate results. A host-side manifest check does not establish source completeness, attribute state, or device compatibility. Direct FAT32 production has its own native qualification gate below.

## Approved publication contract and limits

The approved direct FAT32 path reserves the final outer bundle directory exclusively and uses it as destination-local staging. Its contents can be visible before completion. The producer writes and validates the canonical segments on the destination, synchronizes them, then installs the existing sidecar manifest last. It does not require a complete APFS bundle copy. The direct path, its acceptance tests, and native production qualification remain required; the four-target status is NOT QUALIFIED until evidence is recorded.

APFS publication retains its existing staged and atomic behavior. The finalizer checks the selected inner directory, its manifest, and member inventory. On macOS it reports that archive-attribute finalization is external. The finalizer does not issue or replace a local trust receipt, and does not establish source-backed completeness or Horizon compatibility. A missing archive bit does not invalidate a separately verified byte stream.

Do not format or erase a qualification medium, write raw volume data, automatically unmount or remount it, or modify unrelated entries. Direct-production tests use designated disposable fixtures, never physical media. Before physical work, obtain authorization for the identified medium, Windows host, and Switch. Stop if an attached device does not match the recorded identity.

## Reproducible APFS fixture

The generator creates deterministic 64 KiB blocks from a domain tag and each block's absolute byte offset. Equal offsets repeat; different offsets produce different block digests, including offsets aligned to the block size. The 4 GiB source is `0x100000000` bytes, just over one production segment. NSCB should produce two physical parts: `00` at `0xFFFF0000` bytes and `01` at `0x10000` bytes.

Use a new ignored worktree path under `target/`; do not reuse or remove an existing fixture. Keep the source, bundle, isolated application data, and recorded measurements on APFS. Choose a fresh directory under `target/` for each run.

```sh
mkdir target/split-qualification-offset-v2
mkdir target/split-qualification-offset-v2/home
python3 -B scripts/generate_split_qualification_source.py \
  target/split-qualification-offset-v2/qualification-source.nsp \
  > target/split-qualification-offset-v2/source-generator.json
```

Run the ordinary producer against the APFS bundle path. Keep the application data and source receipt inside the disposable fixture root:

```sh
rustup run 1.98.1 cargo build --locked --release \
  --features standalone-job-history --bin nscb

HOME="$PWD/target/split-qualification-offset-v2/home" \
USERPROFILE="$PWD/target/split-qualification-offset-v2/home" \
XDG_CONFIG_HOME="$PWD/target/split-qualification-offset-v2/home/.config" \
  target/release/nscb split \
  "$PWD/target/split-qualification-offset-v2/qualification-source.nsp" \
  "$PWD/target/split-qualification-offset-v2/qualification-source.bundle" \
  --json
```

The bundle contains `qualification-source.nsp/00`, `qualification-source.nsp/01`, and the sibling manifest `qualification-source.nsp.nscb-split.json`. Record the generator's source length and SHA-256, the manifest hash, and the receipt state. The producer must use the normal source-backed path and write its local receipt; do not substitute a hand-built manifest or bypass the receipt contract.

## Ordinary-filesystem FAT32 transfer

This section is an APFS-to-FAT32 transfer procedure. It is separate from direct NSCB production and does not qualify that path. The copy recipe transfers only the manifest and the two named segment files. It creates the canonical directory with no Finder metadata, AppleDouble files, or other unexpected members. It refuses an unexpected source entry and refuses to overwrite an existing destination.

The transfer script below writes the manifest before the segment files. That manifest-first order applies only to this transfer fixture. It does not provide a coherent-publication boundary, and it must not be used for direct production. Keep consumers out of the destination until the copy and independent measurements finish.

Set `APFS_BUNDLE` and `FAT32_ROOT` to the verified mounted paths. Use an empty destination directory on the mounted FAT32 volume.

```sh
APFS_BUNDLE="/Volumes/NSCB_APFS/NSCB-qualification/qualification-source.bundle" \
FAT32_ROOT="/Volumes/NSCB_FAT32/nscb-qualification" \
python3 - <<'PY'
from pathlib import Path
import os
import shutil

bundle = Path(os.environ["APFS_BUNDLE"])
destination = Path(os.environ["FAT32_ROOT"])
name = "qualification-source.nsp"
members = ("00", "01")
source_inner = bundle / name
manifest = bundle / f"{name}.nscb-split.json"

entries = list(source_inner.iterdir())
if {entry.name for entry in entries} != set(members):
    raise SystemExit("source canonical directory has unexpected members")
if any(entry.is_symlink() or not entry.is_file() for entry in entries):
    raise SystemExit("source canonical directory contains a non-regular member")
if manifest.is_symlink() or not manifest.is_file():
    raise SystemExit("source manifest is missing or not a regular file")

destination.mkdir(parents=True, exist_ok=False)
target_inner = destination / name
target_inner.mkdir()
shutil.copyfile(manifest, destination / manifest.name)
for member in members:
    shutil.copyfile(source_inner / member, target_inner / member)

print(f"manifest={destination / manifest.name}")
print(f"inner_directory={target_inner}")
print(f"members={','.join(members)}")
PY
```

`shutil.copyfile` copies file contents through ordinary filesystem calls without copying extended attributes or directory metadata. Do not use Finder to copy into the canonical directory. Keep unrelated sentinel files outside it.

Run the following measurement on the APFS source and the FAT32 destination before finalization. It checks exact member names, segment sizes and order, each segment hash, and the reconstructed destination stream against the original source.

```sh
SOURCE="/Volumes/NSCB_APFS/NSCB-qualification/qualification-source.nsp" \
FAT32_INNER="/Volumes/NSCB_FAT32/nscb-qualification/qualification-source.nsp" \
python3 - <<'PY'
import hashlib
import json
import os
from pathlib import Path

source = Path(os.environ["SOURCE"])
inner = Path(os.environ["FAT32_INNER"])
expected = ("00", "01")
limit = 0xFFFF0000
entries = list(inner.iterdir())
if {entry.name for entry in entries} != set(expected):
    raise SystemExit("destination canonical directory has unexpected members")
if any(entry.is_symlink() or not entry.is_file() for entry in entries):
    raise SystemExit("destination canonical directory contains a non-regular member")

def measure(path):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            digest.update(chunk)
    return size, digest.hexdigest()

source_size, source_hash = measure(source)
logical_hash = hashlib.sha256()
segments = []
logical_size = 0
for index, name in enumerate(expected):
    path = inner / name
    size, digest = measure(path)
    if index == 0 and size != limit:
        raise SystemExit("first segment does not match the production boundary")
    if index == 1 and size != 0x10000:
        raise SystemExit("final segment does not match the fixture length")
    segments.append({"name": name, "bytes": size, "sha256": digest})
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            logical_size += len(chunk)
            logical_hash.update(chunk)

result = {
    "source": {"bytes": source_size, "sha256": source_hash},
    "segments": segments,
    "reconstructed": {
        "bytes": logical_size,
        "sha256": logical_hash.hexdigest(),
    },
}
if source_size != logical_size or source_hash != logical_hash.hexdigest():
    raise SystemExit("reconstructed destination stream differs from source")
print(json.dumps(result, sort_keys=True, indent=2))
PY
```

Keep the full JSON output for the APFS source bundle and FAT32 destination. The source and reconstructed lengths must be `4294967296`; their SHA-256 values must match. Record the two segment hashes in numeric order.

Run `nscb finalize-split-set <FAT32_INNER> --json` from the host. On macOS, expect `manifest_consistency=verified`, `archive_attribute=external_finalization_required`, and `consumer_interoperability=not_established`; exit status 8 reports that external finalization remains. The command validates the destination inventory and manifest. It does not set the archive bit on macOS. A missing archive bit does not undo the byte-stream measurements.

## Direct FAT32 production qualification

Each native run must confirm that the initial `Prepared` journal record is unbound. After writing and synchronizing it, NSCB must confirm that the held descriptor and path identities match, then append and synchronize a second `Prepared` record containing that identity. Later journal records must carry the binding. If interruption leaves an unbound journal, recovery must preserve it and must not reclaim its artifacts.

Keep each created segment and manifest descriptor open through readback. After receipt lookup, repeat source, content, and descriptor/path identity checks before completing with an active receipt or admitting a new receipt. A matching active receipt may qualify complete, exact reverified output and remains attributed to its earlier operation. An identity mismatch fails the current operation, retains the destination and journal, leaves the existing receipt unchanged, and prevents a new receipt attempt.

Every target below is a required gate. The status is NOT QUALIFIED until an ordinary-user run completes against its identified disposable FAT32 fixture and the evidence is retained. Checkpoint A2 verified native primitives. Production qualification requires a complete ordinary-user Split transaction.

### Windows synchronization capability evidence

On OBIGAMING, the ordinary `nscb-test` account opened the destination parent, outer bundle, and inner Split directory with `CreateFileW` using `GENERIC_WRITE`, `OPEN_EXISTING`, read/write/delete sharing, and `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`. Each reopened handle matched the held directory identity and current path. `FlushFileBuffers` succeeded for those directories, both segment files, the manifest, and the inner directory after its archive bit was set with `SetFileAttributesW`.

The read-only directory handle used for identity checks returned `ERROR_ACCESS_DENIED` (5) from `FlushFileBuffers`. Opening `\\.\G:` with `GENERIC_WRITE` for a volume-wide flush also returned error 5. The qualification account was not elevated.

These probes establish that the ordinary account can issue the required per-file and per-directory synchronization calls on the disposable FAT32 fixture. They do not prove persistence through power loss. Production qualification remains a separate required gate.

Use the maintained 4 GiB source from the APFS fixture section. Keep the source and independent measurements off the FAT32 target. Run the candidate's normal canonical Split operation directly to a new destination on the mounted FAT32 filesystem. Do not create a complete APFS Split bundle for this run. Record the candidate hash, command, host and user identity, FAT32 subtype and capacity, free space, fixture backing identity, mount or volume identity, and the identity recheck after the operation.

For each run, verify the outer directory was absent before the attempt and reserved with exclusive creation. Capture the transaction states defined in [Split-set contract acceptance](split-set-contract-acceptance.md#direct-publication-transitions). Confirm the exact member inventory and compare the source, ordered segment, reconstructed-stream, and manifest evidence. Record synchronization and archive-finalization results separately. Confirm that no current receipt precedes exact source-backed verification, that the existing manifest is installed last, and that the result attributes any active prior receipt to its earlier transaction. A prior receipt may independently qualify matching complete bytes; it does not establish completion of the current attempt. Manifest-last does not prevent other processes from seeing the reserved directory or its contents.

Use the maintained [Python readback verifier](split_bundle_readback.py) on macOS and Linux or the [PowerShell readback verifier](split_bundle_readback.ps1) on Windows. Both check the exact outer and inner inventories and compare the source, ordered segments, reconstructed stream, and manifest.

Run the reservation, alias, interruption, cancellation, receipt-attribution, and preservation cases in the PAC-D/TAC crosswalk. A failed or interrupted direct run must retain its journal and destination artifacts. Recovery must preserve them without automatic resumption, adoption, trust issuance, trust revocation, or deletion. Record the CLI `split_archive_attribute_status`, NSCB recognition, current-attempt source-backed qualification, and external-consumer visibility as distinct outcomes. A failure before finalization may omit the archive status; it must not imply that the attribute was set or read back.

### Recorded direct production results

Records from macOS attempt 3, Windows attempt 3, and Apex attempt 2 cover earlier candidate binaries. They remain useful for historical traceability, but they do not qualify this candidate. Qualification requires a native run record bound to the candidate tree, binary, fixture, and result.

The macOS arm64 attempt 3 and Apex Linux x86_64 attempt 2 returned `SplitCreated` with state `Succeeded`. Their verification records show that the ordered segment stream matches the 4,294,967,296-byte source, SHA-256 `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`. Each recorded manifest SHA-256 `17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3` and a `ConfirmedCommitted` receipt attributed as `ConfirmedAfterIssueAttempt`. The evidence is under `target/split-qualification-offset-v2-issue14-2026-11-29/evidence/macos-attempt3` and `target/split-qualification-offset-v2-issue14-2026-11-29/evidence/apex-attempt2`.

On 2026-11-29, the non-administrator OBIGAMING account `nscb-test` ran `nscb split --json` on G:, FAT32 volume serial `1ED8-A8D8`, capacity 8,371,830,784 bytes. The command used the default fail-on-collision policy and wrote attempt 3 to `nscb-issue14-direct-qualification-20261129-attempt3.bundle`. The Windows CLI SHA-256 was `820d2b3ce260eeb3bd2ff63222de2384e43e0405a133c61e1eb40456df7a656f`. The result was `split_created`, state `succeeded`, and publication state `source_backed_qualified`; the receipt was `confirmed_committed` with attribution `confirmed_after_issue_attempt`. The 526-byte manifest has SHA-256 `17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3`, matching the receipt filename and its `manifest_sha256`. Segment sizes were 4,294,901,760 and 65,536 bytes, summing to the source length.

The 65,546-byte Windows journal has SHA-256 `8bd9fc7459b324645fb85b6480661415f6bd3af33f8ee44e9fb4f06261eec985`. Its phases were `prepared`, `provisional_output_visible`, `staging`, `verified`, `receipt_commit_started`, `receipt_committed`, and `completed`, in that order. The journal remains on G: with the earlier 3,365-byte failed-attempt journal, whose SHA-256 `60579cf2ece1205465a504f8d08057d7e6c4f98c1a928f1c100ff74638661d53` is unchanged. Per-file and per-directory `FlushFileBuffers` calls succeeded. A volume-wide flush returned access denied, and the run does not establish power-loss durability. Evidence is under `target/split-qualification-offset-v2-issue14-2026-11-29/evidence/b-validation`.

The inner Split directory reports attribute mask 48, with both Directory and Archive set. Read-only postflight hashes of segments `00` and `01` matched the manifest.

### Candidate 68be37f result

Candidate `68be37fe617052aee02aa2754abd296449a94613` (tree `ff5836c4c09cf66ba1450ee03c4cf040b899a7df`) completed fresh 4 GiB direct production on macOS ARM64, Windows x86_64, and Linux ARM64. Those runs used the same independently generated source and expected member hashes above. The durable result records and scripts are in [`candidate-68be37f`](evidence/issue-14/candidate-68be37f/README.md).

| Required target | Candidate-bound environment and evidence | Result |
| --- | --- | --- |
| macOS arm64 | Disposable file-backed FAT32 image; `/dev/disk19s1`; UUID `EA89EC7F-F34B-3AF5-A65E-AAB3A456FA2F`; ordinary user `daniel`; binary SHA-256 `8d09c37e0af64632cb6c43a43b6553ecdb515508b6a09131c0e3f41220432879` | PASS for candidate `68be37f`: fresh production, independent ordered-stream readback, manifest verification, and receipt confirmation. Archive status `external_finalization_required`. |
| Windows x86_64 | OBIGAMING `G:` FAT32; volume serial `1ED8-A8D8`; non-administrator `OBIGAMING\nscb-test`; binary SHA-256 `91d8b6876af872cc0eaa9c521dfa875bf66a06219b746c449e16e6ce242433d8` | PASS for candidate `68be37f`: fresh production and independent readback. Case-alias reuse returned `already_up_to_date` without namespace or trust changes; occupied alias returned `destination_conflict` with sentinel retained. Archive status `set`. |
| Linux x86_64 | Apex file-backed FAT32; `/dev/loop28`; UUID `6B82-500B`; existing bundle preserved | NOT QUALIFIED for candidate `68be37f`: available space was 4,277,960,704 bytes, below the 4,294,967,822 logical output bytes required before filesystem allocation. No fresh C3 production write was attempted. |
| Linux aarch64 | Native `ubuntu-24.04-arm`; ordinary runner process; disposable file-backed FAT32 image | PASS for candidate `68be37f`: workflow run `46483032064`, production job `142075148741`, evidence artifact `15408402829`, artifact SHA-256 `b9520f15f2df26afb294d9252826fd911782b9434f9bca10ee5c52b5ba30757e`. The artifact was downloaded and preserved in the candidate evidence directory. Archive status `unqualified_platform`. |

The three successful results include independent ordered-stream readback and source-backed receipt evidence. The macOS and Windows result records do not retain a per-call native synchronization trace; their completed production path reports no required-sync failure, which is an implementation-path inference. None of these results establishes power-loss durability. The native ARM64 workflow also verified mount replacement fails closed. No physical media, `/boot/efi`, or external consumer was used.

For candidate `68be37f`, the four-target gate remains NOT QUALIFIED because Linux x86_64 production and independent readback are missing. Those results are historical and do not qualify a later code candidate. Do not substitute a different architecture or fixture. Elevated setup is permitted only to provision an isolated runner fixture; NSCB must run as the ordinary account. Physical media and external-consumer tests remain separate obligations.

### Current candidate 05088066 result

Candidate `05088066c41e6a4f4afbaaee1d863f630cebaa93` (tree `585f2feac423d0ab8e2e4929e981881756188d5c`) has one fresh candidate-bound 4 GiB direct-production run. Its regression and repository validation evidence is in [`candidate-050880`](evidence/issue-14/candidate-050880/README.md); the complete PAC-D/TAC-D crosswalk is in that directory's `acceptance-reconciliation.md`.

| Required target | Candidate-bound environment and evidence | Result |
| --- | --- | --- |
| macOS arm64 | Current Mac; repository validation and coverage used the candidate tree. No fresh direct FAT32 production or independent output readback was performed. Candidate-68 results remain historical. | NOT QUALIFIED for fresh production |
| Windows x86_64 | Current Windows binary SHA-256 `cdb71b3292284d60f1c2bf760d6245958cf8ce55abfddd3200aee08fc1cccb53`; OBIGAMING G: FAT32, serial `1ED8-A8D8`, non-administrator account. Existing-receipt case-alias reuse and occupied case-alias collision passed. Available space was 4,076,609,536 bytes, below the 4,294,967,822 logical bytes required for a fresh boundary output. | Native reuse and conflict checks passed; fresh production NOT QUALIFIED |
| Linux x86_64 | The candidate binary build passed on `ubuntu-22.04`; artifact ZIP SHA-256 `07f961b6b8349261b991a5fb18541370748793c04108dcb4ac08956ff7e61bf7`. Apex remained below the fresh-output requirement. The binary was not executed on the arm64 Mac. | NOT QUALIFIED for production |
| Linux arm64 | Native `ubuntu-24.04-arm`; ordinary user `runner` (UID 1001); 8 GiB loop-backed `vfat` fixture. Workflow run `46507226334`, production job `142160635062`, artifact `15421327825`, ZIP SHA-256 `51dae892d7b8162d622e778ef3fc2e9f6a1dcc6e1ec5624ec11a832ad2ef7b38`. Binary SHA-256 `dcc1a20cc78d820d214c7f18bc29fa80e7bf3dbe059fac6a3539b3f804990318`. | PASS for fresh production and independent readback; archive status `unqualified_platform` |

The ARM64 workflow's separate Python verifier read the source, segments `00` and `01`, and manifest from the mounted fixture. The ordered reconstructed stream matched the 4,294,967,296-byte source SHA-256 `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`. Segment hashes were `7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d` and `eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed`; the 526-byte manifest hash was `17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3`. The resolver returned one receipt-qualified logical input. The result records provisional output visibility, current-attempt receipt confirmation, and `unqualified_platform` archive status separately. External-consumer visibility and power-loss durability were not established.

Candidate `05088066` has not completed the four-target matrix. Fresh direct production and independent readback remain outstanding on macOS arm64, Windows x86_64, and Linux x86_64. Previous candidate results remain preserved and are not counted toward this gate. Issue #47's physical-device and external-consumer obligations are unchanged.

### Current candidate F486 direct-production result

Candidate `f486ec06e1380d7ff135932ff05f788aac0ccf18` (tree `ab57139c9f15838bfbd319f0ec53a6ae805b94cb`) completed direct production of the maintained 4 GiB source on all four native targets. Each run used the ordinary production process, the canonical Split layout, and an independently generated source with SHA-256 `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`.

The refreshed Linux ARM64 run used correction candidate `9231eb110ff59c2aa26527be9c9feb6df495f597` (tree `1836167b13c6d125f7301f45fc440f636c6f79c0`). Its correction delta changes tests and qualification reporting; the F486 production implementation and binary are unchanged.

Repository correction candidate `685550488006d60d52bd0c71717eff2a80f627c9` (tree `ce0f6a88a87c982c8e41e37c3174b5c5cd3323fa`) raised the stalled-stderr test watchdog from 10 to 15 seconds and refreshed candidate-bound validation and coverage records. It changes no production source. The pinned `make all` and all-target coverage results are recorded in [`candidate-f486ec06/README.md`](evidence/issue-14/candidate-f486ec06/README.md).

| Required target | Candidate-bound fixture and executable | Result |
| --- | --- | --- |
| macOS arm64 | Disposable file-backed FAT32 volume `/dev/disk19s1`, UUID `EA89EC7F-F34B-3AF5-A65E-AAB3A456FA2F`; binary SHA-256 `e07ceaaa2ab602cc4b9932635a2ad096097a5c7f8aea3a14313d728beef4955f`. | PASS for the positive 4 GiB run. Independent ordered-stream report matched the source, segments, and manifest. Receipt attribution was `confirmed_after_issue_attempt`; archive status was `external_finalization_required`. |
| Windows x86_64 | OBIGAMING `G:` FAT32, volume serial `1ED8-A8D8`; non-administrator `OBIGAMING\scb-test`; binary SHA-256 `04eb15e6c6119257dcb90cfd97ebb3e2fa999c365c58ed3f8bbea77dd201b174`. | PASS for the positive 4 GiB run. Independent ordered-stream report matched. Receipt attribution was `confirmed_after_issue_attempt`; archive status was `set`. A separate small Skip run preserved the destination namespace, receipts, and direct journals. |
| Linux x86_64 | Apex file-backed FAT32, `/dev/loop28`, UUID `6B82-500B`; binary SHA-256 `8d819a7abf17bd5b1b1b57037f16fbe7a16e57f939ecdc8302f761d39005f478`. | PASS for the positive 4 GiB run. Independent ordered-stream report matched. Receipt attribution was `confirmed_after_issue_attempt`; archive status was `unqualified_platform`. |
| Linux arm64 | Native `ubuntu-24.04-arm`, ordinary account `runner` (UID 1001); run `46635908226`, job `142602215504`, artifact `15481454657`, ZIP digest `sha256:785ef6cfb653bcfa3ee5b10e9c7319bc82541677d8407201cbbe6941038cf808`; binary SHA-256 `204186ba756eda4e718d95d862155365a2ba16219b31f15f710f5ea9276ce131`. | PASS for the positive 4 GiB run and independent ordered-stream readback. Source, segments `00` and `01`, and the 526-byte manifest matched. Receipt attribution was `confirmed_after_issue_attempt`; archive status was `unqualified_platform`. Mount replacement failed closed with `destination_changed`; the original fixture retained the journal and 1,179,648-byte partial segment, with no manifest or receipt. Durable files are under `evidence/issue-14/candidate-f486ec06/native/rerun-9231eb110ff59c2/linux-arm64/`. External-consumer visibility and power-loss durability were not tested. |

The expected segment sizes are 4,294,901,760 bytes and 65,536 bytes. Their SHA-256 values are `7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d` and `eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed`. The 526-byte manifest SHA-256 is `17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3`.

The full PAC-D/TAC-D matrix remains incomplete. These positive runs do not qualify native negative identification, the complete alias and conflict matrix, all cancellation and interruption boundaries, capacity or short-write injection, readback-mismatch injection, process loss or disconnection, or power-loss durability. The ARM64 report refresh passed; final-head CI remains pending the evidence and review-record commits. Candidate-bound results and the full reconciliation are in [`candidate-f486ec06`](evidence/issue-14/candidate-f486ec06/README.md) and `acceptance-reconciliation.md`. Issue #47's physical-device and external-consumer obligations remain separate and unchanged.

## Physical-device and external-consumer qualification

This procedure records two separate results. Physical-device evidence covers medium identity, transfer integrity, and preservation. External-consumer evidence covers Horizon's exact readback of the split stream and rejection of the corrupted control. Neither result qualifies direct production or any row in the four-target matrix. Physical-device work remains a separate release gate.

Before any physical step, ask the owner to identify the disposable FAT32 medium (model, capacity, volume label, and volume serial), Windows host (computer name, edition, version, and build), and Switch (model and firmware), and provide the Goldleaf release or commit. Record the selected drive or mount path with those identities. Stop if a connected device does not match. Do not format media, write raw sectors, automatically unmount or remount storage, modify unrelated data, or use a physical medium for direct-production testing. Use only the APFS-to-FAT32 transfer recipe above for this procedure.

The PowerShell examples use drive `E:`. Replace it with the identified volume's drive letter.
The Windows host must provide PowerShell and Python 3 available as `python3` for the control-copy measurements.

Use the offset-dependent fixture described above. Keep its source, bundle, manifest, segments, local receipt, and measurements on APFS. The exact source and reconstructed stream are 4,294,967,296 bytes with SHA-256 `49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94`. Segment `00` is 4,294,901,760 bytes with SHA-256 `7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d`; segment `01` is 65,536 bytes with SHA-256 `eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed`. The manifest is 526 bytes with SHA-256 `17436697a5ecc0c35961bccef815f41bdd7f06a55e8a0b30f39d989bf6f263e3`.

1. Confirm the recorded target identities and at least 17 GiB of free FAT32 space. Do not format or erase the medium. Leave existing entries untouched. Reserve four new, absent paths named `nscb-qualification`, `nscb-qualification-windows-native`, `nscb-qualification-negative-incomplete`, and `nscb-qualification-negative-corrupt`; the copy recipes below create them and fail if any path already exists.
2. Use the ordinary-filesystem recipe above to transfer the manifest and both segments to the Goldleaf, Windows-native, and corruption-control directories. Their inner paths are `/nscb-qualification/qualification-source.nsp`, `/nscb-qualification-windows-native/qualification-source.nsp`, and `/nscb-qualification-negative-corrupt/qualification-source.nsp`. Each complete set contains only `00` and `01`; its outer directory contains `qualification-source.nsp.nscb-split.json`. Run the source and destination measurement on the Goldleaf and Windows-native copies before finalization.

   Create the incomplete control with the original manifest and segment `00`, leaving `01` absent. Use the source bundle and ordinary file operations:

   ```sh
   APFS_BUNDLE="/Volumes/NSCB_APFS/NSCB-qualification/qualification-source.bundle" \
   FAT32_ROOT="/Volumes/NSCB_FAT32/nscb-qualification-negative-incomplete" \
   python3 - <<'PY'
   from pathlib import Path
   import os
   import shutil

   bundle = Path(os.environ["APFS_BUNDLE"])
   destination = Path(os.environ["FAT32_ROOT"])
   name = "qualification-source.nsp"
   source_inner = bundle / name
   target_inner = destination / name
   destination.mkdir(parents=True, exist_ok=False)
   target_inner.mkdir()
   shutil.copyfile(source_inner / "00", target_inner / "00")
   shutil.copyfile(bundle / f"{name}.nscb-split.json", destination / f"{name}.nscb-split.json")
   PY
   ```

   The expected incomplete paths are `/nscb-qualification-negative-incomplete/qualification-source.nsp/00` and `/nscb-qualification-negative-incomplete/qualification-source.nsp.nscb-split.json`; segment `01` must be absent. Start the corruption control as a byte-identical complete copy. Change one byte at offset 4096 of its `00` segment with ordinary file I/O:

   ```powershell
   $segment = 'E:\nscb-qualification-negative-corrupt\qualification-source.nsp\00'
   $stream = [IO.File]::Open($segment, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
   try {
       $stream.Position = 4096
       $originalByte = $stream.ReadByte()
       if ($originalByte -lt 0) { throw 'Segment 00 is shorter than the corruption offset.' }
       $stream.Position = 4096
       $stream.WriteByte([byte]($originalByte -bxor 1))
       $stream.Flush($true)
   }
   finally {
       $stream.Dispose()
   }
   Get-Item -LiteralPath $segment | Select-Object FullName, Length
   Get-FileHash -LiteralPath $segment -Algorithm SHA256
   ```

   Segment `00` must remain 4,294,901,760 bytes and hash to `2cdae65b6d7638492f258471e73f8a588ea98b71d75e25c56a540baa17daacbe`. Keep segment `01` and the manifest unchanged. The corrupted logical stream is 4,294,967,296 bytes with SHA-256 `ee5de9ad6adec54be7a780a60005f9c956b7f6676e83be438f489c42152b9510`. Save the measured values and derivation as `target/split-qualification-offset-v2/validation/corruption-control-measurement.json`.

   Measure the corruption copy through ordinary file reads and save the JSON result. This confirms the physical copy has the recorded sizes and altered logical hash before Horizon reads it.

   ```powershell
   $env:CONTROL_INNER = 'E:\nscb-qualification-negative-corrupt\qualification-source.nsp'
   $python = @'
   import hashlib
   import json
   import os
   from pathlib import Path

   inner = Path(os.environ['CONTROL_INNER'])
   names = ('00', '01')
   if {entry.name for entry in inner.iterdir()} != set(names):
       raise SystemExit('corruption control has an unexpected directory inventory')

   logical = hashlib.sha256()
   total = 0
   segments = []
   for name in names:
       path = inner / name
       digest = hashlib.sha256()
       size = 0
       with path.open('rb') as stream:
           while chunk := stream.read(1024 * 1024):
               size += len(chunk)
               digest.update(chunk)
               logical.update(chunk)
       segments.append({'name': name, 'bytes': size, 'sha256': digest.hexdigest()})
       total += size

   result = {'segments': segments, 'logical_bytes': total, 'logical_sha256': logical.hexdigest()}
   print(json.dumps(result, sort_keys=True, indent=2))
   if total != 4294967296 or logical.hexdigest() != 'ee5de9ad6adec54be7a780a60005f9c956b7f6676e83be438f489c42152b9510':
       raise SystemExit('corruption control differs from the prepared one-byte mutation')
   '@
   $python | python3 -
   ```
3. Build and identify the checker before copying it to the medium. Use a single writable mount for the dedicated qualification build directory. Do not mount the repository:

   ```sh
   BUILD_DIR="$PWD/target/split-qualification-offset-v2/container-build-final"
   mkdir -p "$BUILD_DIR/source"
   cp tests/horizon/split_readback/Makefile "$BUILD_DIR/Makefile"
   cp tests/horizon/split_readback/source/main.c "$BUILD_DIR/source/main.c"
   docker run --rm --platform linux/arm64 \
     --mount "type=bind,source=$BUILD_DIR,target=/work" \
     --workdir /work devkitpro/devkita64@sha256:1fc388c3a0d34bd2045a6dadcb1020e069d5f876a187fd705de14b4440c00282 \
     /bin/sh -c '
       set -eu
       export DEVKITPRO=/opt/devkitpro
       dkp-pacman -Sy --needed --noconfirm switch-mbedtls switch-zlib
       dkp-pacman -Q devkitA64 libnx switch-mbedtls switch-zlib devkita64-gcc devkita64-binutils devkita64-rules
       make all SPLIT_PATH=/nscb-qualification/qualification-source.nsp EXPECTED_SIZE=4294967296 EXPECTED_SHA256=49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94
       grep -aF /nscb-qualification/qualification-source.nsp nscb_split_readback.nro >/dev/null
       grep -aF 49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94 nscb_split_readback.nro >/dev/null
       sha256sum nscb_split_readback.nro
     '
   ```

   Record the image digest, package output, build log, NRO size, and NRO hash. Record the selected image digest and the generated NRO size and SHA-256 with the build output. Copy the NRO to `/switch/nscb_split_readback.nro` on the FAT32 volume and verify the copied file hash before continuing.
   Build a second NRO for the corruption control. Use a different writable build directory, keep the expected source length and digest, and set the embedded path to the corrupted copy:

   ```sh
   CONTROL_BUILD_DIR="$PWD/target/split-qualification-offset-v2/container-build-negative-corrupt"
   mkdir -p "$CONTROL_BUILD_DIR/source"
   cp tests/horizon/split_readback/Makefile "$CONTROL_BUILD_DIR/Makefile"
   cp tests/horizon/split_readback/source/main.c "$CONTROL_BUILD_DIR/source/main.c"
   docker run --rm --platform linux/arm64 \
     --mount "type=bind,source=$CONTROL_BUILD_DIR,target=/work" \
     --workdir /work devkitpro/devkita64@sha256:1fc388c3a0d34bd2045a6dadcb1020e069d5f876a187fd705de14b4440c00282 \
     /bin/sh -c '
       set -eu
       export DEVKITPRO=/opt/devkitpro
       dkp-pacman -Sy --needed --noconfirm switch-mbedtls switch-zlib
       dkp-pacman -Q devkitA64 libnx switch-mbedtls switch-zlib devkita64-gcc devkita64-binutils devkita64-rules
       make BUILD=build-negative-corrupt all SPLIT_PATH=/nscb-qualification-negative-corrupt/qualification-source.nsp EXPECTED_SIZE=4294967296 EXPECTED_SHA256=49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94
       grep -aF /nscb-qualification-negative-corrupt/qualification-source.nsp nscb_split_readback.nro >/dev/null
       grep -aF 49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94 nscb_split_readback.nro >/dev/null
       cp nscb_split_readback.nro nscb_split_readback_negative_corrupt.nro
       sha256sum nscb_split_readback_negative_corrupt.nro
     '
   ```

   Record the control NRO size and SHA-256 with the build output. Copy it to `/switch/nscb_split_readback_negative_corrupt.nro` and verify the copied hash. The primary NRO and control NRO must each embed their own logical path and the original source digest.
4. On Windows, create `unrelated` and `unrelated\sentinel.bin` beside the canonical directory in both Goldleaf roots. Record each sentinel's attributes, file length, and SHA-256. In the Windows-native root, create `preservation-sentinel.bin` and an empty `preservation-sentinel-directory` for the harness. Set Archive clear on the Goldleaf and corruption-control inner directories. Run the read-only attribute inspection below and save the baseline. Run the separate Windows native-finalization test on `nscb-qualification-windows-native` as described below; it prepares Archive clear and Hidden set on that target. Safely eject the volume before inserting it into the Switch.

   ```powershell
   $goldleafRoots = @(
       'E:\nscb-qualification',
       'E:\nscb-qualification-negative-corrupt'
   )
   foreach ($root in $goldleafRoots) {
       $unrelated = Join-Path $root 'unrelated'
       New-Item -ItemType Directory -Path $unrelated | Out-Null
       [IO.File]::WriteAllBytes(
           (Join-Path $unrelated 'sentinel.bin'),
           [Text.Encoding]::UTF8.GetBytes("NSCB Goldleaf sentinel`n")
       )
   }
   attrib -a 'E:\nscb-qualification\qualification-source.nsp'
   attrib -a 'E:\nscb-qualification-negative-corrupt\qualification-source.nsp'
   ```
5. In Goldleaf Explorer, set Archive on `/nscb-qualification/qualification-source.nsp` and `/nscb-qualification-negative-corrupt/qualification-source.nsp`. Confirm each selected path. Do not select either outer directory or use a recursive action.
6. Shut down the Switch and return the medium to the identified Windows host. Run the read-only attribute inspection before Horizon testing. Both Goldleaf-selected directories must show Archive set, and all their other bits must match the baseline. The Windows-native directory must retain its successful finalizer result. Sentinel masks, contents, and hashes must match their baselines. Safely eject the volume before returning it to the Switch.
7. Launch `/switch/nscb_split_readback.nro`. Expected output:

   ```text
   INTEROP_PASS bytes=4294967296 sha256=49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94 path=/nscb-qualification/qualification-source.nsp
   HORIZON_READBACK=PASS
   ```

   Save the full screen output. Any open, size, read, or digest failure must end with `HORIZON_READBACK=FAIL`.
8. Launch `/switch/nscb_split_readback_negative_corrupt.nro`. It must read `/nscb-qualification-negative-corrupt/qualification-source.nsp` and report the precomputed corrupted-stream digest:

   ```text
   INTEROP_FAIL reason=sha256_mismatch expected=49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94 actual=ee5de9ad6adec54be7a780a60005f9c956b7f6676e83be438f489c42152b9510
   HORIZON_READBACK=FAIL
   ```

   The output must not contain `INTEROP_PASS`. Keep the full screen output.
9. Shut down the Switch and return the medium to Windows. Run the read-only attribute inspection again. Confirm the selected directory and sentinel masks did not change during Horizon reads. Re-run source, destination, segment, and manifest measurements. The main copy must still match the APFS source; the corruption copy must match its recorded altered segment and logical-stream hashes. Confirm the APFS bundle and local receipt remain unchanged.
10. Run the host finalizer on the incomplete copy. It must exit nonzero with `split_finalization.error` and `invalid_split_set`; it must not claim source-backed completeness or consumer interoperability. Keep its output and the incomplete-copy inventory.

   ```powershell
   $nscb = 'C:\path\to\candidate\nscb.exe'
   $output = & $nscb finalize-split-set 'E:\nscb-qualification-negative-incomplete\qualification-source.nsp' --json
   $exitCode = $LASTEXITCODE
   $output
   "exit_code=$exitCode"
   if ($exitCode -eq 0) { throw 'Incomplete control unexpectedly passed finalization.' }
   ```
11. Record the pass or fail result for each check separately. Missing target identities, an unavailable Windows run, a failed transfer, a failed attribute readback, or a failed Horizon readback leaves the corresponding qualification unestablished.

### Read-only archive-attribute inspection after Goldleaf

Run this in PowerShell on the identified Windows host. Save a baseline before any attribute changes, run it after Goldleaf and before Horizon testing, then run it again after Horizon reads. Replace the drive letter if needed. The script calls `GetFileAttributesW` and does not change attributes.

```powershell
if (-not ('Fat32AttributeReader' -as [type])) {
    Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;

public static class Fat32AttributeReader
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetFileAttributesW(string path);
}
'@
}

$paths = @(
    'E:\nscb-qualification\qualification-source.nsp',
    'E:\nscb-qualification-negative-corrupt\qualification-source.nsp',
    'E:\nscb-qualification-windows-native\qualification-source.nsp',
    'E:\nscb-qualification\unrelated',
    'E:\nscb-qualification\unrelated\sentinel.bin',
    'E:\nscb-qualification-negative-corrupt\unrelated',
    'E:\nscb-qualification-negative-corrupt\unrelated\sentinel.bin',
    'E:\nscb-qualification-windows-native\preservation-sentinel.bin',
    'E:\nscb-qualification-windows-native\preservation-sentinel-directory'
)

foreach ($path in $paths) {
    [uint32]$attributes = [Fat32AttributeReader]::GetFileAttributesW($path)
    if ($attributes -eq [uint32]::MaxValue) {
        throw "GetFileAttributesW failed for $path; Win32 error $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
    [pscustomobject]@{
        Path       = $path
        Mask       = ('0x{0:X8}' -f $attributes)
        ArchiveBit = (($attributes -band 0x20) -ne 0)
    }
}
```

Save all three outputs. After Goldleaf, the main and corruption-control inner directories must show `ArchiveBit = True`, with all other bits unchanged from baseline. The Windows-native directory must also show Archive set after its harness run. Each unrelated directory, sentinel file, and sentinel directory must retain its original mask. Sentinel contents, lengths, and SHA-256 values must match their baselines. This inspection establishes attribute state; the Horizon output establishes consumer interoperability.

## Separate Windows native-finalization test

Use a second disposable FAT32 copy. Keep it separate from the Goldleaf copy. Set `$root` to a new directory such as `E:\nscb-qualification-windows-native` and transfer the same manifest and segments with the ordinary-filesystem recipe. The canonical directory will be `$root\qualification-source.nsp`.

Create two sentinels beside the canonical directory and record their hashes and attribute masks:

```powershell
$root = 'E:\nscb-qualification-windows-native'
$target = Join-Path $root 'qualification-source.nsp'
$sentinelFile = Join-Path $root 'preservation-sentinel.bin'
$sentinelDirectory = Join-Path $root 'preservation-sentinel-directory'

[IO.File]::WriteAllBytes($sentinelFile, [Text.Encoding]::UTF8.GetBytes("NSCB attribute sentinel`n"))
New-Item -ItemType Directory -Path $sentinelDirectory
attrib +h +r $sentinelFile
attrib +h $sentinelDirectory
attrib -a +h $target
```

The `attrib` command prepares the selected directory with Archive clear and Hidden set. It does not perform the finalization under test. Use the nscb.exe built from the candidate under test, and record its SHA-256 from the JSON output:

```powershell
.\scripts\qualification\test_split_archive_finalization_windows.ps1 `
  -QualificationRoot $root `
  -NscbExecutable 'C:\path\to\candidate\nscb.exe'
```

The harness checks that the volume is FAT32, then invokes the actual NSCB command `finalize-split-set <canonical-dir> --json` twice. Both exit codes must be zero. The first result must report `archive_attribute=set`; the second must report `archive_attribute=already_set`. After each call, `GetFileAttributesW` independently reads the selected directory. Archive must be set, and every other attribute bit must match the original mask. The sentinel file's length, SHA-256, and attributes and the empty sentinel directory's attributes and contents must remain unchanged.

The harness gives the executable an isolated `NSCB_STATE_DIR` under the temporary directory. It fails if a `split-trust` store or a receipt field appears, and it requires `source_backed_completeness` and `consumer_interoperability` to remain `not_established`. It removes the empty temporary directory after the run. A passing JSON result includes both exit codes and statuses, the executable path and SHA-256, the independent attribute masks, sentinel measurements, and `trust_receipt_store_absent=true`. Save the complete JSON output and the pre-test measurements.

The result must report `first_exit_code=0`, `first_archive_attribute=set`, `second_exit_code=0`, `second_archive_attribute=already_set`, `archive_bit_set=true`, and `other_selected_attributes_preserved=true`. Sentinel file and directory preservation fields must also be `true`.

This test exercises Windows native finalization only. It does not run Goldleaf or Horizon. If the directory was visible before setup, clear the temporary Hidden attribute afterward with `attrib -h $target`; Archive should remain set. Do not run this script on the Goldleaf copy.

## Source references

- Microsoft documents [SetFileAttributesW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileattributesw), [GetFileAttributesW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getfileattributesw), [GetVolumePathNameW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumepathnamew), and [GetVolumeInformationW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getvolumeinformationw).
- The pinned [libnx filesystem header](https://github.com/switchbrew/libnx/blob/20cbcfd90567f7bf84df7725f27e345e2164fa6b/nx/include/switch/services/fs.h) defines the concatenation-directory behavior and the signed file-size and read APIs used by the checker.
- The [official libnx application Makefile template](https://github.com/switchbrew/switch-examples/blob/master/templates/application/Makefile) defines the NRO build targets, source discovery, object dependencies, and `LIBDIRS` conventions adapted by the checker. The pinned [libnx switch rules](https://github.com/switchbrew/libnx/blob/20cbcfd90567f7bf84df7725f27e345e2164fa6b/nx/switch_rules) provide the NRO conversion target.
- devkitPro provides the [devkitPro pacman releases](https://github.com/devkitPro/pacman/releases) and the [official `devkitpro/devkita64` container](https://hub.docker.com/r/devkitpro/devkita64), including a Linux arm64 image.
- The official [libnx package definition](https://github.com/devkitPro/pacman-packages/blob/master/libnx/PKGBUILD) places libnx in the `switch-dev` group and depends on devkitA64. The official [switch-mbedtls package definition](https://github.com/devkitPro/pacman-packages/blob/master/switch/mbedtls/PKGBUILD) declares its `switch-zlib` dependency.
- The pinned [libnx HID header](https://github.com/switchbrew/libnx/blob/20cbcfd90567f7bf84df7725f27e345e2164fa6b/nx/include/switch/services/hid.h) defines the Npad styles, state getters, and button masks used to close the checker.
- Goldleaf's inspected [selected-directory action](https://github.com/XorTroll/Goldleaf/blob/1b94ca0a448abab03219f1cd887fdf481cc7227f/Goldleaf/source/ui/ui_BrowserLayout.cpp#L585-L592) passes one selected path to its [archive-bit setter](https://github.com/XorTroll/Goldleaf/blob/1b94ca0a448abab03219f1cd887fdf481cc7227f/Goldleaf/source/fs/fs_StdExplorer.cpp#L263-L267). This source inspection does not replace the physical test.
- Linux documents [FAT_IOCTL_GET_ATTRIBUTES and FAT_IOCTL_SET_ATTRIBUTES](https://man7.org/linux/man-pages/man2/ioctl_fat.2.html). API availability does not qualify filesystem identification or Horizon interoperability.

## Issue #14 candidate 72fefd4 E1/E2 results

The maintained candidate-bound CLI, history, native artifact, review, and acceptance records are in [`evidence/issue-14/candidate-72fefd4/README.md`](evidence/issue-14/candidate-72fefd4/README.md) and [`acceptance-reconciliation.md`](evidence/issue-14/candidate-72fefd4/acceptance-reconciliation.md). The correction delta adds tests only; it does not change production behavior.

The 72f standard CI run and direct qualification workflow both passed. Windows and Linux arm64 have fresh direct production evidence; the Mac output was produced by a runtime-equivalent earlier revision and rechecked with the 72f exact-inventory verifier. Apex's retained output is historical and no fresh 4 GiB write was attempted because the designated file-backed image had 4,275,908,608 bytes free, below the output requirement. Therefore the four-target current-production gate remains **UNVERIFIED**.

Human CLI, JSONL, and process-restart history tests passed on the disposable Mac FAT32 image. The records distinguish those results from the direct native identification, alias, cooperating-writer, interruption, synchronization-trace, external-consumer, physical-device, and power-loss cases that remain open. Issue #47's physical-device and external-consumer obligations are unchanged.

The pinned post-correction all-target coverage run passed for the 72fefd4 production base plus its test-only working diff: 1,515 passed, 0 failed, and 6 ignored tests across 34 targets. Function coverage was 83.73%, line coverage 89.48%, and region coverage 88.60%. The retained report hashes and explicit Mac fixture invocation are recorded in `evidence/issue-14/candidate-72fefd4/coverage/summary.md` and `evidence/issue-14/candidate-72fefd4/native/macos/archive-status-ignored-tests-invocation.md`.

The Mac human and JSONL tests exercised `external_finalization_required`. Although `attribute_read_failed` is covered in result serialization, direct failure handling, and the human-label helper, its end-to-end propagation through human, JSON, JSONL, and restarted history remains UNVERIFIED. Required file and directory sync calls and injected-failure behavior are recorded in `evidence/issue-14/candidate-72fefd4/repository-validation/required-sync-evidence.md`; that evidence makes no power-loss durability claim.

Apex is reachable and the authorized fixture still identifies as `/dev/loop28` vfat, mounted read/write by UID 1000. It has 4,275,908,608 bytes free, below the 4,294,967,822 logical bytes required for a fresh 4 GiB result. No output or retained evidence was deleted to make room. Fresh Apex production and the four-target gate remain UNVERIFIED.
