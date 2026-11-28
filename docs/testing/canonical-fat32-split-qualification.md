# Canonical FAT32 Split qualification

## Purpose and evidence boundaries

This procedure keeps four claims separate: manifest consistency, source-backed completeness, archive-attribute finalization, and Horizon consumption. A successful host-side manifest check does not establish source completeness, attribute state, or device compatibility. Record the evidence for each claim independently.

## Implemented behavior and limits

The producer writes through the local APFS publication path. Production-sized members and canonical names make the layout suitable for ordinary FAT32 transfer; they do not mean the producer writes directly to FAT32. Publication does not set a FAT32 archive attribute.

The finalizer checks the selected inner directory, its manifest, and member inventory. On macOS it reports that archive-attribute finalization is external. The finalizer does not issue or replace a local trust receipt, and does not establish source-backed completeness or Horizon compatibility. A missing archive bit does not invalidate a separately verified byte stream.

Do not format or erase a qualification medium, write raw volume data, automatically unmount or remount it, modify unrelated entries, or publish the source directly to FAT32. Use ordinary filesystem operations and disposable copies. Before physical work, obtain authorization for the identified medium, Windows host, and Switch. Stop if an attached device does not match the recorded identity.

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

The copy recipe below transfers only the manifest and the two named segment files. It creates the canonical directory with no Finder metadata, AppleDouble files, or other unexpected members. It refuses an unexpected source entry and refuses to overwrite an existing destination.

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

## Physical FAT32 and Horizon procedure

Before any physical step, ask the owner to identify the disposable FAT32 medium (model, capacity, volume label, and volume serial), Windows host (computer name, edition, version, and build), and Switch (model and firmware), and provide the Goldleaf release or commit. Record the selected drive or mount path with those identities. Stop if a connected device does not match. Do not format media, write raw sectors, automatically unmount or remount storage, modify unrelated data, or publish directly to FAT32.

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
