$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP 'nscb-issue14-60d4dbc'
$evidence = Join-Path $root 'evidence'
$source = Join-Path $root 'qualification-source.nsp'
$exe = Join-Path $root 'nscb.exe'
$bundle = 'G:\nscb-issue14-60d4dbc-obigaming.bundle'
$sourceHashExpected = '49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94'
$exeHashExpected = '87004198255c9c3fed56d2c45719a08ab76bc3a65ede7440a4e07a3f8f9e8a35'

if (-not (Test-Path $source -PathType Leaf)) { throw 'Qualification source is missing.' }
if (-not (Test-Path $exe -PathType Leaf)) { throw 'Candidate executable is missing.' }
if ((Get-Item $source).Length -ne 4294967296) { throw 'Qualification source size mismatch.' }
$sourceHash = (Get-FileHash $source -Algorithm SHA256).Hash.ToLowerInvariant()
if ($sourceHash -ne $sourceHashExpected) { throw 'Qualification source digest mismatch.' }
$exeHash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()
if ($exeHash -ne $exeHashExpected) { throw 'Candidate executable digest mismatch.' }
$adminMember = [bool]((whoami /groups) -match 'S-1-5-32-544')
if ($adminMember) { throw 'Qualification account is a member of Administrators.' }
$drivePath = ([string][char]71) + [char]58 + [char]92
$drive = [IO.DriveInfo]::new($drivePath)
if ($drive.DriveFormat -ne 'FAT32') { throw 'G: is not FAT32.' }
if ($drive.AvailableFreeSpace -lt 5368709120) { throw 'G: has less than 5 GiB available.' }
if (Test-Path $bundle) { throw 'The selected output bundle already exists.' }
if (-not (Test-Path $evidence -PathType Container)) { New-Item -ItemType Directory -Path $evidence -ErrorAction Stop | Out-Null }

$preflight = @(
    'candidate_commit=60d4dbcb1e0e86990c1136f18ce0324da76f29c1'
    'candidate_tree=7145b3b2d3a07a1845a1b5dc21523a05f82bc975'
    "binary_sha256=$exeHash"
    "source_sha256=$sourceHash"
    'source_bytes=4294967296'
    "ordinary_user=$(whoami)"
    "admin_member=$adminMember"
    "filesystem=$($drive.DriveFormat)"
    "volume_serial=$((cmd /c vol G:) -join ' ')"
    "volume_total_bytes=$($drive.TotalSize)"
    "volume_free_bytes=$($drive.AvailableFreeSpace)"
    "bundle=$bundle"
    'outer_absent_before_split=true'
) -join [Environment]::NewLine
[IO.File]::WriteAllText((Join-Path $evidence 'preflight.txt'), $preflight + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))

$homeDir = Join-Path $root 'home'
$configDir = Join-Path $root 'config'
$stateDir = Join-Path $root 'state'
New-Item -ItemType Directory -Path $homeDir,$configDir,$stateDir -ErrorAction Stop | Out-Null
$env:HOME = $homeDir
$env:USERPROFILE = $homeDir
$env:APPDATA = $configDir
$env:LOCALAPPDATA = $stateDir
$env:XDG_CONFIG_HOME = $configDir
$env:XDG_STATE_HOME = $stateDir

$version = & $exe --version 2>&1
[IO.File]::WriteAllText((Join-Path $evidence 'binary-version.txt'), (($version | Out-String).Trim() + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
$stderrPath = Join-Path $evidence 'split-stderr.txt'
$result = & $exe split $source $bundle --json 2> $stderrPath
$splitExit = $LASTEXITCODE
[IO.File]::WriteAllText((Join-Path $evidence 'split-result.json'), (($result | Out-String).Trim() + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
if ($splitExit -ne 0) { throw "Split exited with status $splitExit." }
