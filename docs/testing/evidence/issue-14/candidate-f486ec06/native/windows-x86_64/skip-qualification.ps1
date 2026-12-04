[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$candidate = 'f486ec06e1380d7ff135932ff05f788aac0ccf18'
$root = Join-Path $env:USERPROFILE 'issue14-f486ec06'
$testRoot = Join-Path $root 'skip'
$executable = Join-Path $root 'nscb.exe'
$source = Join-Path $testRoot 'source.nsp'
$seedBundle = 'G:\NSCB-D14-f486ec06-skip-seed.bundle'
$destinationParent = 'G:\NSCB-D14-f486ec06-skip-parent'
$destinationBundle = Join-Path $destinationParent 'output.bundle'

function Write-JsonFile([string]$Path, [object]$Value, [int]$Depth = 8) {
    $json = $Value | ConvertTo-Json -Depth $Depth
    [System.IO.File]::WriteAllText($Path, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}

function Get-TreeSnapshot([string]$Path) {
    @(
        Get-ChildItem -LiteralPath $Path -Force -Recurse | Sort-Object FullName | ForEach-Object {
            $relativePath = $_.FullName.Substring($Path.Length).TrimStart('\')
            if ($_.PSIsContainer) {
                [pscustomobject]@{
                    path = $relativePath
                    kind = 'directory'
                    length = $null
                    sha256 = $null
                    attributes = $_.Attributes.ToString()
                    last_write_utc = $_.LastWriteTimeUtc.ToString('o')
                }
            } else {
                [pscustomobject]@{
                    path = $relativePath
                    kind = 'file'
                    length = $_.Length
                    sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                    attributes = $_.Attributes.ToString()
                    last_write_utc = $_.LastWriteTimeUtc.ToString('o')
                }
            }
        }
    )
}

function Get-ReceiptSnapshot([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return @() }
    @(
        Get-ChildItem -LiteralPath $Path -File -Force -Recurse | Sort-Object FullName | ForEach-Object {
            [pscustomobject]@{
                path = $_.FullName.Substring($Path.Length).TrimStart('\')
                length = $_.Length
                sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            }
        }
    )
}

function Get-JournalSnapshot {
    @(
        Get-ChildItem -LiteralPath 'G:\' -Filter '.nscb-split-direct-*.journal' -File -Force |
            Sort-Object Name | ForEach-Object {
                [pscustomobject]@{
                    name = $_.Name
                    length = $_.Length
                    sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                }
            }
    )
}

function Get-SnapshotJson([object[]]$Value) {
    ConvertTo-Json -InputObject @($Value) -Depth 8 -Compress
}

function Get-BytesSha256([byte[]]$Bytes) {
    $hasher = [Security.Cryptography.SHA256]::Create()
    try {
        ([BitConverter]::ToString($hasher.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $hasher.Dispose()
    }
}

function Invoke-Nscb([string[]]$Arguments, [string]$Stdout, [string]$Stderr) {
    $process = Start-Process -FilePath $executable -ArgumentList $Arguments -Wait -PassThru -NoNewWindow `
        -RedirectStandardOutput $Stdout -RedirectStandardError $Stderr
    [int]$process.ExitCode
}

if (Test-Path -LiteralPath $testRoot) { throw 'The candidate skip test root already exists.' }
if (Test-Path -LiteralPath $seedBundle) { throw 'The candidate skip seed bundle path already exists.' }
if (Test-Path -LiteralPath $destinationParent) { throw 'The candidate skip destination parent already exists.' }

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$drive = [System.IO.DriveInfo]::new('G:\')
$volumeInfo = (& cmd.exe /c 'vol G:') -join "`n"
if ($isAdministrator) { throw 'The qualification account unexpectedly has administrator privileges.' }
if ($drive.DriveFormat -cne 'FAT32' -or $drive.VolumeLabel -cne 'NSCB') { throw 'G: does not match the designated FAT32 fixture.' }
if ($volumeInfo -notmatch '1ED8-A8D8') { throw 'G: volume serial does not match the designated fixture.' }
if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) { throw 'The candidate executable is missing.' }
if ((Get-FileHash -LiteralPath $executable -Algorithm SHA256).Hash.ToLowerInvariant() -cne '04eb15e6c6119257dcb90cfd97ebb3e2fa999c365c58ed3f8bbea77dd201b174') {
    throw 'The executable digest does not match the candidate artifact.'
}

$stateRoot = Join-Path $root 'state'
$trustRoot = Join-Path $stateRoot 'NSCB\split-trust'
$env:LOCALAPPDATA = $stateRoot
$env:APPDATA = Join-Path $root 'roamingappdata'
New-Item -ItemType Directory -Path $testRoot | Out-Null
$sourceBytes = [System.Text.Encoding]::UTF8.GetBytes('Issue 14 candidate-bound transferred bundle Skip qualification.')
[System.IO.File]::WriteAllBytes($source, $sourceBytes)

$preflight = [pscustomobject]@{
    candidate = $candidate
    user = (& whoami.exe).Trim()
    is_administrator = $isAdministrator
    os_architecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    destination_format = $drive.DriveFormat
    destination_label = $drive.VolumeLabel
    destination_serial = $volumeInfo
    free_bytes = $drive.AvailableFreeSpace
    binary_sha256 = (Get-FileHash -LiteralPath $executable -Algorithm SHA256).Hash.ToLowerInvariant()
    source_length = $sourceBytes.Length
    source_sha256 = Get-BytesSha256 $sourceBytes
}

$seedStdout = Join-Path $testRoot 'seed-split-result.json'
$seedStderr = Join-Path $testRoot 'seed-split-stderr.txt'
$seedExit = Invoke-Nscb @('split', $source, $seedBundle, '--json') $seedStdout $seedStderr
if ($seedExit -ne 0) { throw "Seed production split failed with exit $seedExit." }
$seedResult = Get-Content -LiteralPath $seedStdout -Raw | ConvertFrom-Json
if ($seedResult.result.outcome -cne 'split_created' -or $seedResult.result.split_publication_state -cne 'source_backed_qualified') {
    throw 'Seed production split did not report source-backed qualification.'
}

$seedInner = Join-Path $seedBundle 'source.nsp'
$seedManifest = Join-Path $seedBundle 'source.nsp.nscb-split.json'
$manifestHash = (Get-FileHash -LiteralPath $seedManifest -Algorithm SHA256).Hash.ToLowerInvariant()
$receipt = Join-Path $trustRoot "receipts\$manifestHash.json"
if (-not (Test-Path -LiteralPath $receipt -PathType Leaf)) { throw 'The seed split receipt is missing.' }
$receiptBefore = (Get-FileHash -LiteralPath $receipt -Algorithm SHA256).Hash.ToLowerInvariant()

New-Item -ItemType Directory -Path $destinationParent | Out-Null
New-Item -ItemType Directory -Path $destinationBundle | Out-Null
Get-ChildItem -LiteralPath $seedBundle -Force | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $destinationBundle -Recurse -Force
}

$resolveStdout = Join-Path $testRoot 'transferred-resolve-result.json'
$resolveStderr = Join-Path $testRoot 'transferred-resolve-stderr.txt'
$resolveExit = Invoke-Nscb @('resolve', '--json', $destinationBundle) $resolveStdout $resolveStderr
if ($resolveExit -ne 0) { throw "Transferred bundle resolver failed with exit $resolveExit." }
$transferredResolve = Get-Content -LiteralPath $resolveStdout -Raw | ConvertFrom-Json
if ($transferredResolve.result.inputs[0].qualification.kind -cne 'local_split_receipt') {
    throw 'Transferred bundle was not recognized as source-backed qualified.'
}

$namespaceLockPath = Join-Path $destinationParent '.nscb-split-locks'
$namespaceSnapshotBefore = @(Get-TreeSnapshot $destinationParent)
$receiptSnapshotBefore = @(Get-ReceiptSnapshot $trustRoot)
$journalSnapshotBefore = @(Get-JournalSnapshot)
$skipStdout = Join-Path $testRoot 'skip-result.json'
$skipStderr = Join-Path $testRoot 'skip-stderr.txt'
$skipExit = Invoke-Nscb @('split', $source, $destinationBundle, '--skip', '--json') $skipStdout $skipStderr
$skipResult = Get-Content -LiteralPath $skipStdout -Raw | ConvertFrom-Json
$namespaceSnapshotAfter = @(Get-TreeSnapshot $destinationParent)
$receiptSnapshotAfter = @(Get-ReceiptSnapshot $trustRoot)
$journalSnapshotAfter = @(Get-JournalSnapshot)

$namespaceUnchanged = (Get-SnapshotJson $namespaceSnapshotBefore) -ceq (Get-SnapshotJson $namespaceSnapshotAfter)
$receiptsUnchanged = (Get-SnapshotJson $receiptSnapshotBefore) -ceq (Get-SnapshotJson $receiptSnapshotAfter)
$journalsUnchanged = (Get-SnapshotJson $journalSnapshotBefore) -ceq (Get-SnapshotJson $journalSnapshotAfter)
$lockNamespaceAbsent = -not (Test-Path -LiteralPath $namespaceLockPath)
$report = [pscustomobject]@{
    observed_at = [DateTime]::UtcNow.ToString('o')
    preflight = $preflight
    seed_split_exit = $seedExit
    seed_outcome = $seedResult.result.outcome
    seed_publication_state = $seedResult.result.split_publication_state
    transferred_resolve_exit = $resolveExit
    transferred_qualification = $transferredResolve.result.inputs[0].qualification.kind
    manifest_sha256 = $manifestHash
    active_receipt_sha256_before = $receiptBefore
    skip_exit = $skipExit
    skip_outcome = $skipResult.result.outcome
    skip_publication_state = $skipResult.result.split_publication_state
    destination_namespace_before = $namespaceSnapshotBefore
    destination_namespace_after = $namespaceSnapshotAfter
    destination_namespace_unchanged = $namespaceUnchanged
    destination_lock_namespace_absent = $lockNamespaceAbsent
    active_receipts_unchanged = $receiptsUnchanged
    direct_journals_unchanged = $journalsUnchanged
    direct_journals_before = $journalSnapshotBefore
    direct_journals_after = $journalSnapshotAfter
}
Write-JsonFile (Join-Path $testRoot 'skip-qualification-result.json') $report

if ($skipExit -ne 0 -or $skipResult.result.outcome -cne 'skipped') { throw 'Skip did not complete successfully.' }
if (-not $namespaceUnchanged -or -not $lockNamespaceAbsent -or -not $receiptsUnchanged -or -not $journalsUnchanged) {
    throw 'Skip changed the destination namespace, active receipt, or journal inventory.'
}
