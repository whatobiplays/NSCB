[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$candidate = 'f486ec06e1380d7ff135932ff05f788aac0ccf18'
$root = Join-Path $env:USERPROFILE 'issue14-f486ec06-rerun-61598569c6587357'
$source = Join-Path $env:USERPROFILE 'issue14-f2e4b34\qualification-source.nsp'
$executable = Join-Path $env:USERPROFILE 'issue14-f486ec06\nscb.exe'
$bundle = 'G:\NSCB-D14-f486ec06.bundle'
$inner = Join-Path $bundle 'qualification-source.nsp'
$manifest = Join-Path $bundle 'qualification-source.nsp.nscb-split.json'
$readbackScript = Join-Path $env:USERPROFILE 'issue14-f486ec06\independent-logical-stream-readback.ps1'

New-Item -ItemType Directory -Path $root -Force | Out-Null
$stateRoot = Join-Path $root 'state'
$env:LOCALAPPDATA = $stateRoot
$env:APPDATA = Join-Path $root 'roamingappdata'

function Write-JsonFile([string]$Path, [object]$Value, [int]$Depth = 6) {
    $json = $Value | ConvertTo-Json -Depth $Depth
    [System.IO.File]::WriteAllText($Path, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$sourceDrive = [System.IO.DriveInfo]::new('C:\')
$destinationDrive = [System.IO.DriveInfo]::new('G:\')
$requiredFreeBytes = [long]5 * 1024 * 1024 * 1024
$preflight = [pscustomobject]@{
    observed_at = [DateTime]::UtcNow.ToString('o')
    candidate = $candidate
    user = (& whoami.exe).Trim()
    is_administrator = $isAdministrator
    os_architecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    source_volume = [pscustomobject]@{
        name = $sourceDrive.Name
        format = $sourceDrive.DriveFormat
        free_bytes = $sourceDrive.AvailableFreeSpace
    }
    destination_volume = [pscustomobject]@{
        name = $destinationDrive.Name
        format = $destinationDrive.DriveFormat
        label = $destinationDrive.VolumeLabel
        total_bytes = $destinationDrive.TotalSize
        free_bytes = $destinationDrive.AvailableFreeSpace
        required_free_bytes = $requiredFreeBytes
    }
    volume_serial = (& cmd.exe /c 'vol G:') -join "`n"
    binary_sha256 = if (Test-Path -LiteralPath $executable) {
        (Get-FileHash -LiteralPath $executable -Algorithm SHA256).Hash.ToLowerInvariant()
    } else { $null }
    source_sha256 = if (Test-Path -LiteralPath $source) {
        (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
    } else { $null }
}
Write-JsonFile (Join-Path $root 'preflight.json') $preflight 5

if ($isAdministrator) { throw 'Qualification account unexpectedly has administrator privileges.' }
if ($destinationDrive.DriveFormat -cne 'FAT32') { throw 'G: is not FAT32.' }
if ($destinationDrive.VolumeLabel -cne 'NSCB') { throw 'G: volume label does not match the disposable fixture.' }
if ($destinationDrive.AvailableFreeSpace -lt $requiredFreeBytes) { throw 'G: has less than 5 GiB free.' }
if ($preflight.volume_serial -notmatch '1ED8-A8D8') { throw 'G: volume serial does not match the disposable fixture.' }
if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) { throw 'Qualification executable is missing.' }
if ($preflight.binary_sha256 -cne '04eb15e6c6119257dcb90cfd97ebb3e2fa999c365c58ed3f8bbea77dd201b174') {
    throw 'Qualification executable digest does not match the candidate artifact.'
}
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw 'Source fixture is missing.' }
if ((Get-Item -LiteralPath $source).Length -ne 4294967296) { throw 'Source fixture length is incorrect.' }
if ($preflight.source_sha256 -cne '49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94') {
    throw 'Source fixture digest is incorrect.'
}
if (Test-Path -LiteralPath $bundle) { throw 'The selected outer bundle path already exists.' }

function Invoke-Nscb([string[]]$Arguments, [string]$Stdout, [string]$Stderr) {
    $process = Start-Process -FilePath $executable -ArgumentList $Arguments -Wait -PassThru -NoNewWindow `
        -RedirectStandardOutput $Stdout -RedirectStandardError $Stderr
    $process.ExitCode
}

$splitExit = Invoke-Nscb @('split', $source, $bundle, '--json') `
    (Join-Path $root 'split-result.json') (Join-Path $root 'split-stderr.txt')
$splitExit | Set-Content -LiteralPath (Join-Path $root 'split-exit-status.txt') -Encoding ASCII

$resolveExit = $null
$readbackExit = $null
if ($splitExit -eq 0) {
    $resolveExit = Invoke-Nscb @('resolve', '--json', $bundle) `
        (Join-Path $root 'resolve-result.json') (Join-Path $root 'resolve-stderr.txt')
    $resolveExit | Set-Content -LiteralPath (Join-Path $root 'resolve-exit-status.txt') -Encoding ASCII

    $readbackHost = (Get-Command powershell.exe -CommandType Application).Source
    $readbackArguments = @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', $readbackScript,
        '-Candidate', $candidate,
        '-Source', $source,
        '-InnerDirectory', $inner,
        '-Manifest', $manifest,
        '-Report', (Join-Path $root 'independent-readback.json')
    )
    $readbackOutput = @(& $readbackHost @readbackArguments 2> (Join-Path $root 'readback-stderr.txt'))
    $readbackExit = $LASTEXITCODE
    $readbackOutput | Set-Content -LiteralPath (Join-Path $root 'readback-summary.txt') -Encoding UTF8
    $readbackExit | Set-Content -LiteralPath (Join-Path $root 'readback-exit-status.txt') -Encoding ASCII
}

if (Test-Path -LiteralPath $bundle) {
    $inventory = @(Get-ChildItem -LiteralPath $bundle -Force -Recurse |
        Select-Object FullName, Length, Attributes, LastWriteTimeUtc)
    Write-JsonFile (Join-Path $root 'output-inventory.json') $inventory 4
} else {
    'destination absent' | Set-Content -LiteralPath (Join-Path $root 'output-inventory.json') -Encoding UTF8
}

$postflightDrive = [System.IO.DriveInfo]::new('G:\')
[pscustomobject]@{
    observed_at = [DateTime]::UtcNow.ToString('o')
    volume = [pscustomobject]@{
        name = $postflightDrive.Name
        format = $postflightDrive.DriveFormat
        label = $postflightDrive.VolumeLabel
        total_bytes = $postflightDrive.TotalSize
        free_bytes = $postflightDrive.AvailableFreeSpace
    }
    volume_serial = (& cmd.exe /c 'vol G:') -join "`n"
} | ForEach-Object { Write-JsonFile (Join-Path $root 'postflight.json') $_ 4 }

if ($splitExit -ne 0) { exit $splitExit }
if ($resolveExit -ne 0) { exit $resolveExit }
exit $readbackExit
