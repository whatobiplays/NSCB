# Checks the PowerShell verifier against small bundles with valid and invalid inventories.
[CmdletBinding()]
param(
    [string]$FixtureParent = $env:RUNNER_TEMP,
    [string]$VerifierPath = '',
    [string]$SummaryPath = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ([string]::IsNullOrWhiteSpace($FixtureParent) -or
    -not (Test-Path -LiteralPath $FixtureParent -PathType Container)) {
    throw 'Fixture parent must be an existing directory'
}

if ([string]::IsNullOrWhiteSpace($VerifierPath)) {
    $VerifierPath = Join-Path $PSScriptRoot 'split_bundle_readback.ps1'
}
if (-not (Test-Path -LiteralPath $VerifierPath -PathType Leaf)) {
    throw 'Verifier path must name an existing script'
}

if (-not ('NscbReadbackTestDirectory' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class NscbReadbackTestDirectory
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateDirectoryW")]
    public static extern bool CreateDirectory(string path, IntPtr securityAttributes);
}
'@ | Out-Null
}

$verifier = $VerifierPath
$powerShell = (Get-Process -Id $PID).Path
$testRoot = Join-Path $FixtureParent ('nscb-readback-selftest-' + [guid]::NewGuid().ToString('N'))
$rootReserved = [NscbReadbackTestDirectory]::CreateDirectory($testRoot, [IntPtr]::Zero)
if (-not $rootReserved) {
    $errorCode = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    throw "Could not exclusively reserve the synthetic test directory (Win32 $errorCode)"
}
$bundle = Join-Path $testRoot 'output.bundle'
$inner = Join-Path $bundle 'game.nsp'
$manifestPath = Join-Path $bundle 'game.nsp.nscb-split.json'
$sourcePath = Join-Path $testRoot 'source.nsp'
$sourceAlias = Join-Path $testRoot 'source-alias'

function Get-Sha256Hex([byte[]]$Bytes) {
    $hasher = [System.Security.Cryptography.SHA256]::Create()
    try {
        [System.BitConverter]::ToString($hasher.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $hasher.Dispose()
    }
}

function Invoke-Readback([string]$CaseName, [string]$InputSource) {
    $report = Join-Path $testRoot "$CaseName.json"
    $quotedVerifier = "'" + $verifier.Replace("'", "''") + "'"
    $quotedSource = "'" + $InputSource.Replace("'", "''") + "'"
    $quotedBundle = "'" + $bundle.Replace("'", "''") + "'"
    $quotedInner = "'" + $inner.Replace("'", "''") + "'"
    $quotedManifest = "'" + $manifestPath.Replace("'", "''") + "'"
    $quotedReport = "'" + $report.Replace("'", "''") + "'"
    $invocation = @"
`$verifierBlock = [scriptblock]::Create([System.IO.File]::ReadAllText($quotedVerifier))
& `$verifierBlock -Candidate 'synthetic' -Source $quotedSource -BundleDirectory $quotedBundle -InnerDirectory $quotedInner -Manifest $quotedManifest -Report $quotedReport
"@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($invocation))
    $savedErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $output = & $powerShell -NoLogo -NoProfile -EncodedCommand $encoded 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $savedErrorActionPreference
    }
    [pscustomobject]@{
        ExitCode = $exitCode
        Output = (@($output) -join [Environment]::NewLine)
        Report = $report
    }
}

function Assert-Rejected(
    [string]$CaseName,
    [string]$InputSource,
    [string]$ExpectedMessage
) {
    $result = Invoke-Readback $CaseName $InputSource
    if ($result.ExitCode -eq 0) {
        throw "$CaseName was accepted"
    }
    if ($result.Output -notmatch [regex]::Escape($ExpectedMessage)) {
        throw "$CaseName failed without the expected verifier message: $($result.Output)"
    }
    return $result
}

try {
    $ownerMarker = Join-Path $testRoot '.owner-marker'
    [System.IO.File]::WriteAllText($ownerMarker, [guid]::NewGuid().ToString('N'))
    $repeatedReservation = [NscbReadbackTestDirectory]::CreateDirectory($testRoot, [IntPtr]::Zero)
    $repeatedReservationError = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($repeatedReservation -or $repeatedReservationError -ne 183 -or
        -not (Test-Path -LiteralPath $ownerMarker -PathType Leaf)) {
        throw 'An existing synthetic test directory was not preserved by exclusive reservation'
    }

    New-Item -ItemType Directory -Path $bundle -Force | Out-Null
    New-Item -ItemType Directory -Path $inner -Force | Out-Null
    [byte[]]$firstSegment = 0..31
    [byte[]]$secondSegment = 32..63
    [byte[]]$sourceBytes = $firstSegment + $secondSegment
    [System.IO.File]::WriteAllBytes($sourcePath, $sourceBytes)
    [System.IO.File]::WriteAllBytes((Join-Path $inner '00'), $firstSegment)
    [System.IO.File]::WriteAllBytes((Join-Path $inner '01'), $secondSegment)

    $segments = @(
        [ordered]@{ name = '00'; size_bytes = $firstSegment.Length; sha256 = (Get-Sha256Hex $firstSegment) },
        [ordered]@{ name = '01'; size_bytes = $secondSegment.Length; sha256 = (Get-Sha256Hex $secondSegment) }
    )
    $manifest = [ordered]@{
        source = [ordered]@{ size_bytes = $sourceBytes.Length; sha256 = (Get-Sha256Hex $sourceBytes) }
        segments = $segments
    }
    [System.IO.File]::WriteAllText(
        $manifestPath,
        ($manifest | ConvertTo-Json -Depth 5),
        [System.Text.UTF8Encoding]::new($false)
    )
    $fixtureOuterEntries = @(Get-ChildItem -LiteralPath $bundle -Force | ForEach-Object { $_.Name })
    if ($fixtureOuterEntries.Count -ne 2) {
        throw "Synthetic fixture has $($fixtureOuterEntries.Count) outer entries"
    }

    $valid = Invoke-Readback 'valid' $sourcePath
    if ($valid.ExitCode -ne 0) {
        throw "valid inventory failed: $($valid.Output)"
    }
    $validReport = Get-Content -LiteralPath $valid.Report -Raw | ConvertFrom-Json
    if (-not $validReport.matches -or
        -not $validReport.inventories_match -or
        $validReport.outer_entries.Count -ne 2 -or
        $validReport.split_entries.Count -ne 2) {
        throw 'valid inventory report did not confirm the exact bundle layout'
    }

    [System.IO.File]::WriteAllBytes((Join-Path $bundle 'unexpected'), [byte[]]@(1))
    $extraOuter = Assert-Rejected 'extra-outer-entry' $sourcePath 'Outer bundle entries mismatch'
    Remove-Item -LiteralPath (Join-Path $bundle 'unexpected') -Force

    Remove-Item -LiteralPath (Join-Path $inner '01') -Force
    $missingInner = Assert-Rejected 'missing-inner-entry' $sourcePath 'Split directory entries mismatch'
    [System.IO.File]::WriteAllBytes((Join-Path $inner '01'), $secondSegment)

    [System.IO.File]::WriteAllBytes((Join-Path $inner '.unexpected'), [byte[]]@(2))
    $extraInner = Assert-Rejected 'extra-inner-entry' $sourcePath 'Split directory entries mismatch'
    Remove-Item -LiteralPath (Join-Path $inner '.unexpected') -Force

    New-Item -ItemType Junction -Path $sourceAlias -Target $testRoot | Out-Null
    $sourceReparse = Assert-Rejected 'source-reparse-ancestor' (Join-Path $sourceAlias 'source.nsp') 'Source path must not traverse a reparse point'
    [System.IO.Directory]::Delete($sourceAlias)

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $verifierHash = (Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash.ToLowerInvariant()
    $summary = [ordered]@{
        observed_at = [DateTime]::UtcNow.ToString('o')
        account = $identity.Name
        is_administrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        verifier_sha256 = $verifierHash
        fixture_root = $testRoot
        paths = [ordered]@{
            source = $sourcePath
            bundle_directory = $bundle
            inner_directory = $inner
            manifest = $manifestPath
        }
        valid_report = $validReport
        exclusive_reservation_collision_preserved = $true
        cases = @(
            [ordered]@{ name = 'valid-exact-inventory'; result = 'PASS'; exit_code = $valid.ExitCode; output = $valid.Output },
            [ordered]@{ name = 'extra-outer-entry'; result = 'PASS'; exit_code = $extraOuter.ExitCode; output = $extraOuter.Output },
            [ordered]@{ name = 'missing-inner-entry'; result = 'PASS'; exit_code = $missingInner.ExitCode; output = $missingInner.Output },
            [ordered]@{ name = 'extra-inner-entry'; result = 'PASS'; exit_code = $extraInner.ExitCode; output = $extraInner.Output },
            [ordered]@{ name = 'source-reparse-ancestor'; result = 'PASS'; exit_code = $sourceReparse.ExitCode; output = $sourceReparse.Output }
        )
    }
    if ([string]::IsNullOrWhiteSpace($SummaryPath)) {
        $SummaryPath = Join-Path $testRoot 'powershell-selftest-summary.json'
    }
    $summaryBytes = [System.Text.UTF8Encoding]::new($false).GetBytes(
        (($summary | ConvertTo-Json -Depth 8) + [Environment]::NewLine)
    )
    $summaryStream = [System.IO.File]::Open(
        $SummaryPath,
        [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None
    )
    try {
        $summaryStream.Write($summaryBytes, 0, $summaryBytes.Length)
    }
    finally {
        $summaryStream.Dispose()
    }
    Write-Output "powershell_readback_cases_passed=5 valid_exit=$($valid.ExitCode) source_reparse_exit=$($sourceReparse.ExitCode) exclusive_reservation_collision_preserved=True fixture=$testRoot"
    # Expected verifier failures set this variable; clear it only after every assertion passes.
    $global:LASTEXITCODE = 0
}
catch {
    Write-Error "Synthetic readback fixture retained for inspection at $testRoot"
    throw
}
