[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Candidate,
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$InnerDirectory,
    [Parameter(Mandatory = $true)][string]$Manifest,
    [Parameter(Mandatory = $true)][string]$Report
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-Sha256([string]$Path) {
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

$manifestObject = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
$expectedNames = @('00', '01')
$actualNames = @(Get-ChildItem -LiteralPath $InnerDirectory -Force | ForEach-Object { $_.Name } | Sort-Object)
if (($actualNames -join ',') -cne ($expectedNames -join ',')) {
    throw "Unexpected canonical member set: $($actualNames -join ',')"
}

$sourceLength = (Get-Item -LiteralPath $Source).Length
$sourceHash = Get-Sha256 $Source
$logicalHasher = [System.Security.Cryptography.IncrementalHash]::CreateHash(
    [System.Security.Cryptography.HashAlgorithmName]::SHA256
)
$buffer = New-Object byte[] (8 * 1024 * 1024)
$logicalLength = [long]0
$parts = @()

try {
    foreach ($member in $manifestObject.segments) {
        $memberName = [string]$member.name
        $memberPath = Join-Path $InnerDirectory $memberName
        if ($memberName -notin $expectedNames) {
            throw "Unexpected manifest member: $memberName"
        }

        $memberLength = (Get-Item -LiteralPath $memberPath).Length
        $memberHash = Get-Sha256 $memberPath
        $stream = [System.IO.File]::OpenRead($memberPath)
        try {
            while (($count = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $logicalHasher.AppendData($buffer, 0, $count)
                $logicalLength += $count
            }
        }
        finally {
            $stream.Dispose()
        }

        $parts += [pscustomobject]@{
            name = $memberName
            length = $memberLength
            manifest_length = [long]$member.size_bytes
            sha256 = $memberHash
            manifest_sha256 = ([string]$member.sha256).ToLowerInvariant()
            matches_manifest = ($memberLength -eq [long]$member.size_bytes -and
                $memberHash -ceq ([string]$member.sha256).ToLowerInvariant())
        }
    }

    $logicalHash = [System.BitConverter]::ToString($logicalHasher.GetHashAndReset()).Replace('-', '').ToLowerInvariant()
}
finally {
    $logicalHasher.Dispose()
}

$manifestHash = Get-Sha256 $Manifest
$sourceMatchesManifest = ([long]$manifestObject.source.size_bytes -eq $sourceLength -and
    ([string]$manifestObject.source.sha256).ToLowerInvariant() -ceq $sourceHash)
$streamMatchesSource = ($logicalLength -eq $sourceLength -and $logicalHash -ceq $sourceHash)
$partsMatchManifest = @($parts | Where-Object { -not $_.matches_manifest }).Count -eq 0
$matches = $sourceMatchesManifest -and $streamMatchesSource -and $partsMatchManifest

$result = [pscustomobject]@{
    candidate = $Candidate
    source_length = $sourceLength
    source_sha256 = $sourceHash
    reconstructed_length = $logicalLength
    reconstructed_sha256 = $logicalHash
    reconstructed_matches_source = $streamMatchesSource
    segments_match_manifest = $partsMatchManifest
    manifest_matches_source = $sourceMatchesManifest
    manifest_length = (Get-Item -LiteralPath $Manifest).Length
    manifest_sha256 = $manifestHash
    segments = $parts
    method = 'Independent ordered stream readback with PowerShell and .NET IncrementalHash'
    matches = $matches
}

$reportParent = Split-Path -Parent $Report
if ($reportParent) {
    New-Item -ItemType Directory -Path $reportParent -Force | Out-Null
}
$json = $result | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText($Report, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
Write-Output "candidate=$Candidate match=$matches"
if (-not $matches) {
    return 1
}
return 0
