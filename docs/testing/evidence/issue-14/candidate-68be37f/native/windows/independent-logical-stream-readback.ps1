param(
    [Parameter(Mandatory = $true)][string]$Candidate,
    [Parameter(Mandatory = $true)][string]$SourcePath,
    [Parameter(Mandatory = $true)][string]$BundlePath,
    [Parameter(Mandatory = $true)][string]$ReportPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$innerPath = Join-Path $BundlePath 'qualification-source.nsp'
$manifestPath = Join-Path $BundlePath 'qualification-source.nsp.nscb-split.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$sourceItem = Get-Item -LiteralPath $SourcePath
$sourceHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $SourcePath).Hash.ToLowerInvariant()
$logicalHash = [Security.Cryptography.IncrementalHash]::CreateHash(
    [Security.Cryptography.HashAlgorithmName]::SHA256
)
$logicalLength = [int64]0
$partResults = @()

# Hash destination segments in manifest order and compare the reconstructed stream with the source.
try {
    foreach ($segment in $manifest.segments) {
        $segmentPath = Join-Path $innerPath $segment.name
        $segmentHash = [Security.Cryptography.IncrementalHash]::CreateHash(
            [Security.Cryptography.HashAlgorithmName]::SHA256
        )
        $segmentLength = [int64]0
        $stream = [IO.File]::OpenRead($segmentPath)

        try {
            $buffer = [byte[]]::new(4194304)
            while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $segmentHash.AppendData($buffer, 0, $read)
                $logicalHash.AppendData($buffer, 0, $read)
                $segmentLength += $read
                $logicalLength += $read
            }
        }
        finally {
            $stream.Dispose()
        }

        $segmentDigest = [BitConverter]::ToString($segmentHash.GetHashAndReset()).Replace('-', '').ToLowerInvariant()
        $segmentHash.Dispose()
        $partResults += [pscustomobject]@{
            name = $segment.name
            length = $segmentLength
            manifest_length = [int64]$segment.size_bytes
            sha256 = $segmentDigest
            manifest_sha256 = $segment.sha256
            matches_manifest = ($segmentLength -eq [int64]$segment.size_bytes -and $segmentDigest -eq $segment.sha256)
        }
    }
}
finally {
    $logicalDigest = [BitConverter]::ToString($logicalHash.GetHashAndReset()).Replace('-', '').ToLowerInvariant()
    $logicalHash.Dispose()
}

$manifestItem = Get-Item -LiteralPath $manifestPath
$manifestHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $manifestPath).Hash.ToLowerInvariant()
$manifestMatchesSource = ([int64]$manifest.source.size_bytes -eq $sourceItem.Length -and $manifest.source.sha256 -eq $sourceHash)
$partsMatch = @($partResults | Where-Object { -not $_.matches_manifest }).Count -eq 0
$matches = ($logicalLength -eq $sourceItem.Length -and $logicalDigest -eq $sourceHash -and $manifestMatchesSource -and $partsMatch)
$report = [ordered]@{
    candidate = $Candidate
    source_length = $sourceItem.Length
    source_sha256 = $sourceHash
    reconstructed_length = $logicalLength
    reconstructed_sha256 = $logicalDigest
    reconstructed_matches_source = ($logicalLength -eq $sourceItem.Length -and $logicalDigest -eq $sourceHash)
    segments_match_manifest = $partsMatch
    manifest_matches_source = $manifestMatchesSource
    manifest_length = $manifestItem.Length
    manifest_sha256 = $manifestHash
    segments = $partResults
    method = 'Independent PowerShell/.NET ordered stream readback'
    matches = $matches
}
$reportJson = $report | ConvertTo-Json -Depth 5
[IO.File]::WriteAllText($ReportPath, $reportJson, [Text.UTF8Encoding]::new($false))
Write-Output ('candidate=' + $Candidate.Substring(0, 8) + '|match=' + $matches + '|length=' + $logicalLength + '|sha256=' + $logicalDigest)
if (-not $matches) {
    exit 2
}
