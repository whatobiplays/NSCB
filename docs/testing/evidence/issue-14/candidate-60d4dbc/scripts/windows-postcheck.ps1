$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP 'nscb-issue14-60d4dbc'
$evidence = Join-Path $root 'evidence'
$source = Join-Path $root 'qualification-source.nsp'
$exe = Join-Path $root 'nscb.exe'
$bundle = 'G:\nscb-issue14-60d4dbc-obigaming.bundle'
$inner = Join-Path $bundle 'qualification-source.nsp'
$manifest = Join-Path $bundle 'qualification-source.nsp.nscb-split.json'
$sourceExpected = '49d348020480cca3fd51331db42ac1ef3b0377ccdea296f54c629346be78fe94'
$manifestExpected = '17436697a5ecc0c35961bccef815f41bdd7f06a55a8e0b30f39d989bf6f263e3'
$segmentExpected = @{
    '00' = @{ Bytes = 4294901760; Hash = '7aceda50e41813a6f1ee4e29b214f4f362ee424e88e284fe27fbaeb4b757b33d' }
    '01' = @{ Bytes = 65536; Hash = 'eb132cd4f23c648973f9e383c4aff2b1344ad681cd1576076ca7353259fe52ed' }
}
$homeDir = Join-Path $root 'home'
$configDir = Join-Path $root 'config'
$stateDir = Join-Path $root 'state'
foreach ($directory in @($homeDir,$configDir,$stateDir)) { if (-not (Test-Path -LiteralPath $directory -PathType Container)) { New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null } }
$env:HOME = $homeDir
$env:USERPROFILE = $homeDir
$env:APPDATA = $configDir
$env:LOCALAPPDATA = $stateDir
$env:XDG_CONFIG_HOME = $configDir
$env:XDG_STATE_HOME = $stateDir

function Get-FileSha256([string] $Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Write-Utf8NoBom([string] $Path, [string] $Text) {
    [IO.File]::WriteAllText($Path, $Text, [Text.UTF8Encoding]::new($false))
}

$splitPath = Join-Path $evidence 'split-result.json'
$splitDoc = Get-Content -LiteralPath $splitPath -Raw | ConvertFrom-Json
$split = $splitDoc.result
if ($split.state -ne 'succeeded' -or $split.outcome -ne 'split_created') { throw 'The production Split result is not successful.' }
if ($split.split_publication_state -ne 'source_backed_qualified') { throw 'The output is not source-backed qualified.' }
if ($split.split_receipt_commit -ne 'confirmed_committed') { throw 'The current operation receipt was not committed.' }
if ($split.split_receipt_attribution -ne 'confirmed_after_issue_attempt') { throw 'Receipt attribution is unexpected.' }
if ((Get-FileSha256 $source) -ne $sourceExpected) { throw 'Source digest mismatch.' }
$outerNames = @(Get-ChildItem -LiteralPath $bundle -Force | ForEach-Object Name | Sort-Object)
if (($outerNames -join ',') -ne 'qualification-source.nsp,qualification-source.nsp.nscb-split.json') { throw 'Unexpected outer bundle contents.' }
$innerNames = @(Get-ChildItem -LiteralPath $inner -Force | ForEach-Object Name | Sort-Object)
if (($innerNames -join ',') -ne '00,01') { throw 'Unexpected Split member inventory.' }
$segments = @()
foreach ($name in @('00','01')) {
    $path = Join-Path $inner $name
    $item = Get-Item -LiteralPath $path
    $hash = Get-FileSha256 $path
    if ($item.Length -ne $segmentExpected[$name].Bytes -or $hash -ne $segmentExpected[$name].Hash) { throw "Segment verification failed: $name" }
    $segments += [pscustomobject]@{ Name=$name; Bytes=$item.Length; Sha256=$hash }
}
$manifestItem = Get-Item -LiteralPath $manifest
$manifestHash = Get-FileSha256 $manifest
if ($manifestItem.Length -ne 526 -or $manifestHash -ne $manifestExpected) { throw 'Manifest verification failed.' }
$streamHash = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
$buffer = New-Object byte[] 1048576
$streamBytes = [int64]0
foreach ($name in @('00','01')) {
    $stream = [IO.File]::OpenRead((Join-Path $inner $name))
    try {
        while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $streamHash.AppendData($buffer, 0, $read)
            $streamBytes += $read
        }
    } finally { $stream.Dispose() }
}
$reconstructedHash = [BitConverter]::ToString($streamHash.GetHashAndReset()).Replace('-','').ToLowerInvariant()
$streamHash.Dispose()
if ($streamBytes -ne 4294967296 -or $reconstructedHash -ne $sourceExpected) { throw 'Reconstructed stream does not match the source.' }

$journalArtifact = @($split.artifacts | Where-Object { $_.role -eq 'split_transaction_journal' -and $_.relative_name.EndsWith('.journal') })
if ($journalArtifact.Count -ne 1) { throw 'Expected exactly one candidate-bound transaction journal.' }
$journalName = $journalArtifact[0].relative_name
$journalPath = Join-Path ([IO.Path]::GetPathRoot($bundle)) $journalName
$journalCopy = Join-Path $evidence 'transaction.journal'
if (Test-Path $journalCopy) { throw 'Journal evidence already exists.' }
Copy-Item -LiteralPath $journalPath -Destination $journalCopy

$resolvePath = Join-Path $evidence 'resolve-result.json'
$resolveErrorPath = Join-Path $evidence 'resolve-stderr.txt'
$resolveOutput = & $exe resolve $inner --json 2> $resolveErrorPath
$resolveExit = $LASTEXITCODE
Write-Utf8NoBom $resolvePath (($resolveOutput | Out-String).Trim() + [Environment]::NewLine)
if ($resolveExit -ne 0) { throw "Resolve exited with status $resolveExit." }
$resolveDoc = Get-Content -LiteralPath $resolvePath -Raw | ConvertFrom-Json
$inputs = @($resolveDoc.result.inputs)
if ($inputs.Count -ne 1 -or $inputs[0].qualification.kind -ne 'local_split_receipt') { throw 'Resolver did not recognize the local source-backed receipt.' }
if ($inputs[0].qualification.original_sha256 -ne $sourceExpected -or $inputs[0].qualification.original_size_bytes -ne 4294967296) { throw 'Resolver receipt source identity mismatch.' }

$activePath = Join-Path $evidence 'split-existing-receipt.json'
$activeErrorPath = Join-Path $evidence 'split-existing-receipt-stderr.txt'
$activeOutput = & $exe split $source $bundle --json 2> $activeErrorPath
$activeExit = $LASTEXITCODE
Write-Utf8NoBom $activePath (($activeOutput | Out-String).Trim() + [Environment]::NewLine)
if ($activeExit -ne 0) { throw "Active-receipt Split exited with status $activeExit." }
$active = (Get-Content -LiteralPath $activePath -Raw | ConvertFrom-Json).result
if ($active.outcome -ne 'already_up_to_date' -or $active.split_receipt_attribution -ne 'existing_active_receipt') { throw 'Existing active receipt was not correctly attributed.' }
if ($active.split_receipt_commit -ne 'confirmed_committed' -or $active.split_publication_state -ne 'source_backed_qualified') { throw 'Existing active receipt did not qualify the exact output.' }

$finalizePath = Join-Path $evidence 'finalize-result.json'
$finalizeErrorPath = Join-Path $evidence 'finalize-stderr.txt'
$finalizeOutput = & $exe finalize-split-set $inner --json 2> $finalizeErrorPath
$finalizeExit = $LASTEXITCODE
Write-Utf8NoBom $finalizePath (($finalizeOutput | Out-String).Trim() + [Environment]::NewLine)
Write-Utf8NoBom (Join-Path $evidence 'finalize-exit-status.txt') "finalize_exit_status=$finalizeExit`n"

Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using System.Text;
public static class NscbIssue14ShortPath60D4 {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetShortPathName(string longPath, StringBuilder shortPath, uint capacity);
}
'@
$aliasBundle = 'G:\nscb-issue14-alias-collision-60d4dbc.bundle'
if (Test-Path $aliasBundle) { throw 'Alias-collision fixture path already exists.' }
[IO.Directory]::CreateDirectory($aliasBundle) | Out-Null
$sentinelPath = Join-Path $aliasBundle 'owner-data.txt'
$sentinelText = 'NSCB issue14 alias-collision sentinel 60d4dbc'
Write-Utf8NoBom $sentinelPath $sentinelText
$sentinelHash = Get-FileSha256 $sentinelPath
$shortBuffer = [Text.StringBuilder]::new(1024)
$shortLength = [NscbIssue14ShortPath60D4]::GetShortPathName($aliasBundle, $shortBuffer, [uint32]$shortBuffer.Capacity)
if ($shortLength -eq 0) { throw "GetShortPathName failed: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
$shortAlias = $shortBuffer.ToString()
if ($shortAlias.Equals($aliasBundle, [StringComparison]::OrdinalIgnoreCase)) { throw 'FAT32 did not expose a distinct short-name alias.' }
if (-not (Test-Path -LiteralPath $shortAlias -PathType Container)) { throw 'The short-name alias does not resolve to the existing directory.' }
if ((Get-FileSha256 (Join-Path $shortAlias 'owner-data.txt')) -ne $sentinelHash) { throw 'The short-name alias does not reach the existing sentinel.' }
$aliasResultPath = Join-Path $evidence 'alias-collision-result.json'
$aliasErrorPath = Join-Path $evidence 'alias-collision-stderr.txt'
$aliasOutput = & $exe split $source $shortAlias --json 2> $aliasErrorPath
$aliasExit = $LASTEXITCODE
Write-Utf8NoBom $aliasResultPath (($aliasOutput | Out-String).Trim() + [Environment]::NewLine)
if ($aliasExit -eq 0) { throw 'Split unexpectedly accepted an existing alias-colliding directory.' }
$aliasDoc = Get-Content -LiteralPath $aliasResultPath -Raw | ConvertFrom-Json
if ($aliasDoc.kind -ne 'job.result' -or $aliasDoc.result.state -ne 'failed') { throw 'Alias collision did not return a failed job result.' }
if ($aliasDoc.result.split_receipt_commit -ne 'not_attempted') { throw 'Alias collision attempted receipt commit.' }
if ((Get-FileSha256 $sentinelPath) -ne $sentinelHash -or [IO.File]::ReadAllText($sentinelPath) -ne $sentinelText) { throw 'Alias collision changed the existing sentinel.' }
$aliasContents = @(Get-ChildItem -LiteralPath $aliasBundle -Force | ForEach-Object Name | Sort-Object)
if (($aliasContents -join ',') -ne 'owner-data.txt') { throw 'Alias collision changed the pre-existing directory contents.' }

$verification = [ordered]@{
    state = $split.state
    outcome = $split.outcome
    publication_state = $split.split_publication_state
    receipt_commit = $split.split_receipt_commit
    receipt_attribution = $split.split_receipt_attribution
    archive_attribute_status = $split.split_archive_attribute_status
    source_bytes = 4294967296
    source_sha256 = $sourceExpected
    segments = $segments
    reconstructed_bytes = $streamBytes
    reconstructed_sha256 = $reconstructedHash
    manifest_bytes = $manifestItem.Length
    manifest_sha256 = $manifestHash
    journal = $journalName
    journal_path_identity_matches = $journalArtifact[0].path_identity_matches
    resolver_qualification = $inputs[0].qualification.kind
    existing_receipt_reuse = $active.split_receipt_attribution
    finalize_exit_status = $finalizeExit
    alias_collision_path = $shortAlias
    alias_collision_state = $aliasDoc.result.state
    alias_sentinel_preserved = $true
    external_consumer_visibility = 'not tested'
    power_loss_durability = 'not established'
}
Write-Utf8NoBom (Join-Path $evidence 'content-verification.json') ($verification | ConvertTo-Json -Depth 8)
Write-Output ($verification | ConvertTo-Json -Depth 8)
