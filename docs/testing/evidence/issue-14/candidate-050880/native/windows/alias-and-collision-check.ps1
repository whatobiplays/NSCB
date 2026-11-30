param(
    [Parameter(Mandatory = $true)][string]$Candidate,
    [Parameter(Mandatory = $true)][string]$ExecutablePath,
    [Parameter(Mandatory = $true)][string]$ExpectedExecutableSha256,
    [Parameter(Mandatory = $true)][string]$SourcePath,
    [Parameter(Mandatory = $true)][string]$BundlePath,
    [Parameter(Mandatory = $true)][string]$StateRoot,
    [Parameter(Mandatory = $true)][string]$EvidenceRoot,
    [Parameter(Mandatory = $true)][string]$ReportPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$env:LOCALAPPDATA = $StateRoot
$env:APPDATA = Join-Path (Split-Path -Parent $StateRoot) 'roamingappdata'

function Get-TreeSnapshot([string]$Path, [bool]$HashFiles) {
    $basePath = (Get-Item -LiteralPath $Path).FullName.TrimEnd('\') + '\'
    @(Get-ChildItem -LiteralPath $Path -Force -Recurse | ForEach-Object {
        $relativePath = $_.FullName.Substring($basePath.Length)
        $digest = $null
        if ($HashFiles -and -not $_.PSIsContainer) {
            $digest = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLowerInvariant()
        }
        [pscustomobject]@{
            path = $relativePath
            directory = $_.PSIsContainer
            length = if ($_.PSIsContainer) { $null } else { $_.Length }
            attributes = $_.Attributes.ToString()
            last_write_utc = $_.LastWriteTimeUtc.ToString('o')
            sha256 = $digest
        }
    } | Sort-Object path)
}

function Get-SnapshotDigest([object[]]$Snapshot) {
    $json = ConvertTo-Json -InputObject $Snapshot -Depth 5 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($json)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $algorithm.ComputeHash($bytes)
    }
    finally {
        $algorithm.Dispose()
    }
    [BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
}

function Invoke-Split([string]$Destination, [string]$LogPath) {
    $lines = @(& $ExecutablePath split $SourcePath $Destination --json 2>&1)
    $exitCode = $LASTEXITCODE
    $output = ($lines | ForEach-Object { $_.ToString() }) -join [Environment]::NewLine
    [IO.File]::WriteAllText($LogPath, $output, [Text.UTF8Encoding]::new($false))
    try {
        $document = $output | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        throw "The split command did not return one valid JSON result: $($_.Exception.Message)"
    }
    [pscustomobject]@{
        destination = $Destination
        exit_code = $exitCode
        log = (Split-Path -Leaf $LogPath)
        document = $document
    }
}

$executableSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $ExecutablePath).Hash.ToLowerInvariant()
if ($executableSha256 -cne $ExpectedExecutableSha256.ToLowerInvariant()) {
    throw "The executable hash does not match the candidate-bound expected hash."
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$isAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$volume = [IO.DriveInfo]::new('G:\')
$volumeSerialBefore = ((cmd /c vol G:) -join ' ')
$rootBefore = Get-TreeSnapshot 'G:\' $false
$bundleBefore = Get-TreeSnapshot $BundlePath $true
$trustBefore = Get-TreeSnapshot $StateRoot $true
$rootBeforeDigest = Get-SnapshotDigest $rootBefore
$bundleBeforeDigest = Get-SnapshotDigest $bundleBefore
$trustBeforeDigest = Get-SnapshotDigest $trustBefore
$aliasPath = 'g:\NSCB-ISSUE14-68BE37F-WINDOWS.BUNDLE'
$reuse = Invoke-Split $aliasPath (Join-Path $EvidenceRoot 'case-alias-reuse-result.txt')
$rootAfterReuse = Get-TreeSnapshot 'G:\' $false
$bundleAfterReuse = Get-TreeSnapshot $BundlePath $true
$trustAfterReuse = Get-TreeSnapshot $StateRoot $true
$rootAfterReuseDigest = Get-SnapshotDigest $rootAfterReuse
$bundleAfterReuseDigest = Get-SnapshotDigest $bundleAfterReuse
$trustAfterReuseDigest = Get-SnapshotDigest $trustAfterReuse
$reuseUnchanged = ((ConvertTo-Json -InputObject $rootBefore -Depth 5 -Compress) -ceq (ConvertTo-Json -InputObject $rootAfterReuse -Depth 5 -Compress)) -and
    ((ConvertTo-Json -InputObject $bundleBefore -Depth 5 -Compress) -ceq (ConvertTo-Json -InputObject $bundleAfterReuse -Depth 5 -Compress)) -and
    ((ConvertTo-Json -InputObject $trustBefore -Depth 5 -Compress) -ceq (ConvertTo-Json -InputObject $trustAfterReuse -Depth 5 -Compress))

$sentinelPath = 'G:\nscb-alias-collision-68be37f.bundle'
$markerPath = Join-Path $sentinelPath 'UNRELATED.txt'
$sentinelText = 'Preserve this unrelated destination data.' + [Environment]::NewLine
$sentinelWasPreexisting = Test-Path -LiteralPath $sentinelPath
if ($sentinelWasPreexisting) {
    if (-not [IO.File]::Exists($markerPath) -or [IO.File]::ReadAllText($markerPath) -cne $sentinelText) {
        throw 'The existing alias-collision sentinel does not match the recorded fixture.'
    }
}
else {
    [void][IO.Directory]::CreateDirectory($sentinelPath)
    [IO.File]::WriteAllText($markerPath, $sentinelText, [Text.UTF8Encoding]::new($false))
}
$markerBefore = (Get-FileHash -Algorithm SHA256 -LiteralPath $markerPath).Hash.ToLowerInvariant()
$rootBeforeCollision = Get-TreeSnapshot 'G:\' $false
$collision = Invoke-Split 'g:\NSCB-ALIAS-COLLISION-68BE37F.BUNDLE' (Join-Path $EvidenceRoot 'case-alias-collision-result.txt')
$rootAfterCollision = Get-TreeSnapshot 'G:\' $false
$rootAfterCollisionDigest = Get-SnapshotDigest $rootAfterCollision
$trustAfterCollision = Get-TreeSnapshot $StateRoot $true
$trustAfterCollisionDigest = Get-SnapshotDigest $trustAfterCollision
$markerAfter = (Get-FileHash -Algorithm SHA256 -LiteralPath $markerPath).Hash.ToLowerInvariant()
$sentinelEntries = @(Get-ChildItem -LiteralPath $sentinelPath -Force | Select-Object -ExpandProperty Name)
$volumeAfter = [IO.DriveInfo]::new('G:\')
$volumeSerialAfter = ((cmd /c vol G:) -join ' ')
$reuseResult = $reuse.document.result
$collisionResult = $collision.document.result
$reuseSummary = [ordered]@{
    destination = $reuse.destination
    exit_code = $reuse.exit_code
    log = $reuse.log
}
$collisionSummary = [ordered]@{
    destination = $collision.destination
    exit_code = $collision.exit_code
    log = $collision.log
}
$report = [ordered]@{
    candidate = $Candidate
    executable_sha256 = $executableSha256
    account = $identity.Name
    is_administrator = $isAdministrator
    filesystem = $volume.DriveFormat
    volume_serial_before = $volumeSerialBefore
    volume_serial_after = $volumeSerialAfter
    alias_reuse = $reuseSummary
    alias_reuse_outcome = $reuseResult.outcome
    alias_reuse_receipt_attribution = $reuseResult.split_receipt_attribution
    alias_reuse_namespace_and_trust_unchanged = $reuseUnchanged
    alias_root_snapshot_before = $rootBeforeDigest
    alias_root_snapshot_after = $rootAfterReuseDigest
    alias_bundle_snapshot_before = $bundleBeforeDigest
    alias_bundle_snapshot_after = $bundleAfterReuseDigest
    alias_trust_snapshot_before = $trustBeforeDigest
    alias_trust_snapshot_after = $trustAfterReuseDigest
    collision = $collisionSummary
    collision_failure_code = $collisionResult.failure.code
    sentinel_was_preexisting = $sentinelWasPreexisting
    collision_root_snapshot_before = Get-SnapshotDigest $rootBeforeCollision
    collision_root_snapshot_after = $rootAfterCollisionDigest
    collision_root_unchanged = ((Get-SnapshotDigest $rootBeforeCollision) -ceq $rootAfterCollisionDigest)
    collision_trust_snapshot_before = $trustAfterReuseDigest
    collision_trust_snapshot_after = $trustAfterCollisionDigest
    collision_trust_unchanged = ($trustAfterReuseDigest -ceq $trustAfterCollisionDigest)
    sentinel_sha256_before = $markerBefore
    sentinel_sha256_after = $markerAfter
    sentinel_preserved = ($markerBefore -eq $markerAfter -and $sentinelEntries.Count -eq 1 -and $sentinelEntries[0] -eq 'UNRELATED.txt')
    free_after = $volumeAfter.AvailableFreeSpace
}
$reportJson = $report | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText($ReportPath, $reportJson, [Text.UTF8Encoding]::new($false))
if ($volume.DriveFormat -cne 'FAT32') { throw "G: is not FAT32." }
if ($isAdministrator) { throw "The qualification process is running as an administrator." }
if ($volumeSerialBefore -cne $volumeSerialAfter) { throw "The G: volume identity changed during qualification." }
if ($reuse.exit_code -ne 0 -or $reuseResult.state -cne 'succeeded' -or
    $reuseResult.outcome -cne 'already_up_to_date' -or
    $reuseResult.split_receipt_commit -cne 'confirmed_committed' -or
    $reuseResult.split_receipt_attribution -cne 'existing_active_receipt') {
    throw "The alias reuse did not return the expected qualified AlreadyUpToDate result."
}
if (-not $reuseUnchanged) { throw "Alias reuse changed the root, bundle, or trust snapshots." }
if ($collision.exit_code -ne 4 -or $collisionResult.state -cne 'failed' -or
    $null -ne $collisionResult.outcome -or
    $collisionResult.failure.code -cne 'destination_conflict') {
    throw "The colliding destination did not return the expected destination conflict."
}
if (-not $report.collision_root_unchanged -or -not $report.collision_trust_unchanged -or
    -not $report.sentinel_preserved) {
    throw "The collision attempt changed destination or trust data."
}
Write-Output ('candidate=' + $Candidate.Substring(0, 8) + '|reuse_unchanged=' + $reuseUnchanged + '|sentinel_preserved=' + $report.sentinel_preserved + '|reuse_exit=' + $reuse.exit_code + '|collision_exit=' + $collision.exit_code)
exit 0
