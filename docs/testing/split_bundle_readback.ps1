[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Candidate,
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$BundleDirectory,
    [Parameter(Mandatory = $true)][string]$InnerDirectory,
    [Parameter(Mandatory = $true)][string]$Manifest,
    [Parameter(Mandatory = $true)][string]$Report
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Open the source handle without following a reparse point at the final path component.
if (-not ('NscbReadbackNativeFile' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

[StructLayout(LayoutKind.Sequential)]
public struct NscbReadbackFileInformation
{
    public uint FileAttributes;
    public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
    public uint VolumeSerialNumber;
    public uint FileSizeHigh;
    public uint FileSizeLow;
    public uint NumberOfLinks;
    public uint FileIndexHigh;
    public uint FileIndexLow;
}

public static class NscbReadbackNativeFile
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateFileW")]
    public static extern SafeFileHandle CreateFile(
        string path, uint desiredAccess, uint shareMode, IntPtr securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetFileInformationByHandle(
        SafeFileHandle handle, out NscbReadbackFileInformation information);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "GetFinalPathNameByHandleW")]
    private static extern uint GetFinalPathNameByHandle(
        SafeFileHandle handle, StringBuilder path, uint pathLength, uint flags);

    public static string GetFinalPath(SafeFileHandle handle)
    {
        var capacity = 512;
        while (true)
        {
            var path = new StringBuilder(capacity);
            var length = GetFinalPathNameByHandle(handle, path, (uint)path.Capacity, 0);
            if (length == 0)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            if (length < path.Capacity)
            {
                return path.ToString();
            }
            capacity = checked((int)length + 1);
        }
    }
}
'@ | Out-Null
}

function ConvertTo-Sha256Hex([byte[]]$Bytes) {
    [System.BitConverter]::ToString($Bytes).Replace('-', '').ToLowerInvariant()
}

function Get-Sha256Bytes([byte[]]$Bytes) {
    $hasher = [System.Security.Cryptography.SHA256]::Create()
    try {
        ConvertTo-Sha256Hex $hasher.ComputeHash($Bytes)
    }
    finally {
        $hasher.Dispose()
    }
}

function Assert-ExactEntries(
    [string]$Directory,
    [string[]]$Expected,
    [string]$Description
) {
    $actual = @(Get-ChildItem -LiteralPath $Directory -Force | ForEach-Object { $_.Name })
    $actualSorted = @($actual | Sort-Object -CaseSensitive)
    $expectedSorted = @($Expected | Sort-Object -CaseSensitive)
    $entriesMatch = $actualSorted.Count -eq $expectedSorted.Count
    if ($entriesMatch) {
        for ($index = 0; $index -lt $expectedSorted.Count; $index++) {
            if ([string]::Compare(
                    $actualSorted[$index],
                    $expectedSorted[$index],
                    [System.StringComparison]::Ordinal
                ) -ne 0) {
                $entriesMatch = $false
                break
            }
        }
    }
    if (-not $entriesMatch) {
        throw "$Description entries mismatch: expected '$($expectedSorted -join ',')', found '$($actualSorted -join ',')'"
    }
    return $actualSorted
}

function Assert-NoReparsePointAncestors(
    [string]$Path,
    [string]$Description,
    [switch]$FilePath
) {
    $current = [System.IO.Path]::GetFullPath($Path)
    if ($FilePath) {
        $parent = [System.IO.Directory]::GetParent($current)
        if ($null -eq $parent) {
            throw "$Description path has no inspectable parent"
        }
        $current = $parent.FullName
    }
    while ($true) {
        $item = Get-Item -LiteralPath $current -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "$Description path must not traverse a reparse point"
        }
        $parent = [System.IO.Directory]::GetParent($current)
        if ($null -eq $parent -or [string]::Equals(
            $parent.FullName,
            $current,
            [System.StringComparison]::OrdinalIgnoreCase
        )) {
            break
        }
        $current = $parent.FullName
    }
}

function Normalize-HandlePath([string]$Path) {
    if ($Path.StartsWith('\\?\UNC\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return '\\' + $Path.Substring(8)
    }
    if ($Path.StartsWith('\\?\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return $Path.Substring(4)
    }
    return $Path
}

# Bind each read to a regular file handle that rejects reparse points and path replacement.
function Open-BoundReadbackFile([string]$Path, [string]$Description) {
    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $handle = [NscbReadbackNativeFile]::CreateFile(
        $fullPath,
        [uint32]2147483648,
        [uint32][System.IO.FileShare]::Read,
        [IntPtr]::Zero,
        [uint32]3,
        [uint32]2097152,
        [IntPtr]::Zero
    )
    if ($handle.IsInvalid) {
        $errorCode = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        $handle.Dispose()
        throw [System.ComponentModel.Win32Exception]::new($errorCode)
    }

    try {
        $information = New-Object NscbReadbackFileInformation
        if (-not [NscbReadbackNativeFile]::GetFileInformationByHandle(
                $handle,
                [ref]$information
            )) {
            $errorCode = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
            throw [System.ComponentModel.Win32Exception]::new($errorCode)
        }
        if (($information.FileAttributes -band 1024) -ne 0) {
            throw "$Description path must not be a reparse point"
        }
        if (($information.FileAttributes -band 16) -ne 0) {
            throw "$Description path must be a regular file"
        }

        $resolvedPath = Normalize-HandlePath ([NscbReadbackNativeFile]::GetFinalPath($handle))
        $expectedPath = Normalize-HandlePath $fullPath
        if (-not [System.StringComparer]::OrdinalIgnoreCase.Equals($resolvedPath, $expectedPath)) {
            throw "$Description path identity changed before readback"
        }

        $identity = '{0:X8}:{1:X8}:{2:X8}' -f `
            $information.VolumeSerialNumber,
            $information.FileIndexHigh,
            $information.FileIndexLow
        $stream = [System.IO.FileStream]::new($handle, [System.IO.FileAccess]::Read)
        $handle = $null
        return [pscustomobject]@{
            Path = $fullPath
            Description = $Description
            Stream = $stream
            Identity = $identity
        }
    }
    catch {
        if ($null -ne $handle) {
            $handle.Dispose()
        }
        throw
    }
}

function Get-ReadbackFileIdentity([string]$Path, [string]$Description) {
    $binding = Open-BoundReadbackFile $Path $Description
    try {
        return $binding.Identity
    }
    finally {
        $binding.Stream.Dispose()
    }
}

$expectedOuterNames = @((Split-Path -Leaf $InnerDirectory), (Split-Path -Leaf $Manifest))
Assert-NoReparsePointAncestors $BundleDirectory 'Bundle'
Assert-NoReparsePointAncestors $Source 'Source' -FilePath
$sourceBinding = Open-BoundReadbackFile $Source 'Source'
$sourceStream = $sourceBinding.Stream
$sourceIdentity = $sourceBinding.Identity
if ($sourceStream -isnot [System.IO.Stream]) {
    $bindingType = if ($null -eq $sourceBinding) { '<null>' } else { $sourceBinding.GetType().FullName }
    $bindingProperties = if ($null -eq $sourceBinding) {
        '<none>'
    } else {
        @($sourceBinding.PSObject.Properties | ForEach-Object { $_.Name }) -join ','
    }
    $streamType = if ($null -eq $sourceStream) { '<null>' } else { $sourceStream.GetType().FullName }
    throw "Source readback binding is not a stream: binding=$bindingType properties=$bindingProperties streamType=$streamType"
}
$bundleItem = Get-Item -LiteralPath $BundleDirectory -Force
if (-not $bundleItem.PSIsContainer -or
    ($bundleItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'Outer bundle must be a regular directory, not a reparse point'
}
$outerEntries = @(Assert-ExactEntries $bundleItem.FullName $expectedOuterNames 'Outer bundle')
$expectedOuterNamesSorted = @($expectedOuterNames | Sort-Object -CaseSensitive)

$bundleFull = [System.IO.Path]::GetFullPath($bundleItem.FullName)
$innerFull = [System.IO.Path]::GetFullPath($InnerDirectory)
$manifestFull = [System.IO.Path]::GetFullPath($Manifest)
$expectedInnerFull = [System.IO.Path]::GetFullPath(
    (Join-Path $bundleFull (Split-Path -Leaf $InnerDirectory))
)
$expectedManifestFull = [System.IO.Path]::GetFullPath(
    (Join-Path $bundleFull (Split-Path -Leaf $Manifest))
)
$windowsPathComparer = [System.StringComparer]::OrdinalIgnoreCase
if (-not $windowsPathComparer.Equals($innerFull, $expectedInnerFull)) {
    throw 'Split directory must be a direct child of the outer bundle'
}
if (-not $windowsPathComparer.Equals($manifestFull, $expectedManifestFull)) {
    throw 'Manifest must be a direct child of the outer bundle'
}

$innerItem = Get-Item -LiteralPath $innerFull -Force
if (-not $innerItem.PSIsContainer -or
    ($innerItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'Split directory must be a regular directory, not a reparse point'
}
$manifestItem = Get-Item -LiteralPath $manifestFull -Force
if ($manifestItem.PSIsContainer -or
    ($manifestItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'Manifest must be a regular file, not a reparse point'
}

$manifestStream = $null
$memberBindings = [System.Collections.Generic.List[object]]::new()
$exitCode = 0
try {
    $manifestBinding = Open-BoundReadbackFile $manifestFull 'Manifest'
    $manifestStream = $manifestBinding.Stream
    $manifestMemory = New-Object System.IO.MemoryStream
    $manifestStream.CopyTo($manifestMemory)
    $manifestBytes = $manifestMemory.ToArray()
    $manifestMemory.Dispose()
    $manifestHash = Get-Sha256Bytes $manifestBytes
    $manifestText = [System.Text.UTF8Encoding]::new($false, $true).GetString($manifestBytes)
    $manifestObject = ConvertFrom-Json -InputObject $manifestText
$manifestSegments = @($manifestObject.segments)
if ($null -eq $manifestObject.segments -or
    $manifestSegments.Count -lt 1 -or $manifestSegments.Count -gt 100) {
    throw 'Manifest must declare between 1 and 100 segments'
}
$expectedNames = @(for ($index = 0; $index -lt $manifestSegments.Count; $index++) {
    '{0:D2}' -f $index
})
$manifestNames = @($manifestSegments | ForEach-Object { [string]$_.name })
if ($manifestNames.Count -ne $expectedNames.Count) {
    throw 'Manifest segment count changed while deriving its canonical inventory'
}
for ($index = 0; $index -lt $expectedNames.Count; $index++) {
    if (-not [string]::Equals(
            $manifestNames[$index],
            $expectedNames[$index],
            [System.StringComparison]::Ordinal
        )) {
        throw 'Manifest segment names must match the complete canonical sequence for their count'
    }
}
$splitEntries = @(Assert-ExactEntries $innerFull $expectedNames 'Split directory')

$sourceLength = $sourceStream.Length
$sourceHashAlgorithm = [System.Security.Cryptography.SHA256]::Create()
try {
    $sourceHash = ConvertTo-Sha256Hex $sourceHashAlgorithm.ComputeHash($sourceStream)
}
finally {
    $sourceHashAlgorithm.Dispose()
}
$logicalHasher = [System.Security.Cryptography.IncrementalHash]::CreateHash(
    [System.Security.Cryptography.HashAlgorithmName]::SHA256
)
$buffer = New-Object byte[] (8 * 1024 * 1024)
$logicalLength = [long]0
$parts = @()

try {
foreach ($member in $manifestSegments) {
        $memberName = [string]$member.name
        $memberPath = Join-Path $innerFull $memberName
        $memberItem = Get-Item -LiteralPath $memberPath -Force
        if ($memberItem.PSIsContainer -or
            ($memberItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Manifest segment $memberName must be a regular file"
        }

    $memberBinding = Open-BoundReadbackFile $memberPath "Manifest segment $memberName"
    $stream = $memberBinding.Stream
    $memberBindings.Add($memberBinding)
    $memberHasher = [System.Security.Cryptography.IncrementalHash]::CreateHash(
        [System.Security.Cryptography.HashAlgorithmName]::SHA256
    )
    $memberLength = [long]0
        try {
            while (($count = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $memberHasher.AppendData($buffer, 0, $count)
                $logicalHasher.AppendData($buffer, 0, $count)
            $memberLength += $count
                $logicalLength += $count
            }
        $memberHash = ConvertTo-Sha256Hex $memberHasher.GetHashAndReset()
        }
        finally {
        $memberHasher.Dispose()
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

$sourceMatchesManifest = ([long]$manifestObject.source.size_bytes -eq $sourceLength -and
    ([string]$manifestObject.source.sha256).ToLowerInvariant() -ceq $sourceHash)
$streamMatchesSource = ($logicalLength -eq $sourceLength -and $logicalHash -ceq $sourceHash)
$partsMatchManifest = @($parts | Where-Object { -not $_.matches_manifest }).Count -eq 0
$inventoriesMatch = $true
$currentSourceIdentity = Get-ReadbackFileIdentity $Source 'Source'
if ($currentSourceIdentity -ne $sourceIdentity) {
    throw 'Source path changed during readback'
}
$currentManifestIdentity = Get-ReadbackFileIdentity $manifestFull 'Manifest'
if ($currentManifestIdentity -ne $manifestBinding.Identity) {
    throw 'Manifest path changed during readback'
}
foreach ($memberBinding in $memberBindings) {
    $currentMemberIdentity = Get-ReadbackFileIdentity $memberBinding.Path $memberBinding.Description
    if ($currentMemberIdentity -ne $memberBinding.Identity) {
        throw "$($memberBinding.Description) path changed during readback"
    }
}
Assert-NoReparsePointAncestors $BundleDirectory 'Bundle'
$outerEntriesAfter = @(Assert-ExactEntries $bundleFull $expectedOuterNames 'Outer bundle')
$splitEntriesAfter = @(Assert-ExactEntries $innerFull $expectedNames 'Split directory')
$outerEntries = $outerEntriesAfter
$splitEntries = $splitEntriesAfter
$manifestStream.Dispose()
foreach ($memberBinding in $memberBindings) {
    $memberBinding.Stream.Dispose()
}
$memberBindings.Clear()
$manifestStream = $null
$allChecksMatch = $inventoriesMatch -and $sourceMatchesManifest -and
    $streamMatchesSource -and $partsMatchManifest

$result = [pscustomobject]@{
    candidate = $Candidate
    source_length = $sourceLength
    source_sha256 = $sourceHash
    reconstructed_length = $logicalLength
    reconstructed_sha256 = $logicalHash
    reconstructed_matches_source = $streamMatchesSource
    segments_match_manifest = $partsMatchManifest
    manifest_matches_source = $sourceMatchesManifest
    manifest_length = $manifestBytes.Length
    manifest_sha256 = $manifestHash
    outer_entries = $outerEntries
    expected_outer_entries = $expectedOuterNamesSorted
    split_entries = $splitEntries
    expected_split_entries = $expectedNames
    inventories_match = $inventoriesMatch
    segments = $parts
    method = 'Single-handle ordered stream readback with PowerShell and .NET IncrementalHash'
    matches = $allChecksMatch
}

$reportParent = Split-Path -Parent $Report
if ($reportParent) {
    New-Item -ItemType Directory -Path $reportParent -Force | Out-Null
}
$json = $result | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText($Report, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
Write-Output "candidate=$Candidate match=$allChecksMatch"
if (-not $allChecksMatch) {
    $exitCode = 1
}
}
finally {
    foreach ($memberBinding in $memberBindings) {
        $memberBinding.Stream.Dispose()
    }
    if ($null -ne $sourceStream) {
        $sourceStream.Dispose()
    }
    if ($null -ne $manifestStream) {
        $manifestStream.Dispose()
    }
}
exit $exitCode
