[CmdletBinding()]
param([Parameter(Mandatory = $true)][ValidateSet('mismatch', 'success')][string]$Scenario)
$ErrorActionPreference = 'Stop'
$base = 'D:\NSCB-Qualification\issue14-slice-d-readback-exit-repro-20261130'
$fixture = if ($Scenario -eq 'success') { Join-Path $base 'success' } else { $base }
$readbackScript = Join-Path $fixture 'readback.ps1'
$reportRoot = Join-Path $base ('runner-capture-' + $Scenario)
New-Item -ItemType Directory -Path $reportRoot -Force | Out-Null
$source = Join-Path $fixture 'source.bin'
$inner = Join-Path $fixture 'inner'
$manifest = Join-Path $fixture 'manifest.json'
$readbackHost = (Get-Command powershell.exe -CommandType Application).Source
$arguments = @(
    '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
    '-File', $readbackScript,
    '-Candidate', ('runner-' + $Scenario),
    '-Source', $source,
    '-InnerDirectory', $inner,
    '-Manifest', $manifest,
    '-Report', (Join-Path $reportRoot 'independent-readback.json')
)
$output = @(& $readbackHost @arguments 2> (Join-Path $reportRoot 'stderr.txt'))
$exitCode = $LASTEXITCODE
$output | Set-Content -LiteralPath (Join-Path $reportRoot 'summary.txt') -Encoding UTF8
$exitCode | Set-Content -LiteralPath (Join-Path $reportRoot 'exit-status.txt') -Encoding ASCII
Write-Output "runner continued; captured=$exitCode"
exit $exitCode
