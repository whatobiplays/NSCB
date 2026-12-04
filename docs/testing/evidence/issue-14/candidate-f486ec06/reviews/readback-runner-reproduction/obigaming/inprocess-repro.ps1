$ErrorActionPreference = 'Stop'
$root = 'D:\NSCB-Qualification\issue14-slice-d-readback-exit-repro-20261130'
$script = Join-Path $root 'readback.ps1'
$readbackCommand = Get-Content -LiteralPath $script -Raw
$readbackBlock = [scriptblock]::Create($readbackCommand)
$output = @(& $readbackBlock -Candidate 'runner-inprocess-mismatch' `
    -Source (Join-Path $root 'source.bin') `
    -InnerDirectory (Join-Path $root 'inner') `
    -Manifest (Join-Path $root 'manifest.json') `
    -Report (Join-Path $root 'runner-inprocess-mismatch.json'))
$exitCode = [int]$output[-1]
$output | Select-Object -SkipLast 1 | Set-Content `
    -LiteralPath (Join-Path $root 'runner-inprocess-summary.txt') -Encoding UTF8
$exitCode | Set-Content -LiteralPath (Join-Path $root 'runner-inprocess-exit-status.txt') -Encoding ASCII
Write-Output "runner continued; captured=$exitCode"
exit $exitCode
