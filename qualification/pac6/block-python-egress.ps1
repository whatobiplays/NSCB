param(
    [Parameter(Mandatory = $true)][string]$Python,
    [Parameter(Mandatory = $true)][string]$EvidencePath
)

$ErrorActionPreference = 'Stop'
$ruleName = 'NSCB-PAC6-Python-Egress-Block'
$launcherRuleName = 'NSCB-PAC6-Python-Venv-Launcher-Block'
$pythonPath = [IO.Path]::GetFullPath($Python)
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class Pac6NtPathResolver
{
    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern SafeFileHandle CreateFile(string path, uint desiredAccess, uint shareMode, IntPtr securityAttributes, uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle handle, StringBuilder path, uint pathLength, uint flags);

    public static string Resolve(string path)
    {
        using (SafeFileHandle handle = CreateFile(path, 0x80, 0x7, IntPtr.Zero, 3, 0, IntPtr.Zero))
        {
            if (handle.IsInvalid)
                throw new Win32Exception(Marshal.GetLastWin32Error());

            StringBuilder result = new StringBuilder(32768);
            uint length = GetFinalPathNameByHandle(handle, result, (uint)result.Capacity, 0x2);
            if (length == 0 || length >= (uint)result.Capacity)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Unable to resolve the executable NT device path.");
            return result.ToString();
        }
    }
}
'@
$launcherNtPath = [Pac6NtPathResolver]::Resolve($pythonPath)
if ($launcherNtPath -notmatch '^\\Device\\HarddiskVolume[0-9]+\\') {
    throw 'The virtual-environment launcher did not resolve to a local NT device path.'
}
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { $_.Enabled })
if ($profiles.Count -eq 0) {
    throw 'Windows Firewall is disabled for every active profile.'
}

# Check effective policy so an applied Group Policy rule cannot hide either rule name.
$existingPrimary = Get-NetFirewallRule -PolicyStore ActiveStore -Name $ruleName -ErrorAction SilentlyContinue
$existingLauncher = Get-NetFirewallRule -PolicyStore ActiveStore -Name $launcherRuleName -ErrorAction SilentlyContinue
if ($null -ne $existingPrimary -or $null -ne $existingLauncher) {
    throw 'A PAC-6 interpreter firewall rule already exists on this runner.'
}

$interpreterCheck = "import sys; print(sys.version)"
& $pythonPath -E -s -c $interpreterCheck 2>$null | Out-Null
$interpreterExit = $LASTEXITCODE
if ($interpreterExit -ne 0) {
    throw 'The isolated Python interpreter failed its local execution check.'
}

# WFP records the executable image Windows started, which may differ from the venv launcher.
$processImageCode = @'
import ctypes
import json
import os
import sys
from ctypes import wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.GetCurrentProcess.argtypes = []
kernel32.GetCurrentProcess.restype = wintypes.HANDLE
kernel32.GetCurrentProcessId.argtypes = []
kernel32.GetCurrentProcessId.restype = wintypes.DWORD
kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

image_path = ctypes.create_unicode_buffer(32768)
image_length = wintypes.DWORD(len(image_path))
if not kernel32.QueryFullProcessImageNameW(
    kernel32.GetCurrentProcess(), 0, image_path, ctypes.byref(image_length)
):
    raise ctypes.WinError(ctypes.get_last_error())
process_id = int(kernel32.GetCurrentProcessId())
if process_id != os.getpid():
    raise RuntimeError("The OS process ID differs from os.getpid().")
print(json.dumps({
    "process_id": process_id,
    "process_image_path": image_path.value,
    "sys_executable": sys.executable,
}, separators=(",", ":")), flush=True)
'@
$imageProbeOutput = @(& $pythonPath -E -s -c $processImageCode 2>$null)
$imageProbeExit = $LASTEXITCODE
if ($imageProbeExit -ne 0) {
    throw 'The isolated Python process-image probe failed.'
}
try {
    $processImageReport = ([string]($imageProbeOutput | Select-Object -First 1)) | ConvertFrom-Json -ErrorAction Stop
} catch {
    throw 'The isolated Python process-image probe returned invalid evidence.'
}
if (
    [int]$processImageReport.process_id -le 0 -or
    [string]::IsNullOrWhiteSpace([string]$processImageReport.process_image_path) -or
    [IO.Path]::GetFullPath([string]$processImageReport.sys_executable) -ine [IO.Path]::GetFullPath($pythonPath)
) {
    throw 'The isolated Python process-image probe returned inconsistent identity evidence.'
}
$actualPythonPath = [IO.Path]::GetFullPath([string]$processImageReport.process_image_path)
$actualPythonNtPath = [Pac6NtPathResolver]::Resolve($actualPythonPath)
if ($actualPythonNtPath -notmatch '^\\Device\\HarddiskVolume[0-9]+\\') {
    throw 'The OS-reported Python process image did not resolve to a local NT device path.'
}
$launcherNeedsRule = [IO.Path]::GetFullPath($actualPythonPath) -ine [IO.Path]::GetFullPath($pythonPath)

$probeHost = '1.1.1.1'
$probePort = 443
$probeCode = $processImageCode.TrimEnd() + [Environment]::NewLine + @"
import socket
socket.create_connection(('$probeHost', $probePort), timeout=3).close()
"@
$baselineOutput = @(& $pythonPath -E -s -c $probeCode 2>$null)
$baselineProbeExit = $LASTEXITCODE
if ($baselineProbeExit -ne 0) {
    throw 'The pre-rule network probe failed, so outbound blocking cannot be verified.'
}
try {
    $baselineReport = ([string]($baselineOutput | Select-Object -First 1)) | ConvertFrom-Json -ErrorAction Stop
} catch {
    throw 'The pre-rule network probe returned invalid process-image evidence.'
}
if (
    [int]$baselineReport.process_id -le 0 -or
    [IO.Path]::GetFullPath([string]$baselineReport.process_image_path) -ine [IO.Path]::GetFullPath($actualPythonPath)
) {
    throw 'The pre-rule network probe used a different process image than the image probe.'
}

$auditSubcategory = '{0CCE9226-69AE-11D9-BED3-505054503030}'
$auditQuery = & auditpol.exe /get /subcategory:$auditSubcategory /r
if ($LASTEXITCODE -ne 0) {
    throw 'Unable to read the Filtering Platform Connection audit policy.'
}
$auditRows = @($auditQuery | ConvertFrom-Csv)
if ($auditRows.Count -ne 1) {
    throw 'The Filtering Platform Connection audit policy could not be identified.'
}
$priorAuditSetting = [string]$auditRows[0].'Inclusion Setting'
$priorFailureAudit = $priorAuditSetting -match '(?i)failure'
$priorSuccessAudit = $priorAuditSetting -match '(?i)success'
$auditChanged = $false
$probeExit = $null
$probeProcessId = $null
$verification = $null

try {
    if (-not $priorFailureAudit -or -not $priorSuccessAudit) {
        $auditChanged = $true
        & auditpol.exe /set /subcategory:$auditSubcategory /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw 'Unable to enable Filtering Platform Connection auditing.'
        }
    }

    $activeAuditQuery = & auditpol.exe /get /subcategory:$auditSubcategory /r
    if ($LASTEXITCODE -ne 0) {
        throw 'Unable to verify the Filtering Platform Connection audit policy.'
    }
    $activeAuditRows = @($activeAuditQuery | ConvertFrom-Csv)
    $activeAuditSetting = if ($activeAuditRows.Count -eq 1) {
        [string]$activeAuditRows[0].'Inclusion Setting'
    } else {
        ''
    }
    if ($activeAuditSetting -notmatch '(?i)failure' -or $activeAuditSetting -notmatch '(?i)success') {
        throw 'Filtering Platform Connection success and failure auditing are not enabled.'
    }

    New-NetFirewallRule `
        -Name $ruleName `
        -DisplayName 'PAC-6 block pinned Python outbound traffic' `
        -Direction Outbound `
        -Program $actualPythonPath `
        -Action Block `
        -Profile Any `
        -Enabled True | Out-Null

    $rule = Get-NetFirewallRule -Name $ruleName -PolicyStore ActiveStore
    $application = $rule | Get-NetFirewallApplicationFilter
    if ($rule.Enabled -ne 'True' -or $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block') {
        throw 'The PAC-6 process-image block rule is not enabled with the expected action.'
    }
    if (
        [IO.Path]::GetFullPath($application.Program) -ine [IO.Path]::GetFullPath($actualPythonPath) -or
        [Pac6NtPathResolver]::Resolve($application.Program) -ine $actualPythonNtPath
    ) {
        throw 'The PAC-6 process-image rule does not target the OS-reported consumer executable.'
    }
    $launcherFirewallRuleEvidence = $null
    if ($launcherNeedsRule) {
        New-NetFirewallRule `
            -Name $launcherRuleName `
            -DisplayName 'PAC-6 block pinned Python virtual-environment launcher' `
            -Direction Outbound `
            -Program $pythonPath `
            -Action Block `
            -Profile Any `
            -Enabled True | Out-Null

        $launcherRule = Get-NetFirewallRule -Name $launcherRuleName -PolicyStore ActiveStore
        $launcherApplication = $launcherRule | Get-NetFirewallApplicationFilter
        if (
            $launcherRule.Enabled -ne 'True' -or
            $launcherRule.Direction -ne 'Outbound' -or
            $launcherRule.Action -ne 'Block'
        ) {
            throw 'The PAC-6 virtual-environment launcher rule is not enabled with the expected action.'
        }
        if (
            [IO.Path]::GetFullPath($launcherApplication.Program) -ine [IO.Path]::GetFullPath($pythonPath) -or
            [Pac6NtPathResolver]::Resolve($launcherApplication.Program) -ine $launcherNtPath
        ) {
            throw 'The PAC-6 launcher rule does not target the virtual-environment executable.'
        }
        $launcherFirewallRuleEvidence = [ordered]@{
            name = $launcherRule.Name
            enabled = $launcherRule.Enabled -eq 'True'
            direction = $launcherRule.Direction
            action = $launcherRule.Action
            program = $launcherApplication.Program
            program_nt_path = $launcherNtPath
        }
    }

    $probeStarted = Get-Date
    $probeOutput = @(& $pythonPath -E -s -c $probeCode 2>$null)
    $probeExit = $LASTEXITCODE
    try {
        $probeReport = ([string]($probeOutput | Select-Object -First 1)) | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw 'The Python network probe did not report valid process-image evidence.'
    }
    $probeProcessId = [int]$probeReport.process_id
    if (
        $probeProcessId -le 0 -or
        [IO.Path]::GetFullPath([string]$probeReport.process_image_path) -ine [IO.Path]::GetFullPath($actualPythonPath)
    ) {
        throw 'The network probe process image differs from the verified consumer executable.'
    }
    if ($probeExit -eq 0) {
        try {
            $diagnosticEnded = Get-Date
            $successWfpEvents = @()
            try {
                $successWfpEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5156; StartTime = $probeStarted; EndTime = $diagnosticEnded } -MaxEvents 256 -ErrorAction Stop)
            } catch {
                if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') {
                    throw
                }
            }
            $successEventRows = @(
                foreach ($wfpEvent in $successWfpEvents) {
                    $eventXml = [xml]$wfpEvent.ToXml()
                    $fields = @{}
                    foreach ($field in $eventXml.Event.EventData.Data) {
                        $fields[[string]$field.Name] = [string]$field.InnerText
                    }
                    if ($fields['ProcessID'] -eq [string]$probeProcessId -and
                        $fields['DestAddress'] -eq $probeHost -and
                        $fields['DestPort'] -eq [string]$probePort) {
                        [ordered]@{
                            event_id = $wfpEvent.Id
                            process_id = $fields['ProcessID']
                            application = $fields['Application']
                            source_address = $fields['SourceAddress']
                            source_port = $fields['SourcePort']
                            destination_address = $fields['DestAddress']
                            destination_port = $fields['DestPort']
                            protocol = $fields['Protocol']
                            filter_runtime_id = $fields['FilterRTID']
                            filter_origin = $fields['FilterOrigin']
                            time_created_utc = $wfpEvent.TimeCreated.ToUniversalTime().ToString('o')
                        }
                    }
                }
            )
            $diagnostic = [ordered]@{
                windows = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber
                process_image_path = $actualPythonPath
                process_image_nt_path = $actualPythonNtPath
                launcher_program = $pythonPath
                launcher_program_nt_path = $launcherNtPath
                firewall_rule = [ordered]@{
                    name = $rule.Name
                    enabled = $rule.Enabled
                    direction = $rule.Direction
                    action = $rule.Action
                    profile = $rule.Profile
                    policy_store_source = $rule.PolicyStoreSource
                    policy_store_source_type = $rule.PolicyStoreSourceType
                    primary_status = $rule.PrimaryStatus
                    application_program = $application.Program
                }
                launcher_firewall_rule = $launcherFirewallRuleEvidence
                active_firewall_profiles = @(
                    Get-NetFirewallProfile -PolicyStore ActiveStore |
                        Select-Object Name, Enabled, DefaultOutboundAction, AllowLocalFirewallRules
                )
                probe_process_id = $probeProcessId
                probe_exit_status = $probeExit
                matching_success_events = $successEventRows
                audit_policy_before = $priorAuditSetting
                audit_policy_during_probe = $activeAuditSetting
            }
            Write-Output "PAC6_PREFLIGHT_DIAGNOSTIC=$($diagnostic | ConvertTo-Json -Compress -Depth 6)"
        } catch {
            try {
                $diagnosticErrorType = $_.Exception.GetType().FullName
                $diagnosticCommand = [string]$_.InvocationInfo.MyCommand.Name
                $allowedDiagnosticCommands = @('Get-WinEvent', 'Get-CimInstance', 'Get-NetFirewallProfile', 'ConvertTo-Json')
                if ($diagnosticCommand -notin $allowedDiagnosticCommands) {
                    $diagnosticCommand = 'Other'
                }
                $diagnosticErrorId = 'Other'
                if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') {
                    $diagnosticErrorId = 'NoMatchingEventsFound'
                }
                $diagnosticCategory = [string]$_.CategoryInfo.Category
                $diagnosticFailure = [ordered]@{
                    probe_process_id = $probeProcessId
                    probe_exit_status = $probeExit
                    diagnostic_collection_error_type = $diagnosticErrorType
                    diagnostic_collection_command = $diagnosticCommand
                    diagnostic_collection_error_id = $diagnosticErrorId
                    diagnostic_collection_category = $diagnosticCategory
                } | ConvertTo-Json -Compress -Depth 4
                Write-Output "PAC6_PREFLIGHT_DIAGNOSTIC=$diagnosticFailure"
            } catch {
                # Diagnostics are best-effort; the explicit isolation failure below remains authoritative.
            }
        }
        throw 'The Python network probe succeeded after the firewall rule was installed.'
    }

    $eventRows = @()
    $eventDeadline = [DateTime]::UtcNow.AddSeconds(5)
    $eventFile = Join-Path $env:RUNNER_TEMP 'pac6-wfp-events.json'
    $verifierPath = Join-Path $PSScriptRoot 'wfp_audit.py'
    do {
        $verificationEnded = Get-Date
        $eventRows = @(
            foreach ($wfpEvent in @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5157; StartTime = $probeStarted; EndTime = $verificationEnded } -MaxEvents 256 -ErrorAction SilentlyContinue)) {
                $eventXml = [xml]$wfpEvent.ToXml()
                $fields = @{}
                foreach ($field in $eventXml.Event.EventData.Data) {
                    $fields[[string]$field.Name] = [string]$field.InnerText
                }
                [ordered]@{
                    event_id = $wfpEvent.Id
                    process_id = $fields['ProcessID']
                    application = $fields['Application']
                    destination_address = $fields['DestAddress']
                    destination_port = $fields['DestPort']
                    protocol = $fields['Protocol']
                    filter_origin = $fields['FilterOrigin']
                    time_created_utc = $wfpEvent.TimeCreated.ToUniversalTime().ToString('o')
                }
            }
        )
        $eventsJson = ConvertTo-Json -InputObject $eventRows -AsArray -Compress -Depth 4
        [IO.File]::WriteAllText($eventFile, $eventsJson, [Text.UTF8Encoding]::new($false))
        $verificationOutput = & $pythonPath -E -s $verifierPath `
            --events $eventFile `
            --process-id $probeProcessId `
            --python-nt-path $actualPythonNtPath `
            --destination-address $probeHost `
            --destination-port $probePort `
            --firewall-rule-name $ruleName 2>$null
        $verificationExit = $LASTEXITCODE
        if ($verificationExit -eq 0) {
            $verification = ($verificationOutput -join [Environment]::NewLine) | ConvertFrom-Json
            break
        }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $eventDeadline)

    if ($null -eq $verification -or -not $verification.matched) {
        throw 'No matching Windows Filtering Platform block event confirmed the Python probe.'
    }
} finally {
    if ($auditChanged) {
        $restoreFailureAudit = if ($priorFailureAudit) { 'enable' } else { 'disable' }
        $restoreSuccessAudit = if ($priorSuccessAudit) { 'enable' } else { 'disable' }
        & auditpol.exe /set /subcategory:$auditSubcategory "/success:$restoreSuccessAudit" "/failure:$restoreFailureAudit" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw 'Unable to restore the prior Filtering Platform Connection audit policy.'
        }
        $restoredAuditQuery = & auditpol.exe /get /subcategory:$auditSubcategory /r
        if ($LASTEXITCODE -ne 0) {
            throw 'Unable to verify restoration of the Filtering Platform Connection audit policy.'
        }
        $restoredAuditRows = @($restoredAuditQuery | ConvertFrom-Csv)
        $restoredAuditSetting = if ($restoredAuditRows.Count -eq 1) {
            [string]$restoredAuditRows[0].'Inclusion Setting'
        } else {
            ''
        }
        if (
            ($restoredAuditSetting -match '(?i)success') -ne $priorSuccessAudit -or
            ($restoredAuditSetting -match '(?i)failure') -ne $priorFailureAudit
        ) {
            throw 'The Filtering Platform Connection audit policy was not restored to its prior state.'
        }
    }
}

$evidence = [ordered]@{
    rule_name = $ruleName
    program = $actualPythonPath
    program_nt_path = $actualPythonNtPath
    process_image_path = $actualPythonPath
    launcher_program = $pythonPath
    launcher_program_nt_path = $launcherNtPath
    launcher_firewall_rule = $launcherFirewallRuleEvidence
    direction = 'Outbound'
    action = 'Block'
    enabled = $true
    active_firewall_profiles = @($profiles | ForEach-Object { $_.Name })
    interpreter_check_exit_status = $interpreterExit
    baseline_network_probe_exit_status = $baselineProbeExit
    audit_subcategory = $auditSubcategory
    failure_auditing_previously_enabled = $priorFailureAudit
    success_auditing_previously_enabled = $priorSuccessAudit
    probe_process_id = $probeProcessId
    probe_address = $probeHost
    probe_port = $probePort
    probe_endpoint = "${probeHost}:$probePort"
    network_probe_exit_status = $probeExit
    network_probe_result = 'blocked-by-matching-wfp-event'
    wfp_block_event = $verification.matching_event
}
$evidence | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $EvidencePath -Encoding utf8
Add-Content -LiteralPath $env:GITHUB_ENV -Value 'PAC6_ISOLATION_VERIFIED=1'
Add-Content -LiteralPath $env:GITHUB_ENV -Value "PAC6_EGRESS_RULE=$ruleName"
Add-Content -LiteralPath $env:GITHUB_ENV -Value "PAC6_EGRESS_PROGRAM=$actualPythonPath"
Write-Output 'Python outbound block installed and verified.'
