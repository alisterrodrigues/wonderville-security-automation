<#
.SYNOPSIS
    Enable and collect PowerShell and Security event logs to detect encoded or
    obfuscated PowerShell commands, suspicious process creation, and script abuse.

.DESCRIPTION
    Three-mode script for PowerShell activity monitoring:

    EnableLogging - Enables ScriptBlock logging (4103/4104) and Module logging
                    via registry. Enables 4688 process creation with command-line
                    auditing via auditpol.

    Collect       - Parses PowerShell Operational (4103-4106) and Security (4688)
                    logs for the past N days. Decodes base64 -EncodedCommand
                    payloads. Flags events matching known attack patterns.
                    Outputs timestamped CSV and JSON.

    Schedule      - Registers a Task Scheduler job (Wonderville-PSMon) running
                    Collect mode every 15 minutes under the SYSTEM account.

.PARAMETER Mode
    Operating mode: EnableLogging, Collect, or Schedule.

.PARAMETER OutDir
    Output directory for collected logs. Defaults to C:\Wonderville\PSMon.

.PARAMETER Days
    Number of days back to collect events. Defaults to 7.

.EXAMPLE
    # Step 1 - Enable logging (run once, requires admin)
    .\Monitor-PowerShellActivity.ps1 -Mode EnableLogging

    # Step 2 - Collect and analyze events
    .\Monitor-PowerShellActivity.ps1 -Mode Collect

    # Step 3 - Register recurring scheduled task
    .\Monitor-PowerShellActivity.ps1 -Mode Schedule

.NOTES
    Author : Alister A. Rodrigues
    Requires administrative privileges. EnableLogging writes registry keys
    under HKLM and modifies audit policy — run once on each target host.
#>

[CmdletBinding()]
param(
    [ValidateSet('EnableLogging','Collect','Schedule')]
    [string]$Mode = 'Collect',
    [string]$OutDir = 'C:\Wonderville\PSMon',
    [int]$Days = 7
)

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$since = (Get-Date).AddDays(-1 * $Days)
$stamp = (Get-Date).ToString('yyyyMMdd_HHmmss')

# ---------------------------------------------------------------------------
# Suspicious pattern regex
# Matches common PowerShell-based attack techniques:
#   -EncodedCommand / -enc, Invoke-Expression / IEX, FromBase64String,
#   DownloadString, New-Object Net.WebClient, iwr/wget (web requests),
#   Add-MpPreference -Exclusion (AV bypass), rundll32/regsvr32/mshta (LOLBins)
# ---------------------------------------------------------------------------
$rxBad = '(?i)(-enc(?:odedcommand)?\b|\binvoke-expression\b|\biex\b|\bfrombase64string\b|downloadstring|new-object\s+net\.webclient|iwr\s|wget\s|add-mppreference\s+-exclusion|rundll32\.exe|regsvr32\.exe|mshta\.exe)'

# ---------------------------------------------------------------------------
# Enable-PSLogging
# Sets registry keys for ScriptBlock and Module logging.
# ---------------------------------------------------------------------------
function Enable-PSLogging {
    $sbPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    $mlPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'

    New-Item -Path $sbPath -Force | Out-Null
    New-ItemProperty -Path $sbPath -Name EnableScriptBlockLogging -Value 1 -PropertyType DWord -Force | Out-Null

    New-Item -Path $mlPath -Force | Out-Null
    New-ItemProperty -Path $mlPath -Name EnableModuleLogging -Value 1  -PropertyType DWord  -Force | Out-Null
    New-ItemProperty -Path $mlPath -Name ModuleNames         -Value '*' -PropertyType String -Force | Out-Null
}

# ---------------------------------------------------------------------------
# Enable-4688CmdLine
# Enables process creation auditing with command-line capture.
# ---------------------------------------------------------------------------
function Enable-4688CmdLine {
    cmd /c 'auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable' | Out-Null

    $auditPath = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
    New-Item -Path $auditPath -Force | Out-Null
    New-ItemProperty -Path $auditPath -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force | Out-Null
}

# ---------------------------------------------------------------------------
# Decode-IfBase64
# Extracts and decodes a -EncodedCommand argument if present.
# Returns $null if no encoded command is found.
# ---------------------------------------------------------------------------
function Decode-IfBase64 ($s) {
    try {
        if ($null -ne $s -and $s -match '(?i)(?:^|\s)-enc(?:odedcommand)?\s+([A-Za-z0-9+/=]+)') {
            $bytes = [Convert]::FromBase64String($Matches[1])
            return [Text.Encoding]::Unicode.GetString($bytes)
        }
    } catch {}
    $null
}

# ---------------------------------------------------------------------------
# Get-4688CommandLine
# Extracts the CommandLine field from a Security 4688 event.
# Handles template differences across Windows versions.
# ---------------------------------------------------------------------------
function Get-4688CommandLine ([System.Diagnostics.Eventing.Reader.EventRecord]$Event) {
    try {
        $p    = $Event.Properties
        $cand = @($p[9].Value, $p[8].Value, $null) | Where-Object { $_ }
        if ($cand[0]) { return [string]$cand[0] }
    } catch {}
    try {
        $xml = [xml]$Event.ToXml()
        ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'CommandLine' }).'#text'
    } catch { $null }
}

switch ($Mode) {

    # -----------------------------------------------------------------------
    # EnableLogging - one-time setup on target host
    # -----------------------------------------------------------------------
    'EnableLogging' {
        Enable-PSLogging
        Enable-4688CmdLine
        Write-Host '[+] ScriptBlock/Module logging and 4688 command-line auditing enabled.'
        break
    }

    # -----------------------------------------------------------------------
    # Collect - parse logs and flag suspicious activity
    # -----------------------------------------------------------------------
    'Collect' {
        $rows = @()

        # PowerShell Operational log (4103, 4104, 4105, 4106)
        $idsPS = 4103, 4104, 4105, 4106
        try {
            $psEvents = Get-WinEvent -FilterHashtable @{
                LogName   = 'Microsoft-Windows-PowerShell/Operational'
                Id        = $idsPS
                StartTime = $since
            }
        } catch { $psEvents = @() }

        foreach ($e in $psEvents) {
            $msg      = $e.Message
            $decoded  = Decode-IfBase64 $msg
            $hit      = ($msg -match $rxBad) -or ($decoded -and $decoded -match $rxBad)
            $indicator = ''
            if ($msg -match $rxBad)                          { $indicator = $Matches[0] }
            elseif ($decoded -and $decoded -match $rxBad)    { $indicator = $Matches[0] }

            $rows += [pscustomobject]@{
                TimeCreated = $e.TimeCreated
                EventId     = $e.Id
                LogName     = 'PS-Operational'
                Suspicious  = [int]$hit
                Indicator   = $indicator
                Decoded     = if ($decoded) { $decoded -replace '\s+', ' ' -replace '[\x00-\x1F]', '' } else { '' }
            }
        }

        # Security log process creation (4688)
        try {
            $sec4688 = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $since }
        } catch { $sec4688 = @() }

        foreach ($e in $sec4688) {
            $newproc = $e.Properties[5].Value
            $cmdline = Get-4688CommandLine $e
            if (-not $cmdline) { $cmdline = '' }

            $rows += [pscustomobject]@{
                TimeCreated = $e.TimeCreated
                EventId     = 4688
                LogName     = 'Security'
                Suspicious  = [int]($cmdline -match $rxBad -or $newproc -match $rxBad)
                Indicator   = if ($cmdline -match $rxBad) { $Matches[0] } elseif ($newproc -match $rxBad) { $Matches[0] } else { '' }
                Decoded     = if ($decoded = Decode-IfBase64 $cmdline) { $decoded } else { '' }
            }
        }

        # Sort by time and export
        $rows = $rows | Sort-Object TimeCreated
        $csv  = Join-Path $OutDir "PSMon_$stamp.csv"
        $json = Join-Path $OutDir "PSMon_$stamp.json"

        $rows | Export-Csv    -NoTypeInformation -Path $csv
        $rows | ConvertTo-Json -Depth 4          | Out-File $json -Encoding UTF8

        Write-Host "[+] Wrote $csv"
        Write-Host "[+] Wrote $json"
        break
    }

    # -----------------------------------------------------------------------
    # Schedule - register recurring 15-minute collection task
    # -----------------------------------------------------------------------
    'Schedule' {
        $taskName = 'Wonderville-PSMon'
        $psFile   = $PSCommandPath
        $tr = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + $psFile + '" -Mode Collect -OutDir "' + $OutDir + '" -Days ' + $Days

        cmd /c ('schtasks /Create /TN "{0}" /SC MINUTE /MO 15 /TR "{1}" /RU "SYSTEM" /RL HIGHEST /F' -f $taskName, $tr) | Out-Null
        Write-Host "[+] Scheduled '$taskName' every 15 minutes under SYSTEM."
        break
    }
}
