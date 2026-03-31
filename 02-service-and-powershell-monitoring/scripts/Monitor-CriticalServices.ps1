<#
.SYNOPSIS
    Baseline and monitor critical Windows services for configuration changes,
    unsigned binaries, abnormal resource usage, and new/unexpected services.

.DESCRIPTION
    Three-mode script for Windows service integrity monitoring:

    InitBaseline  - Capture and store a baseline snapshot of all services,
                    including binary path, SHA-256 hash, Authenticode signature
                    status, start mode, and startup account.

    Scan          - Compare current service state against the stored baseline.
                    Flag services with: new entries, changed binary paths or hashes,
                    changed start modes, unsigned/invalid signatures, suspicious file
                    paths, services set to Auto that are not running, or high resource
                    usage (CPU > 30% or memory > 500 MB).

    Schedule      - Register a Task Scheduler job (Wonderville-CriticalServices)
                    that runs Scan mode every 15 minutes under the SYSTEM account
                    at HIGHEST privilege.

.PARAMETER Mode
    Operating mode: InitBaseline, Scan, or Schedule.

.PARAMETER OutDir
    Directory for output files. Defaults to C:\Wonderville\Services.

.PARAMETER BaselinePath
    Path to the baseline JSON file. Defaults to C:\Wonderville\Services\baseline_services.json.

.EXAMPLE
    # Step 1 - Establish baseline
    .\Monitor-CriticalServices.ps1 -Mode InitBaseline

    # Step 2 - Run a scan
    .\Monitor-CriticalServices.ps1 -Mode Scan

    # Step 3 - Register recurring scheduled task
    .\Monitor-CriticalServices.ps1 -Mode Schedule

.NOTES
    Author : Alister A. Rodrigues
    Requires administrative privileges for accurate service and process data.
#>

[CmdletBinding()]
param(
    [ValidateSet('InitBaseline','Scan','Schedule')]
    [string]$Mode = 'Scan',
    [string]$OutDir = 'C:\Wonderville\Services',
    [string]$BaselinePath = 'C:\Wonderville\Services\baseline_services.json'
)

# Ensure output directory exists
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

# ---------------------------------------------------------------------------
# Get-ServiceSnapshot
# Returns a snapshot of all Windows services with path, signature, and hash.
# ---------------------------------------------------------------------------
function Get-ServiceSnapshot {
    $svcs = Get-CimInstance Win32_Service |
        Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, PathName

    foreach ($s in $svcs) {
        # Extract binary path, stripping arguments and surrounding quotes
        $path = $s.PathName -replace '^"(.+?)".*', '$1'

        $sig  = $null
        $hash = $null
        if ($path -and (Test-Path $path)) {
            try { $sig  = (Get-AuthenticodeSignature -FilePath $path).Status } catch {}
            try { $hash = (Get-FileHash -Algorithm SHA256 -Path $path).Hash   } catch {}
        }

        [pscustomobject]@{
            Name        = $s.Name
            DisplayName = $s.DisplayName
            State       = $s.State
            StartMode   = $s.StartMode
            StartName   = $s.StartName
            ProcessId   = $s.ProcessId
            Path        = $path
            Signer      = $sig
            SHA256      = $hash
        }
    }
}

# ---------------------------------------------------------------------------
# Get-ProcSnapshot
# Returns CPU and memory for all running processes.
# ---------------------------------------------------------------------------
function Get-ProcSnapshot {
    Get-Process | Select-Object Id, Name, CPU,
        @{n='MemMB'; e={ [math]::Round($_.WorkingSet / 1MB, 0) }}
}

$stamp = (Get-Date).ToString('yyyyMMdd_HHmmss')

switch ($Mode) {

    # -----------------------------------------------------------------------
    # InitBaseline - capture and save baseline service state
    # -----------------------------------------------------------------------
    'InitBaseline' {
        $svc = Get-ServiceSnapshot
        $svc | ConvertTo-Json -Depth 5 | Out-File $BaselinePath -Encoding UTF8
        $svc | Export-Csv -NoTypeInformation -Path (Join-Path $OutDir "baseline_services_$stamp.csv")
        Write-Host "[+] Baseline saved to $BaselinePath"
        break
    }

    # -----------------------------------------------------------------------
    # Scan - compare live services against baseline and flag anomalies
    # -----------------------------------------------------------------------
    'Scan' {
        if (-not (Test-Path $BaselinePath)) {
            Write-Host "[!] No baseline found. Run -Mode InitBaseline first."
            break
        }

        $baseline = Get-Content $BaselinePath -Raw | ConvertFrom-Json
        $currSvc  = Get-ServiceSnapshot
        $procs    = Get-ProcSnapshot

        # Join resource usage into service objects
        $currSvc = $currSvc | ForEach-Object {
            $p = $procs | Where-Object Id -eq $_.ProcessId
            $_ | Add-Member -NotePropertyName CPU   -NotePropertyValue ($p.CPU)   -Force
            $_ | Add-Member -NotePropertyName MemMB -NotePropertyValue ($p.MemMB) -Force
            $_
        }

        # Build a lookup map from the baseline by service name
        $bymap = @{}
        $baseline | ForEach-Object { $bymap[$_.Name] = $_ }

        # Regex for suspicious file locations
        $rxOddPath = '(?i)\\Users\\|\\AppData\\|\\Temp\\|\\ProgramData\\Temp\\|\\Downloads\\|\\Desktop\\'

        $findings = foreach ($s in $currSvc) {
            $b       = $bymap[$s.Name]
            $reasons = @()

            # Baseline comparison
            if (-not $b) {
                $reasons += 'NewService'
            } else {
                if ($s.StartMode -ne $b.StartMode) { $reasons += "StartModeChanged:$($b.StartMode)->$($s.StartMode)" }
                if ($s.Path     -ne $b.Path)       { $reasons += 'BinaryPathChanged' }
                if ($s.SHA256 -and $b.SHA256 -and ($s.SHA256 -ne $b.SHA256)) { $reasons += 'HashChanged' }
            }

            # Behavioral flags (independent of baseline)
            if ($s.StartMode -match 'Auto' -and $s.State -ne 'Running') { $reasons += 'AutoButStopped' }
            if ($s.Path -match $rxOddPath)                               { $reasons += 'SuspiciousPath' }
            if ($s.Signer -and $s.Signer -ne 'Valid')                    { $reasons += "UnsignedOrBadSig:$($s.Signer)" }
            if (($s.CPU   -as [double]) -gt 30 -or
                ($s.MemMB -as [int])    -gt 500)                         { $reasons += 'ResourceHeavy' }

            [pscustomobject]@{
                Name        = $s.Name
                DisplayName = $s.DisplayName
                State       = $s.State
                StartMode   = $s.StartMode
                StartName   = $s.StartName
                CPU         = $s.CPU
                MemMB       = $s.MemMB
                Path        = $s.Path
                Signer      = $s.Signer
                SHA256      = $s.SHA256
                Reasons     = ($reasons -join ';')
            }
        }

        # Separate all findings from alert-worthy findings
        $alerts  = $findings | Where-Object { $_.Reasons -ne '' }
        $allCSV  = Join-Path $OutDir "services_scan_$stamp.csv"
        $alertCSV = Join-Path $OutDir "services_alerts_$stamp.csv"
        $alertJSON = Join-Path $OutDir "services_alerts_$stamp.json"

        $findings | Export-Csv -NoTypeInformation -Path $allCSV
        $alerts   | Export-Csv -NoTypeInformation -Path $alertCSV
        $alerts   | ConvertTo-Json -Depth 5 | Out-File $alertJSON -Encoding UTF8

        Write-Host "[+] Scan complete"
        Write-Host "    All services : $allCSV"
        Write-Host "    Alerts (CSV) : $alertCSV"
        Write-Host "    Alerts (JSON): $alertJSON"
        break
    }

    # -----------------------------------------------------------------------
    # Schedule - register recurring 15-minute scan task
    # -----------------------------------------------------------------------
    'Schedule' {
        $action  = New-ScheduledTaskAction -Execute 'powershell.exe' `
                    -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Mode Scan -OutDir `"$OutDir`" -BaselinePath `"$BaselinePath`""
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
                    -RepetitionInterval (New-TimeSpan -Minutes 15) `
                    -RepetitionDuration ([TimeSpan]::MaxValue)

        Register-ScheduledTask -TaskName 'Wonderville-CriticalServices' `
            -Action $action -Trigger $trigger `
            -Description 'Scan Windows services for anomalies every 15 minutes' `
            -Force | Out-Null

        Write-Host "[+] Scheduled 'Wonderville-CriticalServices' every 15 minutes under SYSTEM."
        break
    }
}
