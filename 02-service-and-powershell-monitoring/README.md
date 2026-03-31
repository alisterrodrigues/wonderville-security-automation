# Service & PowerShell Activity Monitoring — Wonderville IT

<p align="center">
  <img src="https://img.shields.io/badge/Language-PowerShell_5.1%2B-informational?style=for-the-badge&logo=powershell&logoColor=white" />
  <img src="https://img.shields.io/badge/Service_Monitor-Baseline_%2B_Anomaly_Scan-blue?style=for-the-badge" />
  <img src="https://img.shields.io/badge/PS_Monitor-ScriptBlock_%2B_4688_Detection-red?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Scheduling-Task_Scheduler_(SYSTEM)-orange?style=for-the-badge" />
</p>

---

## What This Does

Two PowerShell automation scripts that give Wonderville's IT team continuous host-level visibility into Windows service integrity and PowerShell execution activity — running every 15 minutes as scheduled tasks under the SYSTEM account.

| Script | Modes | Output |
|---|---|---|
| `Monitor-CriticalServices.ps1` | `InitBaseline` → `Scan` → `Schedule` | `baseline_services.json`, `services_scan_*.csv`, `services_alerts_*.csv/.json` |
| `Monitor-PowerShellActivity.ps1` | `EnableLogging` → `Collect` → `Schedule` | `PSMon_*.csv`, `PSMon_*.json` |

---

## Scripts

### `Monitor-CriticalServices.ps1`

Three-mode script for Windows service integrity monitoring:

**`-Mode InitBaseline`**
Captures a snapshot of all Windows services including binary path, SHA-256 hash, Authenticode signature status, start mode, and process ID. Saves to `baseline_services.json` and a timestamped CSV.

```powershell
.\Monitor-CriticalServices.ps1 -Mode InitBaseline
```

**`-Mode Scan`**
Compares current service state against the baseline. Flags any service with:
- `NewService` — not present in baseline
- `BinaryPathChanged` — executable path changed since baseline
- `HashChanged` — SHA-256 of binary changed
- `StartModeChanged` — start mode changed (e.g., Manual → Auto)
- `AutoButStopped` — set to Automatic but not running
- `SuspiciousPath` — binary in `Users\`, `AppData\`, `Temp\`, `Downloads\`, etc.
- `UnsignedOrBadSig` — Authenticode signature invalid or absent
- `ResourceHeavy` — CPU > 30% or memory > 500 MB

```powershell
.\Monitor-CriticalServices.ps1 -Mode Scan
```

**`-Mode Schedule`**
Registers a Task Scheduler job (`Wonderville-CriticalServices`) running Scan mode every 15 minutes under the SYSTEM account at HIGHEST privilege level.

```powershell
.\Monitor-CriticalServices.ps1 -Mode Schedule
```

---

### `Monitor-PowerShellActivity.ps1`

Three-mode script for PowerShell execution monitoring and suspicious command detection:

**`-Mode EnableLogging`**
Enables ScriptBlock logging (Event IDs 4103/4104) and Module logging via registry keys. Enables 4688 process creation with command-line auditing via `auditpol`.

```powershell
.\Monitor-PowerShellActivity.ps1 -Mode EnableLogging
```

**`-Mode Collect`**
Parses PowerShell Operational log (4103, 4104, 4105, 4106) and Security log (4688) for the past 7 days. For each event:
- Checks against a regex pattern for known attack indicators: `-EncodedCommand`, `Invoke-Expression` / `IEX`, `FromBase64String`, `DownloadString`, `New-Object Net.WebClient`, `Add-MpPreference -Exclusion`, `rundll32.exe`, `regsvr32.exe`, `mshta.exe`
- Decodes base64 `-EncodedCommand` payloads automatically
- Sets `Suspicious=1` and records the matched indicator

Outputs to timestamped `PSMon_*.csv` and `PSMon_*.json`.

```powershell
.\Monitor-PowerShellActivity.ps1 -Mode Collect
```

**`-Mode Schedule`**
Registers a Task Scheduler job (`Wonderville-PSMon`) running Collect mode every 15 minutes under the SYSTEM account.

```powershell
.\Monitor-PowerShellActivity.ps1 -Mode Schedule
```

---

## Validated Results

### Service Monitor

Scan correctly flagged:
- `UnsignedOrBadSig` on third-party services (QEMU Guest Agent, SPICE VDAgent, webdav proxy, WinDefend) — investigated and documented
- `AutoButStopped` on `edgeupdate` and `sppsvc` — expected behavior for these services
- `ResourceHeavy` on `WinDefend` (Windows Defender, 215 MB working set) — validated as benign

### PowerShell Activity Monitor

Simulated suspicious command correctly detected:
```powershell
powershell.exe -NoProfile -EncodedCommand SQBlAHgAIAAoACcAaABlAGwAbABvACcAKQ==
```
Decodes to: `IEX ('hello')`

PSMon CSV shows: `Suspicious=1`, `Indicator=-EncodedCommand`, `Decoded=IEX ('hello')`

Event Viewer confirms Event ID 4104 entry with matching timestamp and decoded script block content.

---

## Full Technical Report

> **[→ Read the Full Report](./report.md)**

---

*Alister A. Rodrigues. Tested on Windows Server 2022 in an isolated virtual environment (LAN B: 10.16.21.0/24). Requires administrative privileges.*
