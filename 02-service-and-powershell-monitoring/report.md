# Automated Monitoring of Critical Windows Services and PowerShell Activity — Wonderville IT

**Prepared by:** Alister A. Rodrigues
**Environment:** Wonderville Town Hall IT Infrastructure — LAN B (10.16.21.0/24)
**Tools:** PowerShell 5.1+, WMI/CIM, Windows Event Log, Authenticode, Task Scheduler

---

## Executive Summary

The Town of Wonderville faces growing cybersecurity risks driven by ransomware campaigns increasingly targeting public-sector organizations. This engagement delivers two automated PowerShell monitoring solutions that strengthen host-level defense across the town's Windows Server environment without requiring any commercial tooling or agent installation.

The first automation — `Monitor-CriticalServices.ps1` — establishes a trusted baseline of all running Windows services and continuously compares live service state against that baseline, flagging unauthorized new services, binary path or hash changes, unsigned executables, suspicious file locations, and resource-heavy processes.

The second automation — `Monitor-PowerShellActivity.ps1` — enables ScriptBlock and Module logging, then periodically collects and analyzes PowerShell Operational and Security event logs, decoding any base64-encoded commands and flagging known attack patterns including `-EncodedCommand`, `Invoke-Expression`, `DownloadString`, and LOLBin references.

Both solutions run as scheduled tasks under the SYSTEM account at 15-minute intervals, providing continuous background monitoring without manual intervention. All outputs are written in structured CSV and JSON formats designed for direct ingestion into a SIEM when centralization becomes a priority.

---

## Network Topology

```
Internet (Public Access)
    │
    ▼
[VPN: 192.168.90.200:8006 — Cisco VPN + Duo 2FA]
    │
    ▼
[Proxmox Router + Firewall + NAT]
    │
    ├──── LAN A: 10.16.20.0/24  (GW: 10.16.20.250)
    │       ├── Windows Server 2022 NIC A   10.16.20.21
    │       └── Windows 11 Workstation      10.16.20.22
    │
    └──── LAN B: 10.16.21.0/24  (GW: 10.16.21.250)  ← this engagement
            ├── Windows Server 2022 NIC B   10.16.21.21
            └── Ubuntu 22.04 LTS            10.16.21.23
```

Both scripts were implemented and tested on the Windows Server 2022 instance in LAN B. All outputs were written to `C:\Wonderville\` on that host.

---

## Task 1 — Critical Services Monitoring

### Objective

Automate detection of irregular or potentially malicious service activity on the Windows Server host. Target scenarios:
- Services unexpectedly added or altered after a known-good baseline
- Legitimate services consuming excessive CPU or memory (potential malware masquerading as system processes)
- Unsigned executables or services running from suspicious file locations (user profiles, temp directories, downloads)

### Implementation

`Monitor-CriticalServices.ps1` operates in three modes designed to be run in sequence:

**InitBaseline**

Captures a snapshot of all Windows services using `Get-CimInstance Win32_Service`. For each service, it extracts:
- Name, DisplayName, State, StartMode, StartName (startup account), ProcessId
- Binary path (stripped of arguments and surrounding quotes)
- Authenticode signature status via `Get-AuthenticodeSignature`
- SHA-256 hash via `Get-FileHash`

Saves the full snapshot to `baseline_services.json` (machine-readable) and `baseline_services_<timestamp>.csv` (human-readable archive).

```powershell
.\Monitor-CriticalServices.ps1 -Mode InitBaseline
# Output: [+] Baseline saved to C:\Wonderville\Services\baseline_services.json
```

**Scan**

Loads the baseline JSON, captures a fresh service snapshot, and joins it with live process resource usage from `Get-Process`. For each service, it evaluates seven flag conditions:

| Flag | Condition |
|---|---|
| `NewService` | Service name not present in baseline |
| `BinaryPathChanged` | Binary path differs from baseline |
| `HashChanged` | SHA-256 of binary differs from baseline |
| `StartModeChanged` | Start mode changed (records old→new) |
| `AutoButStopped` | StartMode matches `Auto` but State is not `Running` |
| `SuspiciousPath` | Binary path contains `\Users\`, `\AppData\`, `\Temp\`, `\Downloads\`, or `\Desktop\` |
| `UnsignedOrBadSig` | Authenticode status is not `Valid` |
| `ResourceHeavy` | CPU > 30% or working set > 500 MB |

Services with any flags are written to `services_alerts_<timestamp>.csv` and `services_alerts_<timestamp>.json`. All services (flagged and clean) are written to `services_scan_<timestamp>.csv`.

```powershell
.\Monitor-CriticalServices.ps1 -Mode Scan
```

**Schedule**

Registers `Wonderville-CriticalServices` in Task Scheduler to run Scan mode every 15 minutes under the SYSTEM account at HIGHEST privilege level. Uses `RepetitionDuration = [TimeSpan]::MaxValue` so the schedule persists indefinitely.

```powershell
.\Monitor-CriticalServices.ps1 -Mode Schedule
# Output: [+] Scheduled 'Wonderville-CriticalServices' every 15 minutes under SYSTEM.
```

### Findings

The initial baseline was established on the Windows Server 2022 host. The subsequent scan produced the following alert categories:

**`UnsignedOrBadSig` flags:**

| Service | Reason |
|---|---|
| BalloonService (QEMU Guest Agent) | `UnknownError` — binary from QEMU Hypervisor Tools, not in Windows trust store |
| QEMU-GA (QEMU Guest Agent) | `NotSigned` — open-source virtualization tool |
| space-webdav (Space WebDAV Proxy) | `NotSigned` — third-party SPICE component |
| WinDefend (Microsoft Defender Antivirus) | `UnknownError` — investigation confirmed false positive due to driver-level signing complexity |

All investigated and validated as benign for this environment. The flags are correct behavior — these services genuinely have non-standard or absent signatures, which is exactly the condition the script is designed to surface.

**`AutoButStopped` flags:**

| Service | Expected? |
|---|---|
| edgeupdate (Microsoft Edge Update) | Yes — update service only runs on demand |
| sppsvc (Software Protection Platform) | Yes — runs periodically, not continuously |

**`ResourceHeavy` flag:**

| Service | CPU | Memory | Assessment |
|---|---|---|---|
| WinDefend | 0.36% | 215 MB | Benign — Windows Defender expected to maintain a larger working set |

### Scheduled Task Verification

```
TaskName  : \Wonderville-CriticalServices
Run As    : SYSTEM
Repeat    : Every 15 minutes
Status    : Ready
Task To Run: powershell.exe -NoProfile -ExecutionPolicy Bypass -File
             C:\Wonderville\Monitor-CriticalServices.ps1 -Mode Scan
```

---

## Task 2 — PowerShell Activity Monitoring

### Objective

PowerShell is the most commonly abused administrative tool in Windows environments — used in living-off-the-land attacks, fileless malware delivery, credential harvesting, and lateral movement. This automation enables comprehensive PowerShell event logging and periodically collects and analyzes those logs, automatically flagging commands matching known attack patterns.

### Implementation

`Monitor-PowerShellActivity.ps1` operates in three modes:

**EnableLogging**

Writes registry keys to enable ScriptBlock logging and Module logging at the PowerShell engine level:

```
HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
  EnableScriptBlockLogging = 1

HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging
  EnableModuleLogging = 1
  ModuleNames = *
```

Enables 4688 process creation auditing with command-line capture via `auditpol`:

```
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
HKLM:\...\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled = 1
```

After `EnableLogging`, the following event IDs are captured in `Microsoft-Windows-PowerShell/Operational`:
- **4103** — Module logging (pipeline execution details)
- **4104** — ScriptBlock logging (script block text, including decoded content)
- **4105/4106** — Script start/stop

```powershell
.\Monitor-PowerShellActivity.ps1 -Mode EnableLogging
# Output: [+] ScriptBlock/Module logging and 4688 command-line auditing enabled.
```

**Collect**

Retrieves PS-Operational events (4103–4106) and Security log 4688 events for the past 7 days. For each event:

1. Checks message text against the attack pattern regex
2. If an `-EncodedCommand` argument is present, decodes it from Unicode base64 and checks the decoded content
3. Sets `Suspicious=1` if any pattern matches
4. Records the matched indicator string in the `Indicator` field
5. Records decoded command text in the `Decoded` field

**Attack patterns detected:**

| Pattern | Technique |
|---|---|
| `-enc` / `-EncodedCommand` | Command obfuscation |
| `Invoke-Expression` / `IEX` | Dynamic code execution |
| `FromBase64String` | Payload decoding |
| `DownloadString` | Remote code retrieval |
| `New-Object Net.WebClient` | HTTP-based download |
| `iwr` / `wget` | Web request shortcuts |
| `Add-MpPreference -Exclusion` | AV exclusion bypass |
| `rundll32.exe` | LOLBin execution |
| `regsvr32.exe` | COM-based LOLBin |
| `mshta.exe` | HTA/script execution |

Output format (`PSMon_<timestamp>.csv`):

| TimeCreated | EventId | LogName | Suspicious | Indicator | Decoded |
|---|---|---|---|---|---|
| 2025-10-30 16:11:08 | 4104 | PS-Operational | 1 | -EncodedCommand | IEX ('hello') |

```powershell
.\Monitor-PowerShellActivity.ps1 -Mode Collect
# Output:
# [+] Wrote C:\Wonderville\PSMon\PSMon_20251030_161225.csv
# [+] Wrote C:\Wonderville\PSMon\PSMon_20251030_161225.json
```

**Schedule**

Registers `Wonderville-PSMon` in Task Scheduler to run Collect mode every 15 minutes under SYSTEM.

```powershell
.\Monitor-PowerShellActivity.ps1 -Mode Schedule
```

### Validation

**Benign command logged (no flag):**
```powershell
Write-Output 'hello'
# PSMon: Suspicious=0, Indicator=''
```

**Simulated encoded attack command:**
```powershell
powershell.exe -NoProfile -EncodedCommand SQBlAHgAIAAoACcAaABlAGwAbABvACcAKQ==
# Decoded: IEX ('hello')
# PSMon: Suspicious=1, Indicator=-EncodedCommand, Decoded=IEX ('hello')
```

Event Viewer confirmed Event ID 4104 in `Microsoft-Windows-PowerShell/Operational` with matching timestamp and ScriptBlock content. The CSVView screenshot confirms `Suspicious=1` in row 101 at 4:11:08 PM against all surrounding 4688 Security log entries showing `Suspicious=0`.

### Scheduled Task Verification

```
TaskName  : \Wonderville-PSMon
Run As    : SYSTEM
Repeat    : Every 15 minutes
Status    : Ready
Task To Run: powershell.exe -NoProfile -ExecutionPolicy Bypass -File
             C:\Wonderville\Monitor-PowerShellActivity.ps1 -Mode Collect
```

---

## Evidence Summary

| Evidence | File / Output | Purpose |
|---|---|---|
| Baseline | `baseline_services.json` | Trusted service reference for all subsequent scans |
| Service scan | `services_scan_*.csv` | Complete service inventory per run |
| Service alerts | `services_alerts_*.csv`, `services_alerts_*.json` | Flagged anomalies with reason codes |
| PS activity | `PSMon_*.csv`, `PSMon_*.json` | PowerShell event log with suspicious flag and decoded content |
| Scheduled tasks | `schtasks /Query` output | Confirms automation persistence under SYSTEM |

---

## Recommendations

### Deploy Service Monitoring Across All Windows Hosts

The `Monitor-CriticalServices.ps1` script should be deployed on all critical Windows servers and workstations, with each system maintaining its own current baseline. The 15-minute scan interval provides early warning against ransomware installation (which typically involves new service creation or binary replacement) without requiring commercial endpoint tooling.

Baselines should be regenerated quarterly and immediately following any major Windows updates or planned software changes to prevent false-positive accumulation.

### Keep PowerShell Logging Permanently Enabled via Group Policy

The logging configuration applied by `EnableLogging` mode can be overwritten by local policy changes or reverted by updates. Enforce it permanently through Group Policy to ensure it survives reboots, updates, and local administrator activity:

```
Computer Configuration → Administrative Templates → Windows Components →
Windows PowerShell → Turn on PowerShell Script Block Logging: Enabled
```

### Centralize Outputs via WEF or SIEM

Currently, all outputs are stored locally under `C:\Wonderville\`. The natural next step is centralizing collection:

- **Windows Event Forwarding (WEF)** — no additional software, forwards events from all hosts to a collector; zero licensing cost
- **Wazuh** — open-source SIEM that accepts both WEF forwarded events and flat CSV/JSON file ingestion directly
- **Splunk Free** (500 MB/day limit) — handles JSON log ingestion from both scripts' output formats

Either path allows automated alerting on `-EncodedCommand` indicators, new service detections, or unsigned binary flags across all hosts simultaneously rather than requiring per-host log review.

### CIS Control Alignment

These solutions provide a practical foundation for compliance with:
- **CIS Control 8 — Audit Log Management:** Structured, timestamped logs with retention for both service state and PowerShell activity
- **CIS Control 10 — Malware Defenses:** Service hash monitoring and PowerShell attack pattern detection
- **CIS Control 5 — Account Management:** ScriptBlock logging surfaces credential-related PowerShell commands

---

## Implementation Notes

**ScriptBlock logging volume:** Enabling ScriptBlock and Module logging on a production server generates significant event volume — every PowerShell command, including administrative tools that run PowerShell internally, produces events. The `Collect` mode addresses this with targeted regex-based filtering rather than forwarding all events. The false positive rate depends heavily on what legitimate automation runs on the host; the initial pass on the Wonderville server required iterating the regex patterns to exclude normal administrative activity.

**4688 event field position:** The CommandLine field in Security log 4688 events is not consistently positioned across Windows versions. The `Get-4688CommandLine` function handles this by trying both `Properties[9]` and `Properties[8]` before falling back to XML parsing of `EventData/Data[@Name='CommandLine']`.

**SHA-256 for services in use:** `Get-FileHash` can fail on binaries that are exclusively locked by the OS (some kernel-mode drivers). The script handles this with `try/catch` and leaves `SHA256` as `$null` for those cases — the service is still included in baseline and scan output, just without hash comparison.

---

*Alister A. Rodrigues. All scripts tested on Windows Server 2022 in an isolated virtual environment. Requires administrative privileges for service data, registry writes, and event log access.*
