# Network & Host Monitoring — Wonderville IT

<p align="center">
  <img src="https://img.shields.io/badge/Language-Python_3-blue?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Network-Nmap_sV-green?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Host-psutil_%2B_Windows_Event_Log-orange?style=for-the-badge" />
</p>

---

## What This Does

Three Python scripts that give Wonderville's IT team automated visibility into network exposure, host resource usage, and Windows Security log patterns — without requiring any commercial tooling.

| Script | Input | Output |
|---|---|---|
| `network_service_report.py` | Static host list | `network_services_report.txt` — open ports and service banners per host |
| `top_processes.py` | Live system state | Console display + `process_usage_log.csv` — timestamped CPU/memory snapshots |
| `security_log_analysis.py` | `security_log_sample.csv` (PowerShell export) | Console summary + `security_event_ids.png` — event frequency bar chart |

---

## Scripts

### `network_service_report.py`
Runs `nmap -sV -T4` against all three Wonderville hosts and consolidates the output into a single structured text report with labeled sections per host.

**Dependencies:** Nmap installed on the executing system, Python 3 standard library only.

**Usage:**
```
python network_service_report.py
```

**Output:** `network_services_report.txt`

---

### `top_processes.py`
Captures the top 5 CPU-consuming processes with a 1-second measurement window, prints a formatted table to console, and appends a timestamped row to a CSV log for trend tracking.

**Dependencies:** `psutil` (`pip install psutil`)

**Usage:**
```
python top_processes.py
```

**Output:** Console display + `process_usage_log.csv`

---

### `security_log_analysis.py`
Parses a Windows Security log exported to CSV, counts the top 10 Event IDs by frequency, identifies failed logon events (4625) and extracts account names via regex, and generates a horizontal bar chart.

**Prerequisites:** Export the Security log first:
```powershell
Get-WinEvent -LogName Security -MaxEvents 4000 |
  Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message |
  Export-Csv security_log_sample.csv -NoTypeInformation
```

**Dependencies:** `pandas`, `matplotlib` (`pip install pandas matplotlib`)

**Usage:**
```
python security_log_analysis.py
```

**Output:** Console summary + `security_event_ids.png`

---

## Findings from Wonderville

### Network Service Enumeration

| Host | IP | Open Ports / Services |
|---|---|---|
| Windows Server 2022 | 10.16.20.21 | 80/tcp IIS 10.0, 135/tcp RPC, 139/tcp NetBIOS, 445/tcp, 8000/tcp Splunk httpd, 8089/tcp Splunk ssl |
| Windows 11 Workstation | 10.16.20.22 | 135/tcp RPC, 27000/tcp FlexLM license manager |
| Ubuntu 22.04 | 10.16.21.23 | 22/tcp OpenSSH 8.9p1, 80/tcp nginx 1.18.0 |

All findings matched expected configurations — no unauthorized services detected.

### Process Monitoring (Sample Runs)

Two back-to-back executions captured different system states:

**Run 1 (01:13:10):**
```
    PID   CPU%   MEM%  NAME
      0  213.4    0.0  System Idle Process
      4   61.1    0.0  System
   3904   46.1    3.8  setup.exe
   3484   36.9    4.4  MsMpEng.exe
   2084   30.7    1.8  MemCompression
```

**Run 2 (01:13:40):**
```
    PID   CPU%   MEM%  NAME
      0  279.0    0.0  System Idle Process
   4148  100.1    0.6  CompatTelRunner.exe
   1392   15.4    9.7  chrome.exe
   1356    1.5    4.7  powershell_ise.exe
   1868    1.5    0.1  AggregatorHost.exe
```

`CompatTelRunner.exe` at 100% CPU in Run 2 is a Windows telemetry process — flagged as expected, validated as benign. The script correctly captures this transient spike.

### Security Log Analysis (4,000 Events)

| Event ID | Count | Description |
|---|---|---|
| 4907 | 1,609 | Audit policy on object changed |
| 5379 | 855 | Credential Manager credentials read |
| 4624 | 614 | Successful logon |
| 4672 | 589 | Special privileges assigned to new logon |
| 4688 | 66 | Process creation |
| 4625 | 2 | **Failed logon** — both attributed to `WINDOWSMACHINE$` (machine account) |

Only 2 failed logon attempts in 4,000 events, both from the machine account rather than a user account — consistent with normal Windows authentication behavior.

---

## Full Technical Report

> **[→ Read the Full Report](./report.md)**

---

*Alister A. Rodrigues. Tested on Windows Server 2022 and Windows 11 in an isolated virtual environment.*
