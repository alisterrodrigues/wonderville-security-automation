# Network Mapping & Host Security Insights — Wonderville IT

**Prepared by:** Alister A. Rodrigues
**Environment:** Wonderville Town Hall IT Infrastructure
**Tools:** Python 3, Nmap, psutil, pandas, matplotlib

---

## Executive Summary

The Town of Wonderville maintains a small virtualized IT environment that supports essential municipal services, administrative workflows, and remote staff connectivity. With limited budget and staffing, the town relies on automation to strengthen visibility into network activity and host-level behavior.

This engagement delivers three automated solutions: a Python-driven network service discovery tool for enumerating open ports and service banners across Wonderville's core hosts; a host-level process monitoring script that identifies the top CPU-consuming processes to detect resource-heavy or anomalous applications; and a log-analysis workflow that extracts, processes, and visualizes key security-relevant events from Windows Security Logs.

These tools improve Wonderville's situational awareness by giving administrators deeper insight into exposed services, host resource usage, and authentication-related events that may indicate misuse or attack activity. The workflows emphasize cost-effective, script-based security management using only built-in Windows utilities and standard Python libraries.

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
    └──── LAN B: 10.16.21.0/24  (GW: 10.16.21.250)
            ├── Windows Server 2022 NIC B   10.16.21.21
            └── Ubuntu 22.04 LTS            10.16.21.23
```

The Windows Server 2022 instance is dual-homed across both subnets (10.16.20.21 / 10.16.21.21), bridging LAN A and LAN B and routing internal traffic through the Proxmox router. External access is restricted to authenticated VPN sessions — no direct internet exposure.

---

## Task 1 — Network Service Report

### Objective

Automate identification of network services running on the three core hosts. Enumerate open ports and retrieve service banners. This provides a foundational visibility control: administrators can verify that only expected services are exposed, reducing the risk of unauthorized daemons or misconfigurations.

### Implementation

`network_service_report.py` uses `subprocess.run()` to invoke `nmap -sV -T4` against each host in sequence. For each host, it captures full console output and writes the results to `network_services_report.txt` with labeled section headers for readability.

### Findings

**Windows Server 2022 (10.16.20.21):**

| Port | State | Service | Version |
|---|---|---|---|
| 80/tcp | open | http | Microsoft IIS httpd 10.0 |
| 135/tcp | open | msrpc | Microsoft Windows RPC |
| 139/tcp | open | netbios-ssn | Microsoft Windows netbios-ssn |
| 445/tcp | open | microsoft-ds | — |
| 8000/tcp | open | http | Splunkd httpd |
| 8089/tcp | open | ssl/http | Splunkd httpd (free license; remote login disabled) |

**Windows 11 Workstation (10.16.20.22):**

| Port | State | Service | Version |
|---|---|---|---|
| 135/tcp | open | msrpc | Microsoft Windows RPC |
| 27000/tcp | open | flexlm | FlexLM license manager |

**Ubuntu 22.04 (10.16.21.23):**

| Port | State | Service | Version |
|---|---|---|---|
| 22/tcp | open | ssh | OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 |
| 80/tcp | open | http | nginx 1.18.0 |

All findings match expected configurations. No unauthorized services or unexpected open ports were detected.

---

## Task 2 — Resource-Consuming Process Identification

### Objective

Automate detection of processes consuming significant CPU or memory resources on Windows hosts. Monitoring CPU-intensive applications allows administrators to identify abnormal behavior, misconfigurations, or malware exhibiting high resource consumption.

### Implementation

`top_processes.py` uses the `psutil` library to:
1. Prime CPU counters with an initial `cpu_percent(interval=None)` call
2. Measure CPU utilization over a 1-second sampling window
3. Sort all processes by CPU consumption descending
4. Print the top 5 to console and append a timestamped row to `process_usage_log.csv`

The CSV log accumulates historical data across runs, enabling trend analysis.

### Findings

Two back-to-back executions captured different system states, demonstrating the script's ability to track dynamic resource usage:

**Run 1 — 2025-11-28 01:13:10:**

| PID | CPU% | MEM% | Process |
|---|---|---|---|
| 0 | 213.4 | 0.0 | System Idle Process |
| 4 | 61.1 | 0.0 | System |
| 3904 | 46.1 | 3.8 | setup.exe |
| 3484 | 36.9 | 4.4 | MsMpEng.exe |
| 2084 | 30.7 | 1.8 | MemCompression |

**Run 2 — 2025-11-28 01:13:40:**

| PID | CPU% | MEM% | Process |
|---|---|---|---|
| 0 | 279.0 | 0.0 | System Idle Process |
| 4148 | 100.1 | 0.6 | CompatTelRunner.exe |
| 1392 | 15.4 | 9.7 | chrome.exe |
| 1356 | 1.5 | 4.7 | powershell_ise.exe |
| 1868 | 1.5 | 0.1 | AggregatorHost.exe |

`CompatTelRunner.exe` at 100.1% CPU in Run 2 is the Windows Compatibility Telemetry process — a known high-CPU process that runs periodically. The script correctly identifies and surfaces it for review; the investigation determines it benign. This is exactly the intended behavior: flag, investigate, validate.

---

## Task 3 — Host Log Analysis

### Objective

Automate extraction and analysis of Windows Security logs to gain insight into host-level authentication events and process activity. Aggregate event metadata and produce visual summaries to help administrators understand failed logon patterns, privilege use, and general authentication trends.

### Implementation

**Step 1 — Export Security logs from PowerShell:**
```powershell
Get-WinEvent -LogName Security -MaxEvents 4000 |
  Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message |
  Export-Csv security_log_sample.csv -NoTypeInformation
```

**Step 2 — Analyze with `security_log_analysis.py`:**

The script uses `pandas` to read the exported CSV, computes Event ID frequency, counts failed logon events (4625) and extracts account names via regex, then generates a horizontal bar chart with `matplotlib`.

### Findings

Dataset: 4,000 Security log events from the Windows Server host.

**Top Event IDs:**

| Event ID | Count | Description |
|---|---|---|
| 4907 | 1,609 | Audit policy on object changed |
| 5379 | 855 | Credential Manager credentials read |
| 4624 | 614 | An account was successfully logged on |
| 4672 | 589 | Special privileges assigned to new logon |
| 4688 | 66 | A new process has been created |
| 4798 | 51 | A user's local group membership was enumerated |
| 4799 | 49 | A security-enabled local group membership was enumerated |
| 4616 | 31 | The system time was changed |
| 4648 | 25 | A logon was attempted using explicit credentials |
| 4797 | 16 | An attempt was made to query the existence of a blank password |

**Failed Logons (Event 4625):** 2 events total — both attributed to `WINDOWSMACHINE$` (the machine account, not a user account). This is consistent with normal Windows authentication behavior. No evidence of brute-force activity or unauthorized access attempts.

The Event ID 4907 dominance (1,609 events) reflects Windows auditing policy changes on objects — expected behavior on an actively administered system. The ratio of successful logons (4624: 614) to failed logons (4625: 2) is healthy.

---

## Recommendations

### Adopt Automated Network Service Reporting as a Routine Control

The service enumeration workflow provides a repeatable method for validating network exposure. Recommended schedule: weekly, and after any configuration changes. This allows the IT team to detect newly opened ports, unauthorized services, or unexpected daemon behavior without relying on commercial scanning tools.

### Integrate Resource Usage Monitoring into Maintenance Procedures

The process monitoring script offers a lightweight method for identifying resource-heavy applications and tracking system performance over time. The timestamped CSV log can be used to correlate performance issues, validate patch impacts, or detect anomalous processes. Running it several times per day enables early detection of runaway processes or malware exhibiting high CPU usage.

### Leverage Security Log Analytics for Authentication Oversight

Regular Security log exports (daily or weekly) combined with the analysis script give the IT team a clear view of authentication patterns. Priority items to track: increases in failed logon attempts (4625), privilege-escalation events (4672), and deviations from established baseline event frequencies.

### Centralize Outputs When Resources Allow

Currently, outputs are stored locally. A natural next step is aggregating these CSV and text reports into a shared administrative directory or lightweight SIEM. Both Wazuh (open source) and Splunk Free accept these output formats directly and align with Wonderville's budget constraints. Windows Event Forwarding (WEF) is a no-cost intermediate step that centralizes log collection without requiring additional tooling.

---

## Implementation Notes

**Network isolation constraint:** The Wonderville environment has no internet access, so Nmap and Python dependencies required manual setup and distribution. This constraint reinforced the design principle of keeping all scripts dependency-minimal — only `psutil`, `pandas`, and `matplotlib` beyond the standard library.

**Security log parsing complexity:** Windows Security log messages embed account details within multiline text fields. The `Account Name:` regex extraction approach handles the common case but is explicitly documented as rough parsing — a more robust implementation would use `win32evtlog` for structured field access rather than message-text extraction.

**CPU measurement accuracy:** `psutil.cpu_percent()` requires a priming call before the measurement window. Without it, the first call always returns 0.0 for all processes. The script accounts for this with the two-phase approach (prime, then measure over 1 second).

---

*Alister A. Rodrigues. All scripts tested on Windows Server 2022 and Windows 11 in an isolated virtual environment.*
