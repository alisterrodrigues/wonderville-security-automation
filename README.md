# Wonderville Security Automation

<p align="center">
  <img src="https://img.shields.io/badge/Python-Network_%26_Host_Monitoring-blue?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/PowerShell-Service_%26_Activity_Monitoring-informational?style=for-the-badge&logo=powershell&logoColor=white" />
  <img src="https://img.shields.io/badge/Target-Windows_Server_2022_%2B_Windows_11-lightgrey?style=for-the-badge&logo=windows&logoColor=white" />
  <img src="https://img.shields.io/badge/Tools-Nmap_%7C_psutil_%7C_Autopsy_%7C_Task_Scheduler-orange?style=for-the-badge" />
</p>

---

## Overview

This repository contains two automation engagements developed for the Town of Wonderville — a small municipality running a limited virtualized IT environment on a Proxmox hypervisor. The challenge: limited budget, limited staff, and no commercial monitoring tooling. The objective: meaningful security visibility using only built-in OS utilities and standard scripting libraries.

The two engagements complement each other. The first builds external-facing visibility — what services are exposed, what processes are consuming resources, what authentication patterns are emerging in the security logs. The second builds host-level defensive depth — are Windows services behaving as baselined, and is anyone running encoded PowerShell commands on the server?

Together they cover the monitoring gap that a small IT team would otherwise have to fill manually.

---

## Environment

Both engagements target the same Wonderville IT infrastructure:

```
Internet
    │
    ▼
[VPN Endpoint: 192.168.90.200:8006 — Cisco + Duo 2FA]
    │
    ▼
[Proxmox Router / Firewall / NAT]
    │
    ├──── LAN A: 10.16.20.0/24 (GW: 10.16.20.250)
    │       ├── Windows Server 2022 NIC A  — 10.16.20.21
    │       └── Windows 11 Workstation    — 10.16.20.22
    │
    └──── LAN B: 10.16.21.0/24 (GW: 10.16.21.250)
            ├── Windows Server 2022 NIC B  — 10.16.21.21
            └── Ubuntu 22.04 LTS           — 10.16.21.23
```

The Windows Server 2022 instance is dual-homed across both subnets, bridging LAN A and LAN B. External access is restricted to authenticated VPN sessions — no direct internet exposure.

---

## Engagements

### [01 — Network & Host Monitoring](./01-network-and-host-monitoring/)
**Language:** Python 3 · **Tools:** Nmap, psutil, pandas, matplotlib

Three automation scripts providing network-level and host-level visibility:

| Script | What It Does |
|---|---|
| `network_service_report.py` | Runs Nmap `-sV` scans against all three hosts, consolidates open ports and service banners into a structured text report |
| `top_processes.py` | Snapshots the top 5 CPU-consuming processes with memory usage, appends timestamped entries to a CSV log for trend analysis |
| `security_log_analysis.py` | Parses exported Windows Security logs, counts Event ID frequency, extracts failed logon accounts, generates a bar chart visualization |

**Key findings from the Wonderville environment:**
- Windows Server exposes IIS (80), RPC (135), NetBIOS (139), Splunk web (8000/8089)
- Windows Workstation exposes RPC and FlexLM license manager (27000)
- Ubuntu exposes SSH (22) and Nginx (80)
- Security log analysis: Event ID 4907 (audit policy change) most frequent at 1,609 events; only 2 failed logon attempts (4625), both attributed to the machine account

---

### [02 — Service & PowerShell Monitoring](./02-service-and-powershell-monitoring/)
**Language:** PowerShell 5.1+ · **Tools:** Task Scheduler, WMI, Authenticode, Windows Event Log

Two automation scripts providing host-level defensive monitoring with scheduled execution:

| Script | What It Does |
|---|---|
| `Monitor-CriticalServices.ps1` | Three-mode script: `InitBaseline` captures service state (path, SHA256, digital signature, start mode); `Scan` compares live services against baseline and flags `NewService`, `HashChanged`, `UnsignedOrBadSig`, `SuspiciousPath`, `AutoButStopped`, `ResourceHeavy`; `Schedule` registers 15-minute recurring task |
| `Monitor-PowerShellActivity.ps1` | Three-mode script: `EnableLogging` enables ScriptBlock and Module logging via registry + 4688 command-line auditing via `auditpol`; `Collect` parses PS-Operational (4103/4104) and Security (4688) logs, decodes base64 payloads, flags patterns like `-EncodedCommand`, `IEX`, `FromBase64String`, `DownloadString`; `Schedule` registers 15-minute recurring collector |

**Validated in testing:**
- Service scan correctly flagged `UnsignedOrBadSig` for third-party services and `ResourceHeavy` for Splunk (validated as benign)
- Encoded command `SQBlAHgAIAAoACcAaABlAGwAbABvACcAKQ==` (decodes to `IEX ('hello')`) correctly flagged as `Suspicious=1` with indicator `-EncodedCommand`
- Both scheduled tasks confirmed running under SYSTEM at 15-minute intervals

---

## Why No Commercial Tooling

Every script in this repository depends exclusively on:
- Native Windows APIs (WMI, Event Log, Task Scheduler, Authenticode)
- Standard Python libraries (subprocess, psutil, pandas, matplotlib)
- Built-in Windows utilities (Nmap for network enumeration, certutil-equivalent hash verification)

No agents, no licensing costs, no infrastructure changes required. The scripts are designed to run on any Windows Server or workstation with standard administrative privileges, which is exactly the constraint a small municipal IT department operates under.

The natural next step — when budget allows — is centralizing these outputs into a lightweight SIEM. Both Wazuh (open source) and Splunk Free tier accept CSV/JSON log feeds directly, and the output formats from all five scripts are designed with that ingestion path in mind.

---

## Repository Structure

```
wonderville-security-automation/
├── README.md
├── 01-network-and-host-monitoring/
│   ├── README.md
│   ├── report.md
│   └── scripts/
│       ├── network_service_report.py
│       ├── top_processes.py
│       └── security_log_analysis.py
└── 02-service-and-powershell-monitoring/
    ├── README.md
    ├── report.md
    └── scripts/
        ├── Monitor-CriticalServices.ps1
        └── Monitor-PowerShellActivity.ps1
```

---

*Developed by Alister A. Rodrigues. All scripts tested on Windows Server 2022 and Windows 11 in an isolated virtual environment.*
