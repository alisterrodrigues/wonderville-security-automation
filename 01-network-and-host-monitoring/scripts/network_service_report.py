#!/usr/bin/env python3
"""
network_service_report.py

Purpose:
--------
Automatically identifies open ports and running services on multiple
hosts within the Wonderville environment using Nmap service detection.
Executes Nmap scans for each target host, captures full results,
and writes them into a consolidated, labeled text report.

Dependencies:
-------------
- Nmap must be installed on the executing system and available on PATH.
- Python 3.x standard library only.

Usage:
------
python network_service_report.py

Output:
-------
network_services_report.txt — consolidated scan results with labeled
sections per host.
"""

import subprocess

# Target hosts within the Wonderville environment
hosts = ["10.16.20.21", "10.16.20.22", "10.16.21.23"]

# Output file for consolidated scan results
output_file = "network_services_report.txt"

with open(output_file, "w") as f:
    for h in hosts:
        print(f"\nScanning {h}...")
        f.write("\n" + "=" * 70 + "\n")
        f.write(f"Scan results for host {h}\n")
        f.write("=" * 70 + "\n\n")

        # Run Nmap with service detection and moderate timing profile
        result = subprocess.run(
            ["nmap", "-sV", "-T4", h],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True
        )

        f.write(result.stdout)
        f.write("\n")

print(f"\nAll results saved to {output_file}")
