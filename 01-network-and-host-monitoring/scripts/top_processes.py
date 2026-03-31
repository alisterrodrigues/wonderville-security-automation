#!/usr/bin/env python3
"""
top_processes.py

Purpose:
--------
Identifies the top N CPU-consuming processes on a Windows host.
Provides real-time visibility into resource usage and logs each
execution to a CSV file for historical trend analysis.

Dependencies:
-------------
- psutil  (pip install psutil)

Usage:
------
python top_processes.py

Output:
-------
Console: formatted table of top processes by CPU%
process_usage_log.csv: timestamped log appended on each run
"""

import psutil
from datetime import datetime
import csv
import os

NUM_PROCESSES = 5
OUTPUT_CSV = "process_usage_log.csv"


def collect_process_snapshot():
    """
    Collect CPU and memory usage for all active processes.
    CPU percent requires a priming call followed by a 1-second
    measurement window to produce accurate values.
    """
    # Prime CPU counters — first call always returns 0.0
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            proc.cpu_percent(interval=None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # Measure CPU% over 1 second
    psutil.cpu_percent(interval=1.0)

    processes = []
    for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
        try:
            info = proc.info
            processes.append(info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    return processes


def ensure_csv_header(path):
    """Create CSV file with header row if it does not already exist."""
    if not os.path.exists(path):
        with open(path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["timestamp", "pid", "name", "cpu_percent", "memory_percent"])


def main():
    print("[+] Collecting process snapshot...")
    snapshot = collect_process_snapshot()

    # Sort by CPU utilization descending
    snapshot.sort(key=lambda p: p["cpu_percent"], reverse=True)

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    top = snapshot[:NUM_PROCESSES]

    # Display
    print(f"\nTop {NUM_PROCESSES} CPU-consuming processes at {now}:\n")
    print(f"{'PID':>7} {'CPU%':>6} {'MEM%':>6}  NAME")
    print("-" * 50)
    for p in top:
        print(f"{p['pid']:>7} {p['cpu_percent']:>6.1f} {p['memory_percent']:>6.1f}  {p['name']}")

    # Append to CSV log
    ensure_csv_header(OUTPUT_CSV)
    with open(OUTPUT_CSV, "a", newline="") as f:
        writer = csv.writer(f)
        for p in top:
            writer.writerow([now, p["pid"], p["name"], p["cpu_percent"], p["memory_percent"]])

    print(f"\n[+] Results appended to {OUTPUT_CSV}")


if __name__ == "__main__":
    main()
