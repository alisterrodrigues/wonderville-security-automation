#!/usr/bin/env python3
"""
security_log_analysis.py

Purpose:
--------
Analyzes Windows Security logs exported to CSV. Produces:
  - Top event IDs by frequency
  - Count of failed logon events (Event ID 4625)
  - Account names involved in failed logons (regex extraction)
  - A horizontal bar chart of the most frequent event types

Prerequisites:
--------------
Export the Security log from PowerShell before running this script:

  Get-WinEvent -LogName Security -MaxEvents 4000 |
    Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message |
    Export-Csv security_log_sample.csv -NoTypeInformation

Dependencies:
-------------
- pandas     (pip install pandas)
- matplotlib (pip install matplotlib)

Usage:
------
python security_log_analysis.py

Output:
-------
Console: event ID frequency table and failed logon summary
security_event_ids.png: horizontal bar chart saved to current directory
"""

import pandas as pd
import matplotlib.pyplot as plt
import os

CSV_PATH = "security_log_sample.csv"
OUTPUT_CHART = "security_event_ids.png"
TOP_N = 10


def main():
    if not os.path.exists(CSV_PATH):
        raise FileNotFoundError(
            f"Security log CSV not found at '{CSV_PATH}'. "
            "Export it using PowerShell before running this script."
        )

    print(f"[+] Loading log data from {CSV_PATH}")
    df = pd.read_csv(CSV_PATH)
    print(f"[+] Total events: {len(df)}")

    # Top Event IDs by frequency
    top_ids = df["Id"].value_counts().head(TOP_N)
    print("\nTop Event IDs by count:")
    print(top_ids.to_string())

    # Failed logon count
    failed = df[df["Id"] == 4625]
    print(f"\nFailed logon events (4625): {len(failed)}")

    # Extract account names from failed logon messages
    if not failed.empty:
        failed = failed.copy()
        failed["AccountName"] = failed["Message"].str.extract(
            r"Account Name:\s+([^\r\n]+)", expand=False
        )
        print("\nAccounts with failed logons:")
        print(failed["AccountName"].value_counts().head(5).to_string())
    else:
        print("\nNo failed logon attempts detected.")

    # Bar chart
    plt.figure(figsize=(10, 6))
    top_ids.sort_values(ascending=True).plot(kind="barh")
    plt.xlabel("Count")
    plt.ylabel("Event ID")
    plt.title("Top Windows Security Event IDs")
    plt.tight_layout()
    plt.savefig(OUTPUT_CHART, dpi=150)
    plt.close()

    print(f"\n[+] Bar chart saved to {OUTPUT_CHART}")


if __name__ == "__main__":
    main()
