"""
Generates traffic data and exports to CSV files.
Usage: python data/data_exporter.py
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import csv
from simulation.traffic_generator import generate_live_traffic


DATA_DIR = "data"

FIELDS = [
    "index", "node", "device", "status",
    "feature1", "feature2", "attack_type",
    "severity", "risk_score", "action",
    "reason", "detected_time", "healed_time"
]


def export_all_traffic(records, filename="traffic_data.csv"):
    """
    Exports all traffic records to CSV.
    """

    os.makedirs(DATA_DIR, exist_ok=True)
    path = os.path.join(DATA_DIR, filename)

    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(records)

    print(f"Exported {len(records)} records to {path}")
    return path


def export_attack_data(records, filename="attack_data.csv"):
    """
    Exports only attack records to CSV.
    """

    os.makedirs(DATA_DIR, exist_ok=True)
    path = os.path.join(DATA_DIR, filename)

    attack_records = [r for r in records if r["status"] == "Attack"]

    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(attack_records)

    print(f"Exported {len(attack_records)} attack records to {path}")
    return path


def main():

    print("Generating traffic data...")
    records = generate_live_traffic(total_packets=200)

    for r in records:
        if "risk_score" not in r:
            r["risk_score"] = 0

    export_all_traffic(records)
    export_attack_data(records)

    print("Done! Check the data/ folder.")


if __name__ == "__main__":
    main()