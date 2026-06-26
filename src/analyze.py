"""
Analyze the captured traffic log.
Run: python3 analyze.py
"""

import csv
from collections import defaultdict


def analyze(log_file="traffic_log.csv"):
    destinations = defaultdict(lambda: {"count": 0, "total_bytes": 0})

    with open(log_file, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            dest = row["destination"]
            length = int(row["length_bytes"])
            destinations[dest]["count"] += 1
            destinations[dest]["total_bytes"] += length

    # Sort by total bytes descending
    sorted_dests = sorted(
        destinations.items(), key=lambda x: x[1]["total_bytes"], reverse=True
    )

    print(f"\n{'Destination':<20} {'Packets':<10} {'Total Bytes':<15} {'Avg Size'}")
    print("-" * 60)

    for dest, stats in sorted_dests[:20]:
        avg = stats["total_bytes"] // stats["count"]
        print(f"{dest:<20} {stats['count']:<10} {stats['total_bytes']:<15} {avg}")

    total_bytes = sum(s["total_bytes"] for s in destinations.values())
    total_packets = sum(s["count"] for s in destinations.values())
    print(f"\nTotal: {total_packets} packets, {total_bytes:,} bytes to {len(destinations)} unique destinations")


if __name__ == "__main__":
    analyze()
