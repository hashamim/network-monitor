"""
Simple network traffic monitor for learning purposes.
Logs: timestamp, destination address, packet length.

Requires: pip3 install scapy
Run with: sudo python3 monitor.py

Uses libpcap under the hood — same mechanism as tcpdump/Wireshark.
"""

import csv
import sys
import signal
from datetime import datetime, timezone

try:
    from scapy.all import sniff, IP, TCP, UDP
except ImportError:
    print("scapy is required: pip3 install scapy")
    sys.exit(1)

LOG_FILE = "traffic_log.csv"
packets_logged = 0


def handle_packet(packet):
    """Called for each captured packet with an IP layer."""
    global packets_logged

    if not packet.haslayer(IP):
        return

    ip_layer = packet[IP]

    timestamp = datetime.now(timezone.utc).isoformat()
    destination = ip_layer.dst
    length = len(packet)

    # Determine protocol for context
    if packet.haslayer(TCP):
        proto = "TCP"
        dst_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        proto = "UDP"
        dst_port = packet[UDP].dport
    else:
        proto = str(ip_layer.proto)
        dst_port = None

    row = [timestamp, destination, dst_port, proto, length]

    with open(LOG_FILE, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(row)

    packets_logged += 1
    print(f"[{packets_logged}] {timestamp}  {destination}:{dst_port} ({proto})  {length} bytes")


def main():
    # Write CSV header
    with open(LOG_FILE, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "destination", "port", "protocol", "length_bytes"])

    print(f"Network monitor started. Logging to {LOG_FILE}")
    print("Press Ctrl+C to stop.\n")
    print(f"{'#':<6} {'Timestamp':<28} {'Destination':<24} {'Proto':<6} {'Bytes'}")
    print("-" * 80)

    def shutdown(sig, frame):
        print(f"\n\nStopped. {packets_logged} packets logged to {LOG_FILE}")
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)

    # sniff() uses libpcap — the 'filter' param accepts BPF syntax
    # 'ip' filter captures only IPv4 packets (skip ARP, etc.)
    sniff(filter="ip", prn=handle_packet, store=False)


if __name__ == "__main__":
    main()
