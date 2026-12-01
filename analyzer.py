
from scapy.all import rdpcap, IP, TCP, ARP
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
import sys

# Detection settings
PORT_THRESHOLD = 10
TIME_WINDOW = 10  # seconds


def detect_port_scans(packets):
    connections = defaultdict(list)
    alerts = []

    for packet in packets:
        if IP in packet and TCP in packet:
            flags = int(packet[TCP].flags)

            # Only count initial TCP SYN attempts
            if not (flags & 0x02) or (flags & 0x10):
                continue

            source_ip = packet[IP].src
            destination_ip = packet[IP].dst
            destination_port = packet[TCP].dport
            timestamp = float(packet.time)

            connections[(source_ip, destination_ip)].append(
                (timestamp, destination_port)
            )

    for (source_ip, destination_ip), attempts in connections.items():
        attempts.sort()

        window = deque()
        port_counts = defaultdict(int)

        for timestamp, port in attempts:
            window.append((timestamp, port))
            port_counts[port] += 1

            while window and timestamp - window[0][0] > TIME_WINDOW:
                old_time, old_port = window.popleft()
                port_counts[old_port] -= 1

                if port_counts[old_port] == 0:
                    del port_counts[old_port]

            if len(port_counts) >= PORT_THRESHOLD:
                alerts.append(
                    "POSSIBLE PORT SCAN DETECTED!\n"
                    f"Source IP: {source_ip}\n"
                    f"Destination IP: {destination_ip}\n"
                    f"Unique ports accessed: {len(port_counts)}\n"
                    f"Time window: {TIME_WINDOW} seconds"
                )
                break

    return alerts


def detect_arp_changes(packets):
    arp_table = {}
    alerts = []

    for packet in packets:
        if ARP in packet:
            ip_address = packet[ARP].psrc
            mac_address = packet[ARP].hwsrc.lower()

            if ip_address == "0.0.0.0":
                continue

            if ip_address in arp_table:
                previous_mac = arp_table[ip_address]

                if previous_mac != mac_address:
                    alerts.append(
                        "SUSPICIOUS ARP CHANGE DETECTED!\n"
                        f"IP Address: {ip_address}\n"
                        f"Previous MAC: {previous_mac}\n"
                        f"New MAC: {mac_address}"
                    )

            arp_table[ip_address] = mac_address

    return alerts


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 analyzer.py <pcap_file>")
        return

    filename = sys.argv[1]

    try:
        packets = rdpcap(filename)
    except (OSError, ValueError) as error:
        print("Error reading PCAP:", error)
        return

    port_alerts = detect_port_scans(packets)
    arp_alerts = detect_arp_changes(packets)
    all_alerts = port_alerts + arp_alerts

    report = [
        "PCAP SECURITY ANALYSIS REPORT",
        "=" * 40,
        f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"File: {filename}",
        f"Total packets: {len(packets)}",
        f"Port scan alerts: {len(port_alerts)}",
        f"ARP change alerts: {len(arp_alerts)}",
        "-" * 40
    ]

    if all_alerts:
        report.extend(all_alerts)
    else:
        report.append(
            "No suspicious activity detected by the current rules."
        )

    report_text = "\n\n".join(report)

    print(report_text)

    # Automatically save report
    results_folder = Path("results")
    results_folder.mkdir(exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    capture_name = Path(filename).stem

    report_path = results_folder / (
        f"{capture_name}_report_{timestamp}.txt"
    )

    report_path.write_text(report_text, encoding="utf-8")

    print(f"\nReport saved to: {report_path}")


if __name__ == "__main__":
    main()

