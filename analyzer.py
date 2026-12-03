
from scapy.all import rdpcap, IP, TCP, UDP, ARP, ICMP
from collections import defaultdict, deque, Counter
from datetime import datetime
from pathlib import Path
import sys

# Detection settings
PORT_THRESHOLD = 10
TIME_WINDOW = 10  # seconds
HORIZONTAL_THRESHOLD = 10
# Ping sweep: one source pinging this many hosts within TIME_WINDOW
SWEEP_THRESHOLD = 10

# SYN flood: this many SYNs to one service within TIME_WINDOW...
SYN_FLOOD_THRESHOLD = 100
# ...while fewer than this share of SYNs are followed by a completed handshake
SYN_FLOOD_ACK_RATIO = 0.5

# Protocols that send logins and data unencrypted
CLEARTEXT_PORTS = {
    21: "FTP",
    23: "Telnet",
    110: "POP3",
    143: "IMAP",
}


def max_in_window(events):
    """Return the most distinct keys seen within any TIME_WINDOW.

    events is a list of (timestamp, key) tuples.
    """
    events.sort()
    window = deque()
    counts = defaultdict(int)
    best = 0

    for timestamp, key in events:
        window.append((timestamp, key))
        counts[key] += 1

        while window and timestamp - window[0][0] > TIME_WINDOW:
            _, old_key = window.popleft()
            counts[old_key] -= 1

            if counts[old_key] == 0:
                del counts[old_key]

        best = max(best, len(counts))

    return best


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

def detect_horizontal_scans(packets):
    connections = defaultdict(list)
    alerts = []

    for packet in packets:
        if IP not in packet or TCP not in packet:
            continue

        flags = int(packet[TCP].flags)

        # Only count initial TCP SYN attempts
        if not (flags & 0x02) or (flags & 0x10):
            continue

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        destination_port = packet[TCP].dport
        timestamp = float(packet.time)

        connections[(source_ip, destination_port)].append(
            (timestamp, destination_ip)
        )

    for (source_ip, port), events in connections.items():
        hosts = max_in_window(events)

        if hosts >= HORIZONTAL_THRESHOLD:
            alerts.append(
                "POSSIBLE HORIZONTAL PORT SCAN DETECTED!\n"
                f"Source IP: {source_ip}\n"
                f"Destination port: {port}\n"
                f"Unique destination hosts: {hosts}\n"
                f"Time window: {TIME_WINDOW} seconds"
            )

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


def detect_ping_sweeps(packets):
    pings = defaultdict(list)
    alerts = []

    for packet in packets:
        # ICMP type 8 is an echo request (a ping)
        if IP in packet and ICMP in packet and packet[ICMP].type == 8:
            pings[packet[IP].src].append(
                (float(packet.time), packet[IP].dst)
            )

    for source_ip, events in pings.items():
        hosts = max_in_window(events)

        if hosts >= SWEEP_THRESHOLD:
            alerts.append(
                "POSSIBLE PING SWEEP DETECTED!\n"
                f"Source IP: {source_ip}\n"
                f"Hosts pinged: {hosts}\n"
                f"Time window: {TIME_WINDOW} seconds"
            )

    return alerts


def detect_syn_floods(packets):
    syns = defaultdict(list)
    sources = defaultdict(set)
    acks = defaultdict(int)
    alerts = []

    for packet in packets:
        if IP not in packet or TCP not in packet:
            continue

        flags = int(packet[TCP].flags)
        target = (packet[IP].dst, packet[TCP].dport)

        if (flags & 0x02) and not (flags & 0x10):
            # SYN without ACK: a new connection attempt
            # Each SYN is its own event, so key it by packet index
            syns[target].append((float(packet.time), len(syns[target])))
            sources[target].add(packet[IP].src)
        elif (flags & 0x10) and not (flags & 0x07):
            # ACK without SYN, FIN or RST: the client finishing a handshake
            # or continuing a connection to the target
            acks[target] += 1

    for (destination_ip, destination_port), events in syns.items():
        total_syns = len(events)
        peak = max_in_window(events)
        ack_ratio = acks[(destination_ip, destination_port)] / total_syns

        if peak >= SYN_FLOOD_THRESHOLD and ack_ratio < SYN_FLOOD_ACK_RATIO:
            alerts.append(
                "POSSIBLE SYN FLOOD DETECTED!\n"
                f"Target: {destination_ip}:{destination_port}\n"
                f"Peak SYNs: {peak} in {TIME_WINDOW} seconds\n"
                f"Total SYNs: {total_syns}\n"
                f"Unique source IPs: "
                f"{len(sources[(destination_ip, destination_port)])}\n"
                f"Handshakes completed: {ack_ratio:.0%}"
            )

    return alerts


def detect_cleartext_protocols(packets):
    seen = set()
    alerts = []

    for packet in packets:
        if IP not in packet or TCP not in packet:
            continue

        # Only flag packets that carry data, so scans and empty
        # handshakes to these ports are not reported
        if len(packet[TCP].payload) == 0:
            continue

        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

        if destination_port in CLEARTEXT_PORTS:
            client, server, port = (
                packet[IP].src, packet[IP].dst, destination_port
            )
        elif source_port in CLEARTEXT_PORTS:
            client, server, port = (
                packet[IP].dst, packet[IP].src, source_port
            )
        else:
            continue

        # One alert per client, server and protocol
        if (client, server, port) in seen:
            continue
        seen.add((client, server, port))

        alerts.append(
            "CLEARTEXT PROTOCOL DETECTED!\n"
            f"Protocol: {CLEARTEXT_PORTS[port]} (port {port})\n"
            f"Client: {client}\n"
            f"Server: {server}\n"
            "Data, including any logins, is sent unencrypted"
        )

    return alerts


def generate_traffic_statistics(packets):
    protocols = Counter()
    source_ips = Counter()
    destination_ips = Counter()
    destination_ports = Counter()

    for packet in packets:
        if ARP in packet:
            protocols["ARP"] += 1
        elif TCP in packet:
            protocols["TCP"] += 1
        elif UDP in packet:
            protocols["UDP"] += 1
        elif ICMP in packet:
            protocols["ICMP"] += 1
        else:
            protocols["Other"] += 1

        if IP in packet:
            source_ips[packet[IP].src] += 1
            destination_ips[packet[IP].dst] += 1

        if TCP in packet:
            destination_ports[("TCP", packet[TCP].dport)] += 1
        elif UDP in packet:
            destination_ports[("UDP", packet[UDP].dport)] += 1

    unique_ips = set(source_ips) | set(destination_ips)

    statistics = [
        "NETWORK TRAFFIC STATISTICS",
        "-" * 40,
        f"Unique IPv4 addresses: {len(unique_ips)}",
        f"Unique source IPv4 addresses: {len(source_ips)}",
        f"Unique destination IPv4 addresses: {len(destination_ips)}",
        "",
        "Protocol Distribution:"
    ]

    for protocol in ["TCP", "UDP", "ICMP", "ARP", "Other"]:
        count = protocols[protocol]
        percentage = (count / len(packets) * 100) if packets else 0
        statistics.append(
            f"{protocol}: {count} packets ({percentage:.1f}%)"
        )

    statistics.append("\nTop 5 Source IPv4 Addresses:")

    for ip, count in source_ips.most_common(5):
        statistics.append(f"{ip}: {count} packets")

    statistics.append("\nTop 5 Destination Ports:")

    for (protocol, port), count in destination_ports.most_common(5):
        statistics.append(f"{protocol}/{port}: {count} packets")

    return "\n".join(statistics)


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

    detectors = [
        ("Port scan alerts", detect_port_scans),
        ("Horizontal scan alerts", detect_horizontal_scans),
        ("ARP change alerts", detect_arp_changes),
        ("Ping sweep alerts", detect_ping_sweeps),
        ("SYN flood alerts", detect_syn_floods),
        ("Cleartext protocol alerts", detect_cleartext_protocols),
    ]

    report = [
        "PCAP SECURITY ANALYSIS REPORT",
        "=" * 40,
        f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"File: {filename}",
        f"Total packets: {len(packets)}",
    ]
    all_alerts = []

    for label, detector in detectors:
        alerts = detector(packets)
        report.append(f"{label}: {len(alerts)}")
        all_alerts.extend(alerts)

    report.append("-" * 40)

    if all_alerts:
        report.extend(all_alerts)
    else:
        report.append(
            "No suspicious activity detected by the current rules."
        )
    report.append("=" * 40)
    report.append(generate_traffic_statistics(packets))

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

