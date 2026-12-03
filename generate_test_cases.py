
from scapy.all import Ether, IP, TCP, ARP, ICMP, Raw, wrpcap
from pathlib import Path
import random
import time

# Folder for test PCAP files
pcap_folder = Path("pcap")
pcap_folder.mkdir(exist_ok=True)

# Starting timestamp for test packets
start_time = time.time()


def save_capture(filename, packets):
    path = pcap_folder / filename
    wrpcap(str(path), packets)
    print(f"Created: {path} ({len(packets)} packets)")


def create_tcp_packet(source, destination, port, timestamp):
    packet = (
        Ether(dst="ff:ff:ff:ff:ff:ff")
        / IP(src=source, dst=destination)
        / TCP(sport=random.randint(20000, 60000),
              dport=port, flags="S")
    )
    packet.time = timestamp
    return packet


# TEST 1: Normal traffic
# Fewer than 10 unique ports in a 10-second window
normal_packets = []

for i in range(30):
    packet = create_tcp_packet(
        "10.0.0.10",
        "10.0.1.10",
        random.choice([80, 443, 8080]),
        start_time + i
    )
    normal_packets.append(packet)

save_capture("normal_only.pcap", normal_packets)


# TEST 2: Port scanning
# 15 unique destination ports within 10 seconds
scan_packets = []

for i in range(15):
    packet = create_tcp_packet(
        "10.0.0.20",
        "10.0.1.20",
        1000 + i,
        start_time + (i * 0.2)
    )
    scan_packets.append(packet)

save_capture("port_scan_only.pcap", scan_packets)


# TEST 3: Suspicious ARP change
# Same IP address advertised by two different MAC addresses
arp_packets = []

for i, mac in enumerate([
    "02:00:00:00:00:01",
    "02:00:00:00:00:02"
]):
    packet = (
        Ether(dst="ff:ff:ff:ff:ff:ff")
        / ARP(
            op=2,
            psrc="192.168.1.50",
            hwsrc=mac,
            pdst="192.168.1.1"
        )
    )
    packet.time = start_time + i
    arp_packets.append(packet)

save_capture("arp_change_only.pcap", arp_packets)


# TEST 4: Ping sweep
# One source pings 15 different hosts within 3 seconds
sweep_packets = []

for i in range(15):
    packet = (
        Ether(dst="ff:ff:ff:ff:ff:ff")
        / IP(src="10.0.0.40", dst=f"10.0.2.{i + 1}")
        / ICMP(type=8)
    )
    packet.time = start_time + (i * 0.2)
    sweep_packets.append(packet)

save_capture("ping_sweep_only.pcap", sweep_packets)


# TEST 5: SYN flood
# 200 SYNs from random (spoofed) sources to one web server in 2 seconds,
# with no handshakes completed
flood_packets = []

for i in range(200):
    packet = create_tcp_packet(
        f"172.16.{random.randint(0, 255)}.{random.randint(1, 254)}",
        "10.0.1.50",
        80,
        start_time + (i * 0.01)
    )
    flood_packets.append(packet)

save_capture("syn_flood_only.pcap", flood_packets)


# TEST 6: Cleartext protocols
# An FTP login and a Telnet session, both sending data unencrypted
cleartext_packets = []
cleartext_sessions = [
    (21, [b"USER admin\r\n", b"PASS hunter2\r\n"]),
    (23, [b"login: admin\r\n"]),
]

for port, payloads in cleartext_sessions:
    for payload in payloads:
        packet = (
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / IP(src="10.0.0.60", dst="10.0.1.60")
            / TCP(sport=50000, dport=port, flags="PA")
            / Raw(load=payload)
        )
        packet.time = start_time + len(cleartext_packets)
        cleartext_packets.append(packet)

save_capture("cleartext_only.pcap", cleartext_packets)

print("All independent test PCAP files created!")

