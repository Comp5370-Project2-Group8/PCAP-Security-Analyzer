
from scapy.all import Ether, IP, TCP, ARP, wrpcap
from pathlib import Path
import random
import time

# Folder for test PCAP files
pcap_folder = Path("pcaps")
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

print("All independent test PCAP files created!")

