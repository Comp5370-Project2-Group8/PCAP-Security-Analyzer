
from scapy.all import Ether, IP, TCP, ICMP, wrpcap
from pathlib import Path
import time

# Create folder if needed
pcap_folder = Path("pcap")
pcap_folder.mkdir(exist_ok=True)

start_time = time.time()


def create_packet(port, timestamp):
    packet = (
        Ether(dst="ff:ff:ff:ff:ff:ff")
        / IP(src="10.0.0.30", dst="10.0.1.30")
        / TCP(sport=45000, dport=port, flags="S")
    )

    packet.time = timestamp
    return packet


# TEST 1: Fast scan
# 10 different ports within 5 seconds
fast_packets = []

for i in range(10):
    packet = create_packet(
        port=2000 + i,
        timestamp=start_time + (i * 0.5)
    )
    fast_packets.append(packet)

wrpcap(str(pcap_folder / "fast_scan.pcap"), fast_packets)
print("Created: pcap/fast_scan.pcap")


# TEST 2: Slow scan
# 10 different ports over 90 seconds
slow_packets = []

for i in range(10):
    packet = create_packet(
        port=3000 + i,
        timestamp=start_time + (i * 10)
    )
    slow_packets.append(packet)

wrpcap(str(pcap_folder / "slow_scan.pcap"), slow_packets)
print("Created: pcap/slow_scan.pcap")


# TEST 3: Slow ping sweep
# 10 different hosts pinged over 90 seconds (should NOT alert)
slow_sweep_packets = []

for i in range(10):
    packet = (
        Ether(dst="ff:ff:ff:ff:ff:ff")
        / IP(src="10.0.0.40", dst=f"10.0.2.{i + 1}")
        / ICMP(type=8)
    )
    packet.time = start_time + (i * 10)
    slow_sweep_packets.append(packet)

wrpcap(str(pcap_folder / "slow_sweep.pcap"), slow_sweep_packets)
print("Created: pcap/slow_sweep.pcap")


# TEST 4: Busy but healthy server
# 150 connections in 3 seconds, each completing its handshake
# (should NOT alert as a SYN flood)
busy_packets = []

for i in range(150):
    client = f"192.168.5.{(i % 250) + 1}"
    client_port = 40000 + i
    timestamp = start_time + (i * 0.02)

    syn = (
        Ether(dst="ff:ff:ff:ff:ff:ff")
        / IP(src=client, dst="10.0.1.70")
        / TCP(sport=client_port, dport=443, flags="S")
    )
    syn.time = timestamp

    ack = (
        Ether(dst="ff:ff:ff:ff:ff:ff")
        / IP(src=client, dst="10.0.1.70")
        / TCP(sport=client_port, dport=443, flags="A")
    )
    ack.time = timestamp + 0.005

    busy_packets.extend([syn, ack])

wrpcap(str(pcap_folder / "busy_server.pcap"), busy_packets)
print("Created: pcap/busy_server.pcap")

print("Edge-case PCAP files created successfully!")

