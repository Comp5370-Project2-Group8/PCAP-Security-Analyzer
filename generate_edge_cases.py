
from scapy.all import Ether, IP, TCP, wrpcap
from pathlib import Path
import time

# Create folder if needed
pcap_folder = Path("pcaps")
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
print("Created: pcaps/fast_scan.pcap")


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
print("Created: pcaps/slow_scan.pcap")

print("Edge-case PCAP files created successfully!")

