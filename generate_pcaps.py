
import random
from scapy.all import Ether, IP, TCP, ARP, wrpcap
from pathlib import Path

# Create folder if needed
pcap_folder = Path("pcap")
pcap_folder.mkdir(exist_ok=True)

packets = []

# Generate normal network traffic
for i in range(50):
    source_ip = f"192.168.1.{random.randint(2, 100)}"
    destination_ip = f"192.168.1.{random.randint(101, 200)}"
    destination_port = random.choice([22, 53, 80, 443, 8080])

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / IP(
        src=source_ip,
        dst=destination_ip
    ) / TCP(
        dport=destination_port
    )

    packets.append(packet)


# Generate simulated port scanning
scanner_ip = f"10.0.0.{random.randint(2, 100)}"
target_ip = f"10.0.1.{random.randint(2, 100)}"

start_port = random.randint(1000, 5000)

for port in range(start_port, start_port + 20):
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / IP(
        src=scanner_ip,
        dst=target_ip
    ) / TCP(
        dport=port,
        flags="S"
    )

    packets.append(packet)


# Generate simulated suspicious ARP activity
normal_mac = "02:00:00:00:00:01"
changed_mac = "02:00:00:00:00:02"

arp_ip = f"192.168.2.{random.randint(2, 200)}"

# First IP-to-MAC mapping
packets.append(
    Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2,
        psrc=arp_ip,
        hwsrc=normal_mac
    )
)

# Same IP with a different MAC address
packets.append(
    Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2,
        psrc=arp_ip,
        hwsrc=changed_mac
    )
)


# Save all packets to the PCAP file
wrpcap(str(pcap_folder / "generated_traffic.pcap"), packets)

print(f"Successfully generated {len(packets)} packets!")
print("Saved to pcap/generated_traffic.pcap")

