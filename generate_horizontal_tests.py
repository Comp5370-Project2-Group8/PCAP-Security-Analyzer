
from scapy.all import Ether, IP, TCP, wrpcap
from pathlib import Path

output_folder = Path("pcap")
output_folder.mkdir(exist_ok=True)


def generate_capture(filename, hosts, interval):
    packets = []
    start_time = 1700000000

    for i in range(hosts):
        packet = (
            Ether()
            / IP(src="10.0.0.40", dst=f"10.0.1.{i + 1}")
            / TCP(sport=50000 + i, dport=22, flags="S")
        )

        packet.time = start_time + (i * interval)
        packets.append(packet)

    wrpcap(str(output_folder / filename), packets)
    print(f"Created {filename}: {len(packets)} packets")


# Suspicious: 12 different hosts within 5.5 seconds
generate_capture("horizontal_scan_only.pcap", 12, 0.5)

# Below threshold: only 5 different hosts
generate_capture("horizontal_below_threshold.pcap", 5, 0.5)

# Slow scan: 12 hosts spread across 110 seconds
generate_capture("horizontal_slow_scan.pcap", 12, 10)
