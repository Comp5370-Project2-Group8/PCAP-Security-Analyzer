#Threshold Configuration for PCAP Analyzer
#Allows users to change port scan detection settings.

import argparse
import analyzer
from scapy.all import rdpcap


def main():
    #set up command-line arguments.
    parser = argparse.ArgumentParser(
        description="PCAP Analyzer with custom detection thresholds"
    )

    #required PCAP file.
    parser.add_argument(
        "pcap_file",
        help="Path to the PCAP file"
    )

    #optional detection settings.
    parser.add_argument(
        "--threshold",
        type=int,
        default=10,
        help="Minimum number of unique ports (default: 10)"
    )

    parser.add_argument(
        "--window",
        type=float,
        default=10,
        help="Time window in seconds (default: 10)"
    )

    args = parser.parse_args()

    #check that the settings are valid.
    if args.threshold < 1 or args.window <= 0:
        parser.error("Threshold and time window must be positive.")

    #update detection settings for this run only.
    analyzer.PORT_THRESHOLD = args.threshold
    analyzer.TIME_WINDOW = args.window

    #read the PCAP file.
    try:
        packets = rdpcap(args.pcap_file)
    except (OSError, ValueError) as error:
        print(f"Error reading PCAP: {error}")
        return

    #run the existing detection functions.
    port_alerts = analyzer.detect_port_scans(packets)
    arp_alerts = analyzer.detect_arp_changes(packets)

    #display detection settings and results.
    print("\nPCAP THRESHOLD ANALYSIS")
    print("=" * 40)
    print(f"File: {args.pcap_file}")
    print(f"Total packets: {len(packets)}")
    print(f"Port threshold: {args.threshold}")
    print(f"Time window: {args.window} seconds")
    print(f"Port scan alerts: {len(port_alerts)}")
    print(f"ARP change alerts: {len(arp_alerts)}")
    print("-" * 40)

    #display detected events.
    if port_alerts or arp_alerts:
        for alert in port_alerts + arp_alerts:
            print(f"\n{alert}")
    else:
        print("No suspicious activity detected.")


if __name__ == "__main__":
    main()
