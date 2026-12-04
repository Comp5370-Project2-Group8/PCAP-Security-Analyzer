#Automated Test Runner for PCAP Analyzer
#Tests detection results using different settings.

from pathlib import Path
from scapy.all import rdpcap
import analyzer


#test name, file, threshold, window, expected port alerts, expected ARP alerts
test_cases = [
    ("Normal Traffic", "pcap/normal_only.pcap", 10, 10, 0, 0),
    ("Port Scan", "pcap/port_scan_only.pcap", 10, 10, 1, 0),
    ("ARP Change", "pcap/arp_change_only.pcap", 10, 10, 0, 1),
    ("High Threshold", "pcap/port_scan_only.pcap", 20, 10, 0, 0),
    ("Slow Scan", "pcap/slow_scan.pcap", 10, 10, 0, 0),
    ("Extended Window", "pcap/slow_scan.pcap", 10, 100, 1, 0),
]


def run_test(name, filename, threshold, window, expected_port, expected_arp):
    #check whether the PCAP file exists.
    if not Path(filename).is_file():
        print(f"{name:<20} FAIL (File not found)")
        return False

    #apply the settings for this test.
    analyzer.PORT_THRESHOLD = threshold
    analyzer.TIME_WINDOW = window

    #read packets and run detection.
    try:
        packets = rdpcap(filename)
        port_alerts = analyzer.detect_port_scans(packets)
        arp_alerts = analyzer.detect_arp_changes(packets)
    except Exception as error:
        print(f"{name:<20} FAIL ({error})")
        return False

    #compare actual results with expected results.
    actual_port = len(port_alerts)
    actual_arp = len(arp_alerts)

    passed = (
        actual_port == expected_port
        and actual_arp == expected_arp
    )

    status = "PASS" if passed else "FAIL"
    print(f"{name:<20} {status}")

    #display details if the test fails.
    if not passed:
        print(f"  Expected: Port={expected_port}, ARP={expected_arp}")
        print(f"  Actual:   Port={actual_port}, ARP={actual_arp}")

    return passed


def main():
    #display the test report header.
    print("\nPCAP AUTOMATED TEST RESULTS")
    print("=" * 40)

    passed_count = 0

    #run all test cases.
    for test in test_cases:
        if run_test(*test):
            passed_count += 1

    #display the final summary.
    total = len(test_cases)
    print("-" * 40)
    print(f"Total Tests: {total}")
    print(f"Passed: {passed_count}")
    print(f"Failed: {total - passed_count}")


if __name__ == "__main__":
    main()
