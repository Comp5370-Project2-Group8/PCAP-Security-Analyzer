# PCAP-Security-Analyzer

A small Python command-line tool that reads a packet capture (`.pcap`) file and flags suspicious network activity. It is built on [Scapy](https://scapy.net/).

## What it detects

- **Port scans**: one source sending TCP SYN packets to 10 or more different ports on the same target within a 10-second window.
- **ARP changes**: an IP address that is announced in ARP packets by a different MAC address than before. This is a common sign of ARP spoofing or a man-in-the-middle attack.

You can change the port-scan limits with `PORT_THRESHOLD` and `TIME_WINDOW` at the top of `analyzer.py`.

## Setup

```bash
pip install -r requirements.txt
```

## Usage

```bash
python3 analyzer.py pcap/port_scan_only.pcap
```

The report is printed to the terminal and saved to `results/<capture>_report_<timestamp>.txt`. It includes the total packet count, how many alerts of each type were found and the details of each alert.

## Test captures

The `pcap/` folder holds sample captures. To regenerate them, run:

| Script | Creates | Purpose |
| --- | --- | --- |
| `generate_pcaps.py` | `generated_traffic.pcap` | Normal traffic mixed with a port scan and an ARP change |
| `generate_test_cases.py` | `normal_only.pcap`, `port_scan_only.pcap`, `arp_change_only.pcap` | One behaviour per file |
| `generate_edge_cases.py` | `fast_scan.pcap`, `slow_scan.pcap` | Checks the time window: the fast scan should trigger an alert and the slow scan should not |

```bash
python3 generate_test_cases.py
python3 analyzer.py pcap/normal_only.pcap
```
