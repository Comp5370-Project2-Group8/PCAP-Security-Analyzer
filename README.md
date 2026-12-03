# PCAP-Security-Analyzer

A small Python command-line tool that reads a packet capture (`.pcap`) file and flags suspicious network activity. It is built on [Scapy](https://scapy.net/).

## What it detects

- **Port scans**: one source sending TCP SYN packets to 10 or more different ports on the same target within a 10-second window.
- **ARP changes**: an IP address that is announced in ARP packets by a different MAC address than before. This is a common sign of ARP spoofing or a man-in-the-middle attack.
- **Ping sweeps**: one source sending ICMP echo requests (pings) to 10 or more different hosts within a 10-second window.
- **SYN floods**: 100 or more TCP SYNs to one service (IP and port) within a 10-second window, where fewer than half are followed by a completed handshake. Requiring incomplete handshakes keeps a busy but healthy server from being flagged.
- **Cleartext protocols**: FTP, Telnet, POP3 or IMAP traffic carrying data, which means logins and content are sent unencrypted. Empty packets, such as scan probes, are ignored. HTTP is left out because it would flag almost every capture.

You can change these limits in the settings at the top of `analyzer.py`.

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
| `generate_test_cases.py` | `normal_only.pcap`, `port_scan_only.pcap`, `arp_change_only.pcap`, `ping_sweep_only.pcap`, `syn_flood_only.pcap`, `cleartext_only.pcap` | One behaviour per file |
| `generate_edge_cases.py` | `fast_scan.pcap`, `slow_scan.pcap`, `slow_sweep.pcap`, `busy_server.pcap` | Checks the limits: the fast scan should trigger an alert, while the slow scan, slow sweep and busy server should not |

```bash
python3 generate_test_cases.py
python3 analyzer.py pcap/normal_only.pcap
```
