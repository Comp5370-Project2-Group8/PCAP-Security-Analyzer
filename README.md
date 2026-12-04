# PCAP-Security-Analyzer

A small Python command-line tool that reads a packet capture (`.pcap`) file and flags suspicious network activity. It is built on [Scapy](https://scapy.net/).

## What it detects

- **Port scans**: one source sending TCP SYN packets to 10 or more different ports on the same target within a 10-second window.
- **Horizontal port scans**: one source sending TCP SYN packets to the same destination port on 10 or more different hosts within a 10-second window.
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

## Network traffic statistics

The analyzer also summarizes network traffic, including unique IPv4 addresses, protocol distribution, the top five source IP addresses, and the top five destination ports.

## Test captures

The `pcap/` folder holds sample captures. To regenerate them, run:

| Script | Creates | Purpose |
| --- | --- | --- |
| `generate_pcaps.py` | `generated_traffic.pcap` | Normal traffic mixed with a port scan and an ARP change |
| `generate_test_cases.py` | `normal_only.pcap`, `port_scan_only.pcap`, `arp_change_only.pcap`, `ping_sweep_only.pcap`, `syn_flood_only.pcap`, `cleartext_only.pcap` | One behaviour per file |
| `generate_edge_cases.py` | `fast_scan.pcap`, `slow_scan.pcap`, `slow_sweep.pcap`, `busy_server.pcap` | Checks the limits: the fast scan should trigger an alert, while the slow scan, slow sweep and busy server should not |
| `generate_horizontal_tests.py` | `horizontal_scan_only.pcap`, `horizontal_below_threshold.pcap`, `horizontal_slow_scan.pcap` | Tests horizontal scan detection, the host threshold, and the time window limitation |

```bash
python3 generate_test_cases.py
python3 analyzer.py pcap/normal_only.pcap
```
To generate and test horizontal port scan captures:

```bash
python3 generate_horizontal_tests.py
python3 analyzer.py pcap/horizontal_scan_only.pcap
python3 analyzer.py pcap/horizontal_below_threshold.pcap
python3 analyzer.py pcap/horizontal_slow_scan.pcap
```

The fast horizontal scan should trigger an alert, while the below-threshold and slow horizontal scans should not.



## Custom threshold configuration

The `threshold_analyzer.py` script allows users to adjust the port scan detection threshold and time window without modifying the original `analyzer.py`.

The default settings are 10 unique destination ports within 10 seconds.

### Usage

Run with default settings:

```bash
python3 threshold_analyzer.py pcap/port_scan_only.pcap
```

Run with custom settings:

```bash
python3 threshold_analyzer.py pcap/port_scan_only.pcap --threshold 20 --window 10
```

### Options

- `--threshold`: Minimum number of unique destination ports required to trigger a port scan alert (default: 10).
- `--window`: Time window in seconds used for port scan detection (default: 10).

The script reuses the existing port scan and ARP change detection functions and displays the selected settings and results in the terminal.

This feature supports comparing detection results under different threshold settings.

## Automated testing

The `run_tests.py` script automatically runs six predefined test cases using sample PCAP files and detection settings.

### Test cases

| Test | Description |
| --- | --- |
| Normal Traffic | Verifies that normal traffic does not trigger port scan or ARP change alerts |
| Port Scan | Verifies detection of a simulated port scan |
| ARP Change | Verifies detection of an unexpected ARP mapping change |
| High Threshold | Verifies that a higher port threshold changes detection results |
| Slow Scan | Verifies that a slow scan is not detected within a short time window |
| Extended Window | Verifies that a longer time window allows slow scan detection |

### Usage

```bash
python3 run_tests.py
```

The script compares actual port scan and ARP change alert counts with expected results. Each test displays PASS or FAIL, followed by a summary of the total number of passed and failed tests.

### Test results

During initial testing, all six test cases passed.

```text
PCAP AUTOMATED TEST RESULTS
========================================
Normal Traffic       PASS
Port Scan            PASS
ARP Change           PASS
High Threshold       PASS
Slow Scan            PASS
Extended Window      PASS
----------------------------------------
Total Tests: 6
Passed: 6
Failed: 0
```

Both scripts reuse the existing detection functions without modifying the original analyzer code.
