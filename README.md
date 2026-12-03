# Cybeezy — TCP Port Scan Detector

A Python script that captures live TCP traffic, then analyzes it for port scan activity and failed connection attempts.

## What it does

- **Captures** 200 TCP packets on a target host and writes them to `packet_data.json`
- **Detects port scans** — flags any source that sends SYNs to more than 5 distinct ports on the same target
- **Tracks failed connections** — matches SYN packets to RST responses using the full 4-tuple; counts refused connection attempts per scanner/target pair
- **Prints a report** with two sections: `SCAN DETECTED` and `FAILED CONNECTIONS`

## Setup

```bash
python -m pip install scapy
```

Scapy requires admin/root to capture packets.

## How to run

**On the machine being monitored (10.0.0.52):**

```bash
python scan.py
```

This runs `analyze_packets()` against an existing `packet_data.json`. To capture first, uncomment `capture_packets()` at the bottom of the file.

**On another machine (the scanner):**

```bash
nmap -sS -p 1-100 10.0.0.52
```

Disable the Windows firewall on the monitored machine first, or the RSTs won't reach the scanner and the failed-connection rule won't fire.

## Files

| File | Purpose |
| --- | --- |
| `scan.py` | Capture and analysis script |
| `packet_data.json` | Raw packet log written by `capture_packets()` |
