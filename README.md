# Packet Sniffer & Network IDS

Real-time packet capture and intrusion detection system. Monitors network traffic, detects anomalies (port scans, suspicious ports, unusual patterns), and logs alerts.

## Features

- **Live packet capture** using Scapy
- **Anomaly detection** (port scanning, suspicious ports, protocol anomalies)
- **Whitelist support** (ignore known good IPs like CDNs)
- **JSON logging** for alert archival and analysis
- **Real-time monitoring** with configurable thresholds

## Installation

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

Monitor your network (requires sudo for packet capture):

```bash
sudo python monitor.py --interface en0
```

Save alerts to JSON:

```bash
sudo python monitor.py --interface en0 --output alerts.json
```

Capture specific packet count:

```bash
sudo python monitor.py --interface en0 --output alerts.json --count 500
```

## How It Works

1. **Packet Capture** (sniffer.py) - Raw packet capture using Scapy
2. **IDS Engine** (ids.py) - Detects anomalies (port scans, suspicious ports, whitelisting)
3. **Monitoring** (monitor.py) - Orchestrates capture + detection + logging

## Detection Rules

- **Port Scanning**: >10 unique ports to same destination in 60 seconds
- **Suspicious Ports**: Connections to known malware ports (31337, 4444, etc.)
- **Whitelisting**: Known good IPs (CDNs, public DNS) are ignored

## Example Output

```json
{
  "timestamp": "2026-07-13T15:53:21.625521",
  "interface": "en0",
  "packets_captured": 100,
  "total_alerts": 0,
  "alerts": []
}
```

## Requirements

- Python 3.7+
- Scapy
- Sudo access (for packet capture)

## Legal Note

Only monitor networks you own or have permission to monitor. Unauthorized network monitoring is illegal.