# NetSentinel

General network monitoring dashboard by Mohamed Dhia Sakkar. All rights reserved. It discovers hosts, captures packet metadata, reviews traffic, flags unusual activity, and exports a report.

## Run it

From the project folder:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Open the URL :https://netsentinel-aay9.onrender.com
  
  Open NetSentinel

You also need the `nmap` program on your PATH for the scanner (`sudo pacman -S nmap` on Arch). Packet capture uses Scapy.

### What needs extra permission

| Action | Permission |
|---|---|
| Dashboard, analysis, detection, reports, sample data | Normal user |
| Network scan | Normal user. Scans use TCP connect (`nmap -sT`) and only accept private addresses up to a /16 |
| Live packet capture | Permission to open the interface (`CAP_NET_RAW` or root). If you do not have it, use **Load sample session** on **Start here** |

## How a session works

1. **Start here** explains the path. **Load sample session** fills in a fake scan and a small packet set so the later pages work immediately.
2. **Network scanner** asks nmap which hosts answer and which ports are open. Pick a port preset or type your own list (`22,80,443` or `1-1024`). Turn on service versions only when you want names and banners; that pass is slower. Results are stored in `database/netsentinel.db`.
3. **Packet capture** keeps metadata only: time, addresses, protocol, ports, TCP flags, and size. You can limit it to TCP, UDP, or ICMP, and optionally to one port. The capture stops at the packet count or the timeout, whichever comes first.
4. **Traffic analysis** counts protocols, top sources, top destinations, and top destination ports from the packets in this browser session.
5. **Threat detection** is a set of counters you can tune:
   - too many packets from one source
   - too many distinct destination ports (a rough scan signal)
   - too many distinct destinations
   - packets to SSH, Telnet, SMB, RDP, VNC, plus any extra ports you list
6. **Reports** builds one JSON document from the current scan, traffic stats, and alerts. The app writes `reports/netsentinel_report.json` and also offers a download. Nothing is sent off the machine.

The dashboard shows this session’s counts next to what is already stored in SQLite.

## Project layout

```text
NetSentinel/
├── app.py                      Streamlit pages
├── database/storage.py         SQLite scans, traffic, alerts
├── modules/scanner.py          Private-network nmap scan
├── modules/packet_capture.py   Interface list and metadata capture
├── modules/traffic_analyzer.py Protocol and talker counts
├── modules/detection_engine.py Threshold rules
└── modules/report_generator.py JSON report
```
