# 🛡️ NetSentinel
### Network Monitoring & Threat Detection Platform

NetSentinel is a Python-based network monitoring and threat detection project designed to analyze network traffic, identify suspicious activity, and generate security reports.

The project explores practical cybersecurity concepts, including packet capture, network scanning, traffic analysis, and rule-based threat detection.

## 🚀 Features

- **Network Scanning:** Discover hosts and services on an authorized network.
- **Packet Capture:** Capture network packets for traffic analysis.
- **Traffic Analysis:** Examine network communication patterns.
- **Threat Detection:** Identify potentially suspicious network activity.
- **Database Storage:** Store monitoring and detection results using SQLite.
- **Report Generation:** Generate reports containing security findings.

## 🧰 Technologies

| Technology | Purpose |
|---|---|
| Python | Core development |
| Scapy | Packet capture and analysis |
| Nmap | Network discovery and scanning |
| SQLite | Data storage |
| Wireshark | Network traffic inspection |
| Streamlit | Dashboard interface (if implemented) |

## 🏗️ Project Structure

```text
NetSentinel/
├── app.py
├── database/
│   ├── __init__.py
│   └── storage.py
├── modules/
│   ├── __init__.py
│   ├── detection_engine.py
