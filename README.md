# 🔍 PinDoster - Network Protocol Analyzer

[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![Status](https://img.shields.io/badge/Status-Active-brightgreen.svg)](https://github.com/Nekicj/PinDoster)

> A lightweight, powerful network protocol analyzer and packet sniffer for real-time traffic inspection, protocol analysis, and network monitoring.
![main](images/main.jpeg)
📦 Quick Start
bash

# Clone and install
git clone https://github.com/Nekicj/PinDoster.git
cd PinDoster
python -m venv venv
source venv/bin/activate  # Linux/Mac: venv\Scripts\activate (Windows)

# Install dependencies
pip install scapy rich prompt_toolkit psutil click

# List available network interfaces
python list_interfaces.py

# Start real-time monitoring (admin privileges may be needed)
sudo python live_monitoring.py -i eth0

🚀 Features
Protocol Support

    Core: IP, TCP, UDP, ICMP

    Application: HTTP, DNS, SMTP

    Detection: SSH, FTP, and others via fingerprinting

Analysis Capabilities

    📊 Real-time packet capture & visualization

    🔍 Deep Packet Inspection (DPI)

    🚨 Anomaly detection (port scans, traffic spikes)

    📈 Bandwidth monitoring & connection tracking

    🎯 Protocol-specific analysis

📖 Usage Examples
Basic Packet Capture
bash

# Capture from network interface
python basic_capture.py -i eth0 -c 20 --filter "tcp port 80"

# Read from PCAP file
python basic_capture.py -f capture.pcap -c 15

Live Monitoring Dashboard (Recommended)
bash

# Start interactive dashboard
python live_monitoring.py -i eth0

# With custom settings
python live_monitoring.py -i eth0 \
  --refresh-interval 0.5 \
  --buffer-size 2000 \
  --filter "tcp" \
  --alert-threshold 3

Controls in Live Mode:

    q - Quit

    f - Apply filter (e.g., "tcp", "ip:192.168.1.1", "port:80", "all")

    c - Clear alerts

    r - Reset statistics

Advanced Protocol Analysis
bash

# Analyze HTTP traffic
python protocol_analysis.py -i eth0 -c 50 --protocol http

# Analyze DNS traffic
python protocol_analysis.py -i eth0 -c 30 --protocol dns --filter "udp port 53"

# Comprehensive analysis from file
python protocol_analysis.py -f traffic.pcap -c 100 --protocol all

Interactive CLI
bash

python -m src.main interactive
python src/main.py interactive

🛠️ Installation Details
Requirements

    Python 3.9 or higher

    Administrator/root privileges for packet capture

    Works on Windows, macOS, and Linux

Permissions
bash

# Linux/Mac
sudo python live_monitoring.py -i eth0

# Windows: Run as Administrator

🏗️ Project Structure
text

PinDoster/
├── basic_capture.py          # Basic packet capture
├── live_monitoring.py        # Real-time monitoring (main)
├── protocol_analysis.py      # Protocol-specific analysis
├── list_interfaces.py        # List network interfaces
├── src/
│   ├── main.py              # CLI interface
│   ├── protocol_parser/
│   │   └── parser.py        # Core protocol parser
│   ├── packet_capture/
│   │   └── capture_engine.py # Capture engine
│   └── cli/
│       └── interface.py     # CLI implementation
└── tests/                   # Test suite

🔧 Common Use Cases
Monitor Web Traffic
bash

python live_monitoring.py -i eth0 --filter "tcp port 80 or tcp port 443"

Analyze DNS Queries
bash

python protocol_analysis.py -i eth0 --protocol dns --filter "udp port 53"

Detect Network Scans
bash

python live_monitoring.py -i eth0 --alert-threshold 5

Analyze Saved Traffic
bash

python basic_capture.py -f suspicious_traffic.pcap -c 50
python protocol_analysis.py -f suspicious_traffic.pcap --protocol all

🧪 Testing
bash

# Run all tests
python -m pytest tests/ -v

# Test protocol handlers
python tests/test_protocol_handlers.py

# Test protocol parser
python tests/test_protocol_parser.py=

# Linux: Use sudo or set capabilities
sudo python live_monitoring.py -i eth0

# Alternative: Set capabilities (Linux)
sudo setcap cap_net_raw=eip $(which python3)

Interface Not Found
bash

# List all available interfaces
python list_interfaces.py

# Common interface names:
# Linux: eth0, wlan0
# macOS: en0, en1
# Windows: Ethernet, Wi-Fi

Import Errors
bash

# Ensure you're in the project directory
cd PinDoster

# Add src to Python path (Linux/Mac)
export PYTHONPATH="${PYTHONPATH}:$(pwd)/src"

📋 Available Commands
Command	Description	Example
basic_capture.py	Simple packet capture	-i eth0 -c 10
live_monitoring.py	Real-time dashboard	-i eth0 --refresh 0.5
protocol_analysis.py	Deep protocol analysis	-i eth0 --protocol http
list_interfaces.py	List network interfaces	(no arguments)
src/main.py interactive	Interactive CLI	(no arguments)
📊 Supported Filters

BPF (Berkeley Packet Filter) syntax is supported:

    tcp port 80 - TCP traffic on port 80

    udp port 53 - DNS traffic

    icmp - ICMP packets

    host 192.168.1.1 - Traffic to/from specific IP

    net 192.168.0.0/24 - Traffic in subnet

🚨 Security Notes

Important: Only use this tool on networks you own or have explicit permission to monitor. Unauthorized network monitoring may be illegal in your jurisdiction.
👤 Contributing

    Fork the repository

    Create a feature branch (git checkout -b feature/amazing-feature)

    Commit your changes (git commit -m 'Add amazing feature')

    Push to the branch (git push origin feature/amazing-feature)

    Open a Pull Request

📄 License

This project is licensed under the MIT License. See LICENSE for details.
🎯 Getting Started Checklist

    Install Python 3.9+

    Clone repository

    Create virtual environment

    Install dependencies

    List interfaces with list_interfaces.py

    Start with live_monitoring.py

    Explore protocol-specific analysis

For questions or issues, please open an issue on GitHub.

PinDoster - See your network in a new light 🔍
