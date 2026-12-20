# NetSec Toolkit

A lightweight, containerized network security toolkit written in Python for automated port scanning, service/vulnerability enumeration, and basic network anomaly detection.

> **Disclaimer:** This tool is intended strictly for educational purposes and authorized security testing on networks you own or have explicit permission to assess.

## Features

- **`scanner.py`**  Multithreaded TCP port discovery (`ThreadPoolExecutor`) feeding Nmap (`-sV`, `--script vuln`) only on open ports, combined with Vulners API CVE lookups using extracted product/version metadata. Supports JSON and CSV exports.
- **`traffic_analyser.py`**  Real-time IP packet capture using Scapy with encapsulated state, memory bounds (`max_packets`), protocol mapping, and heuristic anomaly detection for **TCP SYN floods** and **port scans** (distinct destination ports per source IP).
- **`Containerized & CI-ready`**  Ships with a minimal `Dockerfile` using least-privilege Linux capabilities (`--cap-add=NET_RAW --cap-add=NET_ADMIN` instead of `--privileged`) and a GitHub Actions pipeline running `ruff`, `bandit` (SAST), and Docker build checks.

## Architecture

```text
Target IP / Hostname
   │
   ▼
[ThreadPoolExecutor] ──► Discovers open TCP ports
   │
   ▼
[Nmap (-sV --script vuln)] ──► Extracts service, product, version & NSE findings
   │
   ▼
[Vulners API] ──► Queries CVEs for identified product + version
   │
   ▼
Structured Report (JSON / CSV)
```

## Project Structure
```text
├── .github/workflows/ci.yml
├── .gitignore
├── Dockerfile
├── README.md
├── requirements.txt
├── scanner.py
└── traffic_analyser.py
```

## Installation with Docker 
1. Build the image
```bash
docker build -t netsec-toolkit .
```
2. Run the port & vulnerability scanner
```bash
docker run --rm -v $(pwd)/reports:/app/reports netsec-toolkit \
  scanner.py -t 192.168.1.10 -p 20-1000 --format json -o /app/reports/scan.json
```
Options:

- -t, --target: Target IP address or hostname (required)

- -p, --ports: Port range or list, e.g. 22,80,443 or 20-1024 (default: 20-1024)

- -w, --workers: Concurrent threads for TCP scan (default: 100)

- --skip-vuln-script: Skip Nmap NSE --script vuln for faster scans

- --vulners-key: Optional Vulners API key

- --format: JSON or CSV (default: JSON)

3. Run the traffic analyzer 

Requires host networking and raw socket capabilities:
```bash
docker run --rm --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v $(pwd)/reports:/app/reports netsec-toolkit \
  traffic_analyser.py -d 15 --syn-threshold 30 --port-scan-threshold 15 \
  -o /app/reports/traffic.json --format json
```

Options:

- -i, --interface: Network interface to sniff on

- -d, --duration: Capture duration in seconds (default: 10)

- --filter: BPF capture filter (default: IP)

- --syn-threshold: Pure TCP SYN packet threshold per source IP (default: 30)

- --port-scan-threshold: Distinct destination ports probed per source IP (default: 15)

- --format: JSON or CSV (default: JSON)

## Installation without Docker
Requires Python 3.11+, nmap, and libpcap installed on the host.
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

```bash
python3 scanner.py -t 127.0.0.1 -p 20-1024 -o report.json
sudo python3 traffic_analyser.py -d 10 -o traffic_report.json
```

## CI/CD
Every push and pull request triggers `.github/workflows/ci.yml`:

1. Linting with ruff

2. Static Security Analysis (SAST) with bandit

2. Container Build Verification via docker build