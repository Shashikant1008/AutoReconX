# AutoReconX

AutoReconX is a simple yet powerful **automated port scanner + CVE finder** built for penetration testing and security training.

## Features
- Scans top 100 ports using Nmap
- Detects running services and versions
- Fetches known CVEs from CIRCL CVE API
- Generates reports in CLI (Rich table) + JSON format

## Installation
```bash
sudo apt install python3 python3-pip nmap -y
pip3 install -r requirements.txt

