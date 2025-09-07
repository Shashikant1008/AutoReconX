#!/usr/bin/env python3
import argparse
import subprocess
import json
import datetime
from rich.console import Console
from rich.table import Table
import requests
import socket

console = Console()

# -------------------------------
# NVD API Key
# -------------------------------
NVD_API_KEY = "b0c1a3c7-fd2b-4ebb-90a1-8f63296e340e"  # your NVD key

# -------------------------------
# Utilities
# -------------------------------
def parse_ports(ports_str):
    """Parse comma-separated ports and ranges into a list."""
    ports = []
    for part in ports_str.split(","):
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end)+1))
        else:
            ports.append(int(part))
    return ports


def severity_color(score):
    """Color CVEs by severity using CVSS score."""
    try:
        score = float(score)
    except:
        return "cyan"

    if score >= 9:
        return "bold red"
    elif score >= 7:
        return "red"
    elif score >= 4:
        return "yellow"
    elif score > 0:
        return "green"
    return "cyan"


# -------------------------------
# Nmap Scanning
# -------------------------------
def run_nmap(target, ports=None):
    console.print(f"[+] Scanning target {target} for open ports...", style="bold green")
    nmap_cmd = ["nmap", "-sV", "-Pn"]

    web_ports = ["80", "443", "8080", "42000"]
    if ports:
        if any(str(p) in web_ports for p in ports.split(",")):
            nmap_cmd.extend(["--script=http-title,http-headers,http-server-header"])
        nmap_cmd.extend(["-p", ports])

    nmap_cmd.append(target)
    result = subprocess.check_output(nmap_cmd).decode()
    return result


def parse_nmap_output(nmap_output):
    """Parse nmap text output into structured services."""
    services = []
    for line in nmap_output.splitlines():
        if "/tcp" in line and "open" in line:
            parts = line.split()
            port = parts[0].split("/")[0]
            service = parts[2] if len(parts) > 2 else "unknown"
            version = " ".join(parts[3:]) if len(parts) > 3 else ""
            services.append({"port": port, "service": service, "version": version, "cves": []})
    return services


# -------------------------------
# HTTP Detection Fallback
# -------------------------------
def detect_http_service(port, target):
    url_http = f"http://{target}:{port}"
    url_https = f"https://{target}:{port}"

    for url in [url_http, url_https]:
        try:
            r = requests.get(url, timeout=3, verify=False)
            server = r.headers.get("Server", "Unknown")
            title = "Unknown"
            if "<title>" in r.text.lower():
                start = r.text.lower().find("<title>") + 7
                end = r.text.lower().find("</title>")
                title = r.text[start:end].strip()
            return {"service": "http", "version": server, "extra": title}
        except:
            continue

    return {"service": "unknown", "version": "", "extra": ""}


# -------------------------------
# Banner Grabbing
# -------------------------------
def grab_banner(target, port, timeout=3):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((target, int(port)))
            banner = s.recv(1024).decode(errors="ignore").strip()
            return banner
    except:
        return ""


# -------------------------------
# CVE Lookup (NVD API only)
# -------------------------------
def clean_query(service, version):
    """Clean noisy version strings for better NVD queries."""
    v = version.lower()
    if "vsftpd" in v:
        return "vsftpd 2.3.4"
    if "apache" in v and "2.2.8" in v:
        return "apache httpd 2.2.8"
    if "openssh" in v:
        return "openssh 4.7p1"
    return version


def lookup_cves(service, version):
    console.print(f"[+] Looking up CVEs for {service} {version}...", style="cyan")

    if not version or version.lower() in ["unknown", "tcpwrapped"]:
        return []

    query = clean_query(service, version)
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={query}"
    headers = {"apiKey": NVD_API_KEY}

    try:
        resp = requests.get(url, headers=headers, timeout=10)
        resp.raise_for_status()
        results = resp.json().get("vulnerabilities", [])
        cves = []

        for item in results:
            cve_id = item["cve"]["id"]
            metrics = item["cve"].get("metrics", {})
            score = "N/A"
            if "cvssMetricV31" in metrics:
                score = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
            elif "cvssMetricV2" in metrics:
                score = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]

            cves.append({
                "id": cve_id,
                "cvss": score,
                "severity": score
            })

        return cves

    except Exception as e:
        console.print(f"[!] NVD API failed: {e}", style="bold red")
        return []


# -------------------------------
# Report Generation
# -------------------------------
def generate_report(target, services):
    table = Table(title=f"AutoReconX Report for {target}", header_style="bold magenta")
    table.add_column("Port", justify="right", style="cyan", width=8)
    table.add_column("Service", style="green")
    table.add_column("Version", style="yellow")
    table.add_column("CVEs", style="white", overflow="fold")

    for svc in services:
        if not svc["cves"]:
            cve_display = "[green]None[/green]"
        else:
            cve_lines = []
            for cve in svc["cves"]:
                cve_id = cve.get("id", "N/A")
                cvss = cve.get("cvss", "N/A")
                cve_lines.append(f"[{severity_color(cvss)}]{cve_id} (CVSS {cvss})[/]")
            cve_display = "\n".join(cve_lines)

        extra = svc.get("extra", "")
        version_display = f"{svc['version']} ({extra})" if extra else svc['version']
        table.add_row(svc["port"], svc["service"], version_display, cve_display)

    console.print(table)

    filename = f"report_{target}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(filename, "w") as f:
        json.dump({"target": target, "services": services}, f, indent=4)

    console.print(f"[+] Report saved as {filename}", style="bold yellow")


# -------------------------------
# Main
# -------------------------------
def main():
    parser = argparse.ArgumentParser(description="AutoReconX - Automated Recon Tool")
    parser.add_argument("--target", required=True, help="Target IP or hostname")
    parser.add_argument("--ports", help="Comma-separated list of ports or ranges (e.g., 80,443,1-1000)")
    parser.add_argument("--aggressive", action="store_true", help="Enable aggressive scanning mode")
    args = parser.parse_args()

    # Parse ports
    if args.ports:
        ports_list = parse_ports(args.ports)
        ports_str = ",".join(str(p) for p in ports_list)
    else:
        ports_list = None
        ports_str = None

    console.print(f"\n[+] Starting AutoReconX on target: {args.target}\n", style="bold green")

    # Nmap scan
    nmap_output = run_nmap(args.target, ports_str)
    services = parse_nmap_output(nmap_output)

    # HTTP fallback for unknown ports
    for svc in services:
        if svc["service"] in ["unknown", "tcpwrapped"]:
            http_info = detect_http_service(svc["port"], args.target)
            if http_info["service"] != "unknown":
                svc["service"] = http_info["service"]
                svc["version"] = http_info["version"]
                svc["extra"] = http_info["extra"]

    # Banner grabbing
    for svc in services:
        if svc["service"] in ["unknown", "tcpwrapped"]:
            banner = grab_banner(args.target, svc["port"])
            if banner:
                svc["version"] = banner

    # Aggressive CVE lookup
    if args.aggressive:
        for svc in services:
            svc["cves"] = lookup_cves(svc["service"], svc["version"])

    generate_report(args.target, services)
    console.print("\n[+] Scan completed. Report generated.\n", style="bold green")


if __name__ == "__main__":
    main()

