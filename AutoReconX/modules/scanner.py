import nmap
import socket

def banner_grab(host, port):
    """Try to grab service banner manually if Nmap fails"""
    try:
        s = socket.socket()
        s.settimeout(2)
        s.connect((host, port))
        banner = s.recv(1024).decode(errors="ignore").strip()
        s.close()
        return banner if banner else None
    except:
        return None


def scan_target(target, aggressive=False):
    nm = nmap.PortScanner()
    print(f"[+] Scanning target {target} for open ports...")

    # Choose scan arguments
    if aggressive:
        args = "-A -p 1-1000"   # Aggressive: service + OS + scripts
    else:
        args = "-sV -p 1-1000"  # Normal: version detection only

    nm.scan(target, arguments=args)

    results = []
    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            ports = nm[host][proto].keys()
            for port in ports:
                service = nm[host][proto][port]
                product = service.get("product", "")
                version = service.get("version", "")

                # If Nmap failed → try banner grabbing
                if not product and not version:
                    banner = banner_grab(host, port)
                    if banner:
                        product = banner

                results.append({
                    "port": port,
                    "name": service.get("name", ""),
                    "product": product,
                    "version": version,
                    "service": f"{product} {version}".strip()
                })
    return results

