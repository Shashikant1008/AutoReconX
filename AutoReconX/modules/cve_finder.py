import requests

# Using CIRCL CVE Search API
CVE_API = "https://cve.circl.lu/api/search"

def lookup_cves(service_name, version):
    query = f"{service_name} {version}".strip()
    if not query:
        return []

    print(f"[+] Looking up CVEs for {query}...")
    try:
        response = requests.get(f"{CVE_API}/{service_name}/{version}", timeout=10)
        if response.status_code == 200:
            data = response.json()
            cves = []
            for item in data:
                cves.append({
                    "id": item.get("id", ""),
                    "summary": item.get("summary", ""),
                    "cvss": item.get("cvss", "N/A")
                })
            return cves[:5]  # limit to top 5 for brevity
    except Exception as e:
        print(f"[!] CVE lookup failed: {e}")
    return []

