import json
import urllib.error
import urllib.request

from modules.utils import emit, run_tool

CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"


def enumerate_subdomains(domain, config, output_file=None):
    print(f"[INF] Starting subdomain enumeration on {domain}")

    subdomains = set()

    if config["tools"]["subfinder"]:
        cmd = ["subfinder", "-d", domain, "-silent"]
        stdout = run_tool(cmd, config["scanning"]["timeout"])
        subdomains.update(line.strip() for line in stdout.splitlines() if line.strip())
    else:
        print("[INF] subfinder disabled in config, skipping")

    if config["tools"]["crtsh"]:
        subdomains.update(query_crtsh(domain, config["scanning"]["timeout"]))
    else:
        print("[INF] crt.sh disabled in config, skipping")

    for sub in sorted(subdomains):
        emit(f"[SUB] {sub}", output_file)

    print(f"[INF] Found {len(subdomains)} subdomains")
    return sorted(subdomains) if subdomains else [domain]


def query_crtsh(domain, timeout):
    """Pull subdomains out of crt.sh's certificate transparency log."""
    print(f"[INF] Querying crt.sh for {domain}")

    try:
        req = urllib.request.Request(CRTSH_URL.format(domain=domain), headers={"User-Agent": "reconx"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            entries = json.loads(resp.read().decode())
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
        print(f"[ERR] crt.sh query failed: {e}")
        return set()

    names = set()
    for entry in entries:
        for name in entry.get("name_value", "").split("\n"):
            name = name.strip().lstrip("*.")
            if name.endswith(domain):
                names.add(name)

    print(f"[INF] crt.sh returned {len(names)} names")
    return names
