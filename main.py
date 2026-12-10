import argparse
import sys

from modules.subdomains import enumerate_subdomains
from modules.alive_hosts import filter_alive_hosts
from modules.port_scan import scan_ports
from modules.web_probe import probe_web_services
from modules.tech_detect import detect_tech
from modules.vuln_scan import scan_vulnerabilities
from modules.risk_engine import tag_risks
from modules.signal_filter import filter_signals
from modules.prioritizer import prioritize_findings
from modules.utils import emit

BANNER = """
\033[92m
____                      _  __
|  _ \\ ___  ___ ___  _ __ \\ \\/ /
| |_) / _ \\/ __/ _ \\| '_ \\ \\  /
|  _ <  __/ (_| (_) | | | |/  \\
|_| \\_\\___|\\___\\___/|_| |_/_/\\_\\
\033[0m
\033[90m Recon Orchestrator v2.2 — Automated Recon Pipeline\033[0m
"""

# Used whenever config.yaml is missing or a section/key is absent from it,
# so the installed `reconx` command works from any directory.
DEFAULT_CONFIG = {
    "tools": {
        "subfinder": True, "crtsh": True, "nmap": True, "nmap_ports": "1-1000",
        "httpx": True, "httpx_threads": 50, "nuclei": True,
    },
    "scanning": {"rate_limit": 150, "timeout": 10, "nuclei_timeout": 300},
    "behavior": {"verbose": False, "stop_on_error": False},
}


def parse_args():
    parser = argparse.ArgumentParser(
        prog="recon-orchestrator",
        description="Automated Reconnaissance Pipeline"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-t", "--target", help="Single target domain")
    group.add_argument("-l", "--list", help="File with list of targets")
    parser.add_argument("-p", "--ports", default="1-1000", help="Port range (default: 1-1000)")
    parser.add_argument("-o", "--output", help="Save output to file")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose mode")
    return parser.parse_args()


def get_targets(args):
    if args.target:
        return [args.target]
    with open(args.list, "r") as f:
        return [line.strip() for line in f if line.strip()]


def load_config():
    try:
        from yaml import safe_load
        with open("config.yaml") as f:
            user_config = safe_load(f) or {}
    except FileNotFoundError:
        print("[INF] No config.yaml in current directory, using built-in defaults")
        return {k: v.copy() for k, v in DEFAULT_CONFIG.items()}
    except Exception as e:
        print(f"[ERR] Failed to parse config.yaml: {e}")
        sys.exit(1)

    config = {}
    for section, defaults in DEFAULT_CONFIG.items():
        config[section] = {**defaults, **user_config.get(section, {})}
    return config


def print_summary(risk_findings, signal_findings, vuln_findings, prioritized, output_file=None):
    crit = len([f for f in risk_findings if f["severity"] == "CRITICAL"])
    high = len([f for f in risk_findings if f["severity"] == "HIGH"])
    med = len([f for f in risk_findings if f["severity"] == "MEDIUM"])
    low = len([f for f in risk_findings if f["severity"] == "LOW"])
    sigs = len(signal_findings)
    vulns = len(vuln_findings)

    lines = [
        "",
        "[INF] ─────────────────────────────────────",
        f"[INF] Recon completed",
        f"[INF] Risk findings  → CRIT: {crit} | HIGH: {high} | MED: {med} | LOW: {low}",
        f"[INF] Vulns found    → {vulns}",
        f"[INF] Signals found  → {sigs}",
        f"[INF] Total findings → {len(prioritized)}",
    ]

    if prioritized:
        lines.append("[INF] Top findings:")
        for item in prioritized[:10]:
            text = item["details"]["note"] if item["category"] == "signal" else item["details"]["message"]
            lines.append(f"[INF]   {text}")

    lines.append("[INF] ─────────────────────────────────────")

    for line in lines:
        emit(line, output_file)


def run_recon(target, config, output_file=None):
    print(f"\n[INF] Target: {target}")
    print(f"[INF] Ports : {config['tools']['nmap_ports']}\n")
    if config["behavior"]["verbose"]:
        print(f"[INF] Config: {config}")

    subdomains = enumerate_subdomains(target, config, output_file)
    alive = filter_alive_hosts(subdomains, config, output_file)
    ports = scan_ports(alive, config, output_file)
    web = probe_web_services(alive, config, output_file)
    tech = detect_tech(web, config, output_file)
    vulns = scan_vulnerabilities(alive, config, output_file)

    scan_data = {"ports": ports, "web_services": web, "tech_stack": tech}

    risks = tag_risks(scan_data, output_file)
    signals = filter_signals(scan_data, output_file)
    prioritized = prioritize_findings(risks, signals, vulns)

    print_summary(risks, signals, vulns, prioritized, output_file)


def main():
    print(BANNER)
    args = parse_args()

    config = load_config()
    config["tools"]["nmap_ports"] = args.ports
    if args.verbose:
        config["behavior"]["verbose"] = True

    targets = get_targets(args)
    print(f"[INF] Loaded {len(targets)} target(s)")

    output_file = open(args.output, "w") if args.output else None

    try:
        for target in targets:
            try:
                run_recon(target, config, output_file)
            except Exception as e:
                print(f"[ERR] Recon failed for {target}: {e}")
                if config["behavior"]["stop_on_error"]:
                    raise
    finally:
        if output_file:
            print(f"\n[INF] Output saved to {args.output}")
            output_file.close()


if __name__ == "__main__":
    main()
