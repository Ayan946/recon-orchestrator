import tempfile

from modules.utils import emit, run_tool


def scan_vulnerabilities(alive_hosts, config, output_file=None):
    print(f"[INF] Scanning {len(alive_hosts)} hosts for known vulnerabilities")

    if not config["tools"]["nuclei"]:
        print("[INF] nuclei disabled in config, skipping")
        return []

    with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
        f.write("\n".join(h.split()[0] for h in alive_hosts))
        targets_path = f.name

    cmd = ["nuclei", "-l", targets_path, "-silent", "-severity", "critical,high,medium",
           "-rate-limit", str(config["scanning"]["rate_limit"])]
    stdout = run_tool(cmd, config["scanning"]["nuclei_timeout"])

    findings = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue

        brackets = [s.strip("[]") for s in line.split() if s.startswith("[") and s.endswith("]")]
        if len(brackets) < 3:
            continue

        template_id, severity = brackets[0], brackets[2]
        target = line.split()[-1]
        entry = f"[VULN] {severity.upper()} {template_id} -> {target}"
        findings.append({"severity": severity.upper(), "template": template_id, "target": target, "message": entry})
        emit(entry, output_file)

    print(f"[INF] nuclei found {len(findings)} issues")
    return findings
