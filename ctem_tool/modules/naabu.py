#!/usr/bin/env python
"""
modules/naabu.py
-----------------
Fast TCP port discovery. Prefers ProjectDiscovery's `naabu` (SYN-scan speed);
falls back to a quick `nmap -T4 -Pn` top-1000 scan if naabu isn't installed,
so this module always produces a result.

Only scan hosts you own or are authorized to test.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_TOP_PORTS = "1000"


def _run_naabu(hosts: list[str], top_ports: str, rate: int) -> dict[str, list[int]]:
    cmd = ["naabu", "-silent", "-json", "-top-ports", top_ports, "-rate", str(rate)]
    proc = subprocess.run(cmd, input="\n".join(hosts), capture_output=True, text=True)

    results: dict[str, list[int]] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = rec.get("host") or rec.get("ip", "")
        port = rec.get("port")
        if host and port:
            results.setdefault(host, []).append(int(port))
    return results


def _run_nmap_fallback(hosts: list[str]) -> dict[str, list[int]]:
    print("[naabu] naabu not on PATH, falling back to nmap -T4 -Pn --top-ports 1000")
    results: dict[str, list[int]] = {}
    for host in hosts:
        cmd = ["nmap", "-T4", "-Pn", "--top-ports", "1000", "-oG", "-", host]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            print(f"[naabu:fallback] timed out scanning {host}")
            continue
        for line in proc.stdout.splitlines():
            if not line.startswith("Host:"):
                continue
            if "Ports:" not in line:
                continue
            ports_section = line.split("Ports:", 1)[1]
            for entry in ports_section.split(","):
                fields = entry.strip().split("/")
                if len(fields) >= 2 and fields[1] == "open":
                    results.setdefault(host, []).append(int(fields[0]))
    return results


def scan_ports(hosts: list[str], top_ports: str = DEFAULT_TOP_PORTS, rate: int = 1000) -> dict[str, list[int]]:
    if not hosts:
        return {}
    if shutil.which("naabu"):
        results = _run_naabu(hosts, top_ports, rate)
    else:
        results = _run_nmap_fallback(hosts)

    for host, ports in results.items():
        results[host] = sorted(set(ports))
    print(f"[naabu] found open ports on {len(results)}/{len(hosts)} hosts")
    return results


def save_results(results: dict, outpath: Path) -> None:
    outpath.parent.mkdir(parents=True, exist_ok=True)
    with open(outpath, "w") as f:
        json.dump(results, f, indent=2)
    print(f"[naabu] saved results to {outpath}")


def main():
    if len(sys.argv) < 2:
        sys.exit("Usage: python naabu.py <hosts_file_or_comma_list> [outfile.json]")
    target_arg = sys.argv[1]
    path = Path(target_arg)
    hosts = ([l.strip() for l in path.read_text().splitlines() if l.strip()]
              if path.is_file() else [h.strip() for h in target_arg.split(",") if h.strip()])
    outpath = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("naabu_results.json")

    results = scan_ports(hosts)
    save_results(results, outpath)


if __name__ == "__main__":
    main()
