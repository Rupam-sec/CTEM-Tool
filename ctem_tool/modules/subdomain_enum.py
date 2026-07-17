#!/usr/bin/env python
"""
modules/subdomain_enum.py
--------------------------
Subdomain discovery. Uses ProjectDiscovery's `subfinder` if it's on PATH,
and always cross-checks against crt.sh (certificate transparency logs) so
the module still works with zero external Go tools installed.

Only enumerate domains you own or are authorized to test.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import requests


def run_subfinder(domain: str, timeout: int = 120) -> set[str]:
    if shutil.which("subfinder") is None:
        print("[subdomain_enum] subfinder not on PATH, skipping (crt.sh only)")
        return set()

    cmd = ["subfinder", "-d", domain, "-silent", "-all"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        print("[subdomain_enum] subfinder timed out")
        return set()

    found = {line.strip() for line in proc.stdout.splitlines() if line.strip()}
    print(f"[subdomain_enum] subfinder found {len(found)} names")
    return found


def run_crtsh(domain: str, timeout: int = 30) -> set[str]:
    """Certificate-transparency lookup; needs only network access."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "ctem-lite"})
        resp.raise_for_status()
        entries = resp.json()
    except Exception as e:
        print(f"[subdomain_enum] crt.sh lookup failed: {e}")
        return set()

    found = set()
    for entry in entries:
        name_value = entry.get("name_value", "")
        for name in name_value.split("\n"):
            name = name.strip().lstrip("*.").lower()
            if name.endswith(domain):
                found.add(name)

    print(f"[subdomain_enum] crt.sh found {len(found)} names")
    return found


def enumerate_subdomains(domain: str) -> list[str]:
    domain = domain.strip().lower()
    results = {domain}
    results |= run_subfinder(domain)
    results |= run_crtsh(domain)
    return sorted(results)


def save_results(subdomains: list[str], outpath: Path) -> None:
    outpath.parent.mkdir(parents=True, exist_ok=True)
    with open(outpath, "w") as f:
        json.dump({"domain_count": len(subdomains), "subdomains": subdomains}, f, indent=2)
    print(f"[subdomain_enum] saved {len(subdomains)} names to {outpath}")


def main():
    if len(sys.argv) < 2:
        sys.exit("Usage: python subdomain_enum.py <domain> [outfile.json]")
    domain = sys.argv[1]
    outpath = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(f"subdomains_{domain}.json")

    subs = enumerate_subdomains(domain)
    for s in subs:
        print(f"  {s}")
    save_results(subs, outpath)


if __name__ == "__main__":
    main()
