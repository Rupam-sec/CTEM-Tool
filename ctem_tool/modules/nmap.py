#!/usr/bin/env python
"""
modules/nmap.py
----------------
Service/version detection on already-discovered open ports (from naabu).
Wraps the `nmap` binary via python-nmap, and falls back to invoking the
`nmap` CLI directly with XML output if python-nmap isn't importable.

Only scan hosts you own or are authorized to test.
"""
import json
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    import nmap as _pynmap
    HAVE_PYNMAP = True
except ImportError:
    HAVE_PYNMAP = False


def _ports_to_str(ports: list[int]) -> str:
    return ",".join(str(p) for p in sorted(set(ports)))


def _scan_with_pynmap(host: str, ports: list[int]) -> dict:
    scanner = _pynmap.PortScanner()
    scanner.scan(hosts=host, ports=_ports_to_str(ports), arguments="-sV -T4")
    data = scanner.analyse_nmap_xml_scan().get("scan", {}).get(host, {})
    return _extract_services(data)


def _scan_with_cli(host: str, ports: list[int]) -> dict:
    if shutil.which("nmap") is None:
        print("[nmap] nmap binary not found on PATH; skipping service detection")
        return {}
    cmd = ["nmap", "-sV", "-T4", "-p", _ports_to_str(ports), "-oX", "-", host]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        print(f"[nmap] timed out scanning {host}")
        return {}
    try:
        root = ET.fromstring(proc.stdout)
    except ET.ParseError:
        return {}

    services = {}
    for port_el in root.findall(".//port"):
        state_el = port_el.find("state")
        if state_el is None or state_el.get("state") != "open":
            continue
        port_id = int(port_el.get("portid"))
        proto = port_el.get("protocol", "tcp")
        svc_el = port_el.find("service")
        services[f"{proto}/{port_id}"] = {
            "port": port_id,
            "protocol": proto,
            "service": svc_el.get("name", "") if svc_el is not None else "",
            "product": svc_el.get("product", "") if svc_el is not None else "",
            "version": svc_el.get("version", "") if svc_el is not None else "",
        }
    return services


def _extract_services(host_data: dict) -> dict:
    services = {}
    for proto in ("tcp", "udp"):
        for port, pdata in host_data.get(proto, {}).items():
            if pdata.get("state") != "open":
                continue
            services[f"{proto}/{port}"] = {
                "port": int(port),
                "protocol": proto,
                "service": pdata.get("name", ""),
                "product": pdata.get("product", ""),
                "version": pdata.get("version", ""),
            }
    return services


def scan_hosts(host_ports: dict[str, list[int]]) -> dict[str, dict]:
    """host_ports: {host: [port, ...]}  ->  {host: {"tcp/80": {...}}}"""
    results = {}
    for host, ports in host_ports.items():
        if not ports:
            continue
        print(f"[nmap] service scan on {host} ({len(ports)} ports)")
        try:
            services = _scan_with_pynmap(host, ports) if HAVE_PYNMAP else _scan_with_cli(host, ports)
        except Exception as e:
            print(f"[nmap] pynmap failed for {host} ({e}), falling back to CLI")
            services = _scan_with_cli(host, ports)
        if services:
            results[host] = services
    return results


def save_results(results: dict, outpath: Path) -> None:
    outpath.parent.mkdir(parents=True, exist_ok=True)
    with open(outpath, "w") as f:
        json.dump(results, f, indent=2)
    print(f"[nmap] saved results to {outpath}")


def main():
    if len(sys.argv) < 2:
        sys.exit("Usage: python nmap.py <naabu_results.json> [outfile.json]")
    host_ports = json.loads(Path(sys.argv[1]).read_text())
    outpath = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("nmap_results.json")

    results = scan_hosts(host_ports)
    save_results(results, outpath)


if __name__ == "__main__":
    main()
