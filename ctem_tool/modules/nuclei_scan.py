#!/usr/bin/env python
"""
modules/nuclei_scan.py
------------------------
Wraps ProjectDiscovery's `nuclei` to run community vulnerability/
misconfiguration templates against live HTTP(S) targets discovered by
httpx_probe. This is a thin, well-behaved wrapper around the `nuclei`
binary — it requires nuclei to be installed (see setup/install_tools.sh);
there is no safe local fallback for template-based vuln scanning.

Only scan hosts you own or are authorized to test.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

from config import NUCLEI_RATE_LIMIT, NUCLEI_SEVERITY


def check_installed() -> bool:
    if shutil.which("nuclei") is None:
        print(
            "[nuclei_scan] nuclei binary not found on PATH.\n"
            "Install with: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest\n"
            "Then run: nuclei -update-templates"
        )
        return False
    return True


def scan(urls: list[str], severity: str = NUCLEI_SEVERITY, rate_limit: int = NUCLEI_RATE_LIMIT,
          timeout: int = 1800) -> list[dict]:
    if not urls:
        return []
    if not check_installed():
        return []

    cmd = [
        "nuclei", "-jsonl", "-silent",
        "-severity", severity,
        "-rate-limit", str(rate_limit),
        "-timeout", "10",
    ]
    print(f"[nuclei_scan] scanning {len(urls)} target(s), severity>={severity}")
    try:
        proc = subprocess.run(cmd, input="\n".join(urls), capture_output=True,
                               text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        print("[nuclei_scan] scan timed out")
        return []

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = rec.get("info", {})
        classification = info.get("classification", {}) or {}
        findings.append({
            "template_id": rec.get("template-id", ""),
            "name": info.get("name", ""),
            "severity": info.get("severity", "info"),
            "matched_at": rec.get("matched-at", rec.get("host", "")),
            "description": info.get("description", ""),
            "cve": classification.get("cve-id") or [],
            "cvss_score": classification.get("cvss-score", 0.0),
            "tags": info.get("tags", []),
            "reference": info.get("reference", []),
        })

    print(f"[nuclei_scan] {len(findings)} finding(s)")
    return findings


def save_results(findings: list[dict], outpath: Path) -> None:
    outpath.parent.mkdir(parents=True, exist_ok=True)
    with open(outpath, "w") as f:
        json.dump(findings, f, indent=2)
    print(f"[nuclei_scan] saved results to {outpath}")


def main():
    if len(sys.argv) < 2:
        sys.exit("Usage: python nuclei_scan.py <urls_file_or_comma_list> [outfile.json]")
    target_arg = sys.argv[1]
    path = Path(target_arg)
    urls = ([l.strip() for l in path.read_text().splitlines() if l.strip()]
             if path.is_file() else [u.strip() for u in target_arg.split(",") if u.strip()])
    outpath = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("nuclei_results.json")

    findings = scan(urls)
    save_results(findings, outpath)


if __name__ == "__main__":
    main()
