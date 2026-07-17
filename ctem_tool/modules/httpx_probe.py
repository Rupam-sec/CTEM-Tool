#!/usr/bin/env python
"""
modules/httpx_probe.py
-----------------------
Wraps ProjectDiscovery's `httpx` to probe hosts for live HTTP(S) services
and normalize output for the CTEM pipeline. Falls back to a plain
`requests`-based probe (http:// and https://, common ports) if the `httpx`
binary isn't installed, so this module always produces something.

Only probe hosts you own or are authorized to test.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import requests

from config import HTTPX_RATE_LIMIT, HTTPX_THREADS


def _run_httpx_binary(hosts: list[str]) -> list[dict]:
    cmd = [
        "httpx", "-json", "-silent",
        "-title", "-tech-detect", "-status-code", "-follow-redirects",
        "-rate-limit", str(HTTPX_RATE_LIMIT), "-threads", str(HTTPX_THREADS),
    ]
    proc = subprocess.run(cmd, input="\n".join(hosts), capture_output=True, text=True)

    results = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            results.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return results


def _run_requests_fallback(hosts: list[str]) -> list[dict]:
    print("[httpx_probe] httpx binary not on PATH, falling back to python requests")
    results = []
    for host in hosts:
        for scheme in ("https", "http"):
            url = host if host.startswith(("http://", "https://")) else f"{scheme}://{host}"
            try:
                resp = requests.get(url, timeout=6, allow_redirects=True,
                                     headers={"User-Agent": "ctem-lite"})
            except requests.RequestException:
                continue
            title = ""
            if "text/html" in resp.headers.get("Content-Type", ""):
                match = resp.text.lower().find("<title>")
                if match != -1:
                    end = resp.text.lower().find("</title>", match)
                    if end != -1:
                        title = resp.text[match + 7:end].strip()[:200]
            results.append({
                "url": resp.url,
                "host": host,
                "status_code": resp.status_code,
                "title": title,
                "webserver": resp.headers.get("Server", ""),
                "tech": [],
                "content_length": len(resp.content),
            })
            if host.startswith(("http://", "https://")):
                break
    return results


def probe(hosts: list[str]) -> list[dict]:
    if not hosts:
        return []
    raw = _run_httpx_binary(hosts) if shutil.which("httpx") else _run_requests_fallback(hosts)

    normalized = []
    for r in raw:
        normalized.append({
            "url": r.get("url", ""),
            "host": r.get("host", ""),
            "status_code": r.get("status_code", ""),
            "title": r.get("title", ""),
            "webserver": r.get("webserver", ""),
            "tech": r.get("tech", []) if isinstance(r.get("tech"), list) else [],
            "content_length": r.get("content_length", ""),
        })
    print(f"[httpx_probe] {len(normalized)} live HTTP service(s) found")
    return normalized


def save_results(results: list[dict], outpath: Path) -> None:
    outpath.parent.mkdir(parents=True, exist_ok=True)
    with open(outpath, "w") as f:
        json.dump(results, f, indent=2)
    print(f"[httpx_probe] saved results to {outpath}")


def main():
    if len(sys.argv) < 2:
        sys.exit("Usage: python httpx_probe.py <hosts_file_or_comma_list> [outfile.json]")
    target_arg = sys.argv[1]
    path = Path(target_arg)
    hosts = ([l.strip() for l in path.read_text().splitlines() if l.strip()]
              if path.is_file() else [h.strip() for h in target_arg.split(",") if h.strip()])
    outpath = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("httpx_results.json")

    results = probe(hosts)
    save_results(results, outpath)


if __name__ == "__main__":
    main()
