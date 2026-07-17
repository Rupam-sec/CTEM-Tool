#!/usr/bin/env python3
"""
report.py
----------
Renders a Markdown (and optionally PDF, via weasyprint) report from a
project's DB snapshot: asset inventory, port/service table, findings table,
risk score, and the AI-generated narrative.

Usage:
    python3 report.py --project acme
    python3 report.py --project acme --pdf
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import db
from ai.analyze import generate_analysis
from config import REPORTS_DIR, SCAN_RESULTS_DIR
from risk_score import compute_risk_score


def _table(headers: list[str], rows: list[list]) -> str:
    if not rows:
        return "_None found._\n"
    lines = ["| " + " | ".join(headers) + " |",
              "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(c) if c not in (None, "") else "-" for c in row) + " |")
    return "\n".join(lines) + "\n"


def build_markdown(project: str, snapshot: dict, analysis: str, risk: dict) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    root_domain = snapshot.get("project", {}).get("root_domain", "")

    md = [
        f"# CTEM Report — {project}",
        f"*Generated {now}*",
        f"**Root domain:** {root_domain or 'n/a'}  ",
        f"**Risk Score:** {risk['score']} / 100 — **{risk['grade']}**",
        "",
        analysis,
        "",
        "## Asset Inventory",
        _table(["Host", "IP", "Source", "Last Seen"],
               [[a["host"], a.get("ip", ""), a.get("source", ""), a.get("last_seen", "")]
                for a in snapshot["assets"]]),
        "## Open Ports / Services",
        _table(["Host", "Port", "Proto", "Service", "Product", "Version"],
               [[p["host"], p["port"], p["protocol"], p.get("service", ""),
                 p.get("product", ""), p.get("version", "")] for p in snapshot["ports"]]),
        "## Live HTTP Services",
        _table(["URL", "Status", "Title", "Server", "Tech"],
               [[h["url"], h.get("status_code", ""), h.get("title", ""),
                 h.get("webserver", ""), h.get("tech", "")] for h in snapshot["http_services"]]),
        "## Findings",
        _table(["Severity", "Source", "Name", "Host", "CVE"],
               [[f.get("severity", ""), f.get("source", ""), f.get("name", ""),
                 f.get("host", ""), f.get("cve", "")] for f in snapshot["findings"]]),
        "",
        "---",
        "*CTEM-Lite — for authorized security assessment use only.*",
    ]
    return "\n".join(md)


def render_pdf(markdown_text: str, outpath: Path) -> bool:
    try:
        import markdown as md_lib
        from weasyprint import HTML
    except ImportError:
        print("[report] weasyprint/markdown not installed, skipping PDF (pip install weasyprint markdown)")
        return False

    html_body = md_lib.markdown(markdown_text, extensions=["tables"])
    html = f"<html><head><meta charset='utf-8'><style>" \
           f"body{{font-family:sans-serif;font-size:11px}} table{{border-collapse:collapse;width:100%}} " \
           f"td,th{{border:1px solid #ccc;padding:4px}} h1{{color:#b91c1c}}</style></head>" \
           f"<body>{html_body}</body></html>"
    HTML(string=html).write_pdf(str(outpath))
    print(f"[report] PDF saved to {outpath}")
    return True


def generate_report(project: str, make_pdf: bool = False) -> Path:
    snapshot = db.get_project_snapshot(project)
    
    vt_path = SCAN_RESULTS_DIR / project / "virustotal.json"

    try:
        snapshot["virustotal"] = json.loads(vt_path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        snapshot["virustotal"] = None
    risk = compute_risk_score(snapshot)
    db.save_risk_score(project, risk["score"], risk["grade"], risk["breakdown"])

    analysis = generate_analysis(snapshot)
    markdown_text = build_markdown(project, snapshot, analysis, risk)

    md_path = REPORTS_DIR / f"{project}_report.md"
    md_path.write_text(markdown_text)
    print(f"[report] Markdown report saved to {md_path}")

    if make_pdf:
        render_pdf(markdown_text, REPORTS_DIR / f"{project}_report.pdf")

    return md_path


def main():
    parser = argparse.ArgumentParser(description="Generate a CTEM report from stored scan data.")
    parser.add_argument("--project", required=True)
    parser.add_argument("--pdf", action="store_true", help="Also render a PDF")
    args = parser.parse_args()
    generate_report(args.project, make_pdf=args.pdf)


if __name__ == "__main__":
    main()
