#!/usr/bin/env python3
"""
ai/analyze.py
---------------
Takes a project snapshot (from db.get_project_snapshot) and asks Gemini to:
  1. write an executive summary
  2. prioritize the top findings with business-relevant reasoning
  3. suggest concrete remediation steps

Falls back to a deterministic, non-AI summary if Gemini isn't configured or
the API call fails, so the pipeline never hard-depends on the AI step.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ai.gemini_client import GeminiClient

SYSTEM_INSTRUCTION = (
    "You are a senior application security analyst writing a section of a "
    "Continuous Threat Exposure Management (CTEM) report for a security "
    "team that has explicit authorization to test the assets described. "
    "Be concise, concrete, and prioritize by real-world exploitability and "
    "business impact, not just raw CVSS score. Do not repeat the raw data "
    "verbatim; synthesize it. Use markdown with clear headers."
)


def _findings_digest(snapshot: dict, max_findings: int = 40) -> str:
    findings = snapshot.get("findings", [])[:max_findings]
    lines = []
    for f in findings:
        cve = f.get("cve") or "-"
        lines.append(
            f"- [{f.get('severity', 'unknown').upper()}] {f.get('source')}: "
            f"{f.get('name')} @ {f.get('host')} (CVE: {cve}, score: {f.get('severity_score')})"
        )
    return "\n".join(lines) if lines else "No findings recorded."


def _build_prompt(snapshot: dict) -> str:
    project = snapshot.get("project", {}).get("name", "unknown")
    n_assets = len(snapshot.get("assets", []))
    n_http = len(snapshot.get("http_services", []))
    n_findings = len(snapshot.get("findings", []))
    sev_counts = {}
    for f in snapshot.get("findings", []):
        sev = (f.get("severity") or "unknown").lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    return f"""Project: {project}
Assets discovered: {n_assets}
Live HTTP services: {n_http}
Total findings: {n_findings}
Severity breakdown: {json.dumps(sev_counts)}

Findings:
{_findings_digest(snapshot)}

Write three sections:
## Executive Summary
2-4 sentences a non-technical stakeholder can understand: overall exposure
level and the single biggest risk.

## Prioritized Findings
A ranked list (top 8 max) of what to fix first and why, referencing hosts.

## Remediation Guidance
Concrete, actionable remediation steps grouped by finding type (not one step
per CVE) — e.g. "patch X to version Y", "disable Z service", "add WAF rule
for A".
"""


def _fallback_summary(snapshot: dict) -> str:
    findings = snapshot.get("findings", [])
    sev_counts = {}
    for f in findings:
        sev = (f.get("severity") or "unknown").lower()
        sev_counts[sev] = sev_counts.get(sev, 0) + 1
    top = findings[:8]

    lines = ["## Executive Summary",
              f"{len(snapshot.get('assets', []))} assets scanned, "
              f"{len(findings)} findings recorded. "
              f"Severity breakdown: {json.dumps(sev_counts)}.",
              "", "## Prioritized Findings (by severity score)"]
    for f in top:
        lines.append(f"- [{(f.get('severity') or 'unknown').upper()}] "
                      f"{f.get('name')} on {f.get('host')} "
                      f"(source: {f.get('source')}, CVE: {f.get('cve') or '-'})")
    lines += ["", "## Remediation Guidance",
              "AI analysis was not available for this run "
              "(set GEMINI_API_KEY to enable it). Review each finding above "
              "against its CVE/template reference for vendor remediation steps, "
              "prioritizing critical/high severity items on internet-facing hosts."]
    return "\n".join(lines)


def generate_analysis(snapshot: dict) -> str:
    client = GeminiClient()
    if not client.available:
        print("[analyze] Gemini not configured, using deterministic fallback summary")
        return _fallback_summary(snapshot)

    prompt = _build_prompt(snapshot)
    full_prompt = f"{SYSTEM_INSTRUCTION}\n\n{prompt}"
    text = client.ask(full_prompt)
    if not text:
        return _fallback_summary(snapshot)
    return text


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Usage: python3 analyze.py <project_name>")
    import db
    snapshot = db.get_project_snapshot(sys.argv[1])
    print(generate_analysis(snapshot))
