#!/usr/bin/env python3
"""
risk_score.py
--------------
Computes a single 0-100 exposure risk score for a project from its findings
and asset surface. This is a heuristic, not a certified risk methodology —
it's meant to give a CTEM dashboard a fast, comparable number across scans.

score = severity_weighted_findings + exposure_bonus, capped at 100.
"""
import sys
from pathlib import Path

SEVERITY_WEIGHTS = {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0, "log": 0}


def _severity_of(finding: dict) -> str:
    sev = (finding.get("severity") or "").lower()
    if sev in SEVERITY_WEIGHTS:
        return sev
    score = finding.get("severity_score") or 0
    try:
        score = float(score)
    except (TypeError, ValueError):
        score = 0.0
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def compute_risk_score(snapshot: dict) -> dict:
    findings = snapshot.get("findings", [])
    assets = snapshot.get("assets", [])
    http_services = snapshot.get("http_services", [])

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev_counts[_severity_of(f)] = sev_counts.get(_severity_of(f), 0) + 1

    finding_score = sum(SEVERITY_WEIGHTS[s] * c for s, c in sev_counts.items())

    # Exposure bonus: more internet-facing surface = more risk, independent
    # of whether vuln scanning has found something yet.
    exposure_bonus = min(len(assets) * 0.5 + len(http_services) * 0.5, 20)

    raw_score = finding_score + exposure_bonus
    score = min(raw_score, 100)

    if score >= 75:
        grade = "Critical"
    elif score >= 50:
        grade = "High"
    elif score >= 25:
        grade = "Medium"
    elif score > 0:
        grade = "Low"
    else:
        grade = "Minimal"

    breakdown = {
        "severity_counts": sev_counts,
        "finding_score": finding_score,
        "exposure_bonus": round(exposure_bonus, 1),
        "asset_count": len(assets),
        "http_service_count": len(http_services),
        "finding_count": len(findings),
    }

    return {"score": round(score, 1), "grade": grade, "breakdown": breakdown}


def main():
    if len(sys.argv) < 2:
        sys.exit("Usage: python3 risk_score.py <project_name>")
    import db
    snapshot = db.get_project_snapshot(sys.argv[1])
    result = compute_risk_score(snapshot)
    db.save_risk_score(sys.argv[1], result["score"], result["grade"], result["breakdown"])
    print(f"Risk score for {sys.argv[1]}: {result['score']} ({result['grade']})")
    print(result["breakdown"])


if __name__ == "__main__":
    main()
