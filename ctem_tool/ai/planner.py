#!/usr/bin/env python3
"""
ai/planner.py - STRICT PIPELINE with VirusTotal
"""

from __future__ import annotations

import json
import logging
from typing import Dict, Any, List

from ai.gemini_client import GeminiClient

logger = logging.getLogger(__name__)


ALLOWED_TOOLS = [
    "subdomain_enum",
    "naabu",
    "nmap",
    "httpx",
    "virustotal",      # ← NEW
    "nuclei",
    "gvm",
    "vuln_search",
    "remediation",
    "done",
]

# STRICT PIPELINE ORDER
PIPELINE_ORDER = [
    "subdomain_enum",
    "naabu",
    "nmap",
    "httpx",
    "virustotal",      # Checks domains & URLs
    "nuclei",
    "gvm",
    "vuln_search",
    "remediation",
    "done",
]


class AIPlanner:

    def __init__(self):
        self.ai = GeminiClient()

    def _default_plan(self, reason: str = "Planner failed.") -> Dict[str, Any]:
        return {"tool": "done", "reason": reason, "arguments": {}}

    def _override(self, tool: str, reason: str) -> Dict[str, Any]:
        return {"tool": tool, "reason": reason, "arguments": {}}

    # ------------------------------------------------------------------
    # State helpers
    # ------------------------------------------------------------------

    def _has_subdomains(self, state: Dict[str, Any]) -> bool:
        return bool(state.get("subdomains"))

    def _has_urls(self, state: Dict[str, Any]) -> bool:
        return bool(state.get("urls") or state.get("http"))

    def _has_findings(self, state: Dict[str, Any]) -> bool:
        return len(state.get("findings") or []) > 0

    def _get_pipeline_stage(self, state: Dict[str, Any]) -> int:
        history = state.get("tool_history") or state.get("history") or []
        completed = {h.get("tool") if isinstance(h, dict) else h for h in history}
        for i, tool in enumerate(PIPELINE_ORDER):
            if tool not in completed:
                return i
        return len(PIPELINE_ORDER)

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    def validate(self, plan: Dict[str, Any], state: Dict[str, Any] | None = None) -> Dict[str, Any]:
        state = state or {}
        if not isinstance(plan, dict):
            return self._default_plan()

        tool = plan.get("tool")
        if tool not in ALLOWED_TOOLS:
            return self._default_plan(f"Invalid tool '{tool}'")

        # Enforce strict pipeline
        current_stage = self._get_pipeline_stage(state)
        expected_tool = PIPELINE_ORDER[current_stage] if current_stage < len(PIPELINE_ORDER) else "done"

        if tool != expected_tool and tool != "done":
            return self._override(expected_tool, f"Pipeline enforcement: Next tool must be {expected_tool}")

        # Dependencies
        if tool == "virustotal" and not self._has_urls(state) and not self._has_subdomains(state):
            return self._override("httpx", "VirusTotal needs URLs or subdomains")

        if tool == "nuclei" and not self._has_urls(state):
            return self._override(
                "gvm",
                "No live HTTP URLs found; skip Nuclei and continue with GVM.",
    )

        return plan

    # ------------------------------------------------------------------
    # Planning
    # ------------------------------------------------------------------

    def plan(self, state: Dict[str, Any]) -> Dict[str, Any]:
        current_stage = self._get_pipeline_stage(state)
        expected = PIPELINE_ORDER[current_stage] if current_stage < len(PIPELINE_ORDER) else "done"

        prompt = f"""
You are a CTEM AI Planner. Follow the pipeline **strictly**.

Current expected tool: **{expected}**

Current state:
{json.dumps(state, indent=2)}

STRICT PIPELINE:
1. subdomain_enum
2. naabu
3. nmap
4. httpx
5. virustotal     ← Check domains/URLs for reputation, malware, phishing
6. nuclei
7. gvm
8. vuln_search
9. remediation
10. done

For virustotal:
- Use it to check subdomains and live URLs for malicious reputation.
- Pass relevant hosts/URLs in arguments.

Return ONLY JSON:
{{
    "tool": "tool_name",
    "reason": "short clear reason",
    "arguments": {{}}
}}
"""

        response = self.ai.ask_json(prompt)
        return self.validate(response, state)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    planner = AIPlanner()

    sample_state = {
        "domain": "example.com",
        "subdomains": ["api.example.com"],
        "http": ["https://api.example.com"],
        "findings": [],
        "tool_history": []
    }

    plan = planner.plan(sample_state)
    print(json.dumps(plan, indent=2))