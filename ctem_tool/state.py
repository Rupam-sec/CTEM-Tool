#!/usr/bin/env python3
"""
state.py
---------

Shared CTEM state used by the AI Planner and Orchestrator.

This is the "memory" of the CTEM platform.

Every module updates this object.

Gemini receives this object before deciding the next action.

Nothing here should execute tools.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Dict, List, Any


@dataclass
class CTEMState:

    # -----------------------------
    # Project
    # -----------------------------

    project: str
    target: str

    started_at: str = field(
        default_factory=lambda: datetime.utcnow().isoformat()
    )

    last_updated: str = field(
        default_factory=lambda: datetime.utcnow().isoformat()
    )

    # -----------------------------
    # Asset Discovery
    # -----------------------------

    subdomains: List[str] = field(default_factory=list)

    live_hosts: List[str] = field(default_factory=list)

    open_ports: Dict[str, List[int]] = field(default_factory=dict)

    services: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    web_services: List[Dict[str, Any]] = field(default_factory=list)

    urls: List[str] = field(default_factory=list)

    technologies: Dict[str, List[str]] = field(default_factory=dict)

    # -----------------------------
    # Security Findings
    # -----------------------------

    vulnerabilities: List[Dict[str, Any]] = field(default_factory=list)

    gvm_findings: List[Dict[str, Any]] = field(default_factory=list)

    ai_findings: List[Dict[str, Any]] = field(default_factory=list)

    # -----------------------------
    # Risk
    # -----------------------------

    risk_score: float = 0.0

    risk_level: str = "Unknown"

    # -----------------------------
    # AI Memory
    # -----------------------------

    completed_tasks: List[str] = field(default_factory=list)

    pending_tasks: List[str] = field(default_factory=list)

    planner_history: List[Dict[str, Any]] = field(default_factory=list)

    tool_history: List[Dict[str, Any]] = field(default_factory=list)

    # -----------------------------
    # Runtime
    # -----------------------------

    current_goal: str = ""

    finished: bool = False

    iteration: int = 0

    # ==========================================================
    # Internal Helpers
    # ==========================================================

    def touch(self):

        self.last_updated = datetime.utcnow().isoformat()

    # ==========================================================
    # Asset Updates
    # ==========================================================

    def update_subdomains(self, subdomains: List[str]):

        for host in subdomains:

            if host not in self.subdomains:
                self.subdomains.append(host)

        self.completed_tasks.append("subdomain_enum")

        self.touch()

    def update_ports(self, host_ports: Dict[str, List[int]]):

        for host, ports in host_ports.items():

            self.open_ports[host] = sorted(set(ports))

            if host not in self.live_hosts:
                self.live_hosts.append(host)

        self.completed_tasks.append("naabu")

        self.touch()

    def update_services(self, services: Dict[str, Dict]):

        self.services.update(services)

        self.completed_tasks.append("nmap")

        self.touch()

    def update_http(self, results: List[Dict]):

        self.web_services.extend(results)

        for r in results:

            url = r.get("url")

            if url and url not in self.urls:
                self.urls.append(url)

            tech = r.get("tech", [])

            if url:
                self.technologies[url] = tech

        self.completed_tasks.append("httpx")

        self.touch()

    def update_nuclei(self, findings: List[Dict]):

        self.vulnerabilities.extend(findings)

        self.completed_tasks.append("nuclei")

        self.touch()

    def update_gvm(self, findings: List[Dict]):

        self.gvm_findings.extend(findings)

        self.completed_tasks.append("gvm")

        self.touch()

    # ==========================================================
    # Planner
    # ==========================================================

    def add_planner_decision(
        self,
        reasoning: str,
        tool: str,
        arguments: Dict[str, Any],
        goal: str,
    ):

        self.planner_history.append(
            {
                "timestamp": datetime.utcnow().isoformat(),
                "reasoning": reasoning,
                "tool": tool,
                "arguments": arguments,
                "goal": goal,
            }
        )

        self.current_goal = goal

        self.iteration += 1

        self.touch()

    # ==========================================================
    # Tool History
    # ==========================================================

    def add_tool_result(
        self,
        tool: str,
        success: bool,
        result: Any,
    ):

        self.tool_history.append(
            {
                "timestamp": datetime.utcnow().isoformat(),
                "tool": tool,
                "success": success,
                "result": result,
            }
        )

        self.touch()

    # ==========================================================
    # Risk
    # ==========================================================

    def set_risk(
        self,
        score: float,
        level: str,
    ):

        self.risk_score = score

        self.risk_level = level

        self.touch()

    # ==========================================================
    # AI
    # ==========================================================

    def finish(self):

        self.finished = True

        self.touch()

    # ==========================================================
    # Export
    # ==========================================================

    def to_dict(self):

        return asdict(self)