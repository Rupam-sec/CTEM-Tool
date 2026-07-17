#!/usr/bin/env python
"""
AI Driven CTEM Orchestrator

Author: Your CTEM Platform

Features
--------
✓ AI Planner
✓ Continuous Monitoring
✓ Persistent Memory
✓ SQLite Storage
✓ Gemini Analysis
✓ Automatic Risk Scoring
✓ Autonomous Tool Selection
✓ Report Generation
"""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import time
from pathlib import Path
from typing import Any

import db

from config import project_dir

from state import CTEMState

from memory import MemoryManager

from ai.planner import AIPlanner

from modules import (
    subdomain_enum,
    naabu,
    nmap as nmap_module,
    httpx_probe,
    nuclei_scan,
)

from gvm_modules import gvm_client

from modules.virustotal import VirusTotalTool
virustotal_tool = VirusTotalTool()

from report import generate_report

from risk_score import compute_risk_score


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger("CTEM")


########################################################################
# MAIN ORCHESTRATOR
########################################################################


class CTEMOrchestrator:

    ####################################################################
    # Constructor
    ####################################################################

    def __init__(

        self,

        project: str,

        target: str,

        monitor: bool = False,

        interval: int = 3600,

        skip_ports: bool = False,

        skip_nmap: bool = False,

        skip_httpx: bool = False,

        skip_nuclei: bool = False,

        skip_gvm: bool = False,

        pdf: bool = False,

    ):

        self.project = project

        self.target = target.lower().strip()

        self.monitor = monitor

        self.interval = interval

        self.make_pdf = pdf

        self.skip_ports = skip_ports

        self.skip_nmap = skip_nmap

        self.skip_httpx = skip_httpx

        self.skip_nuclei = skip_nuclei

        self.skip_gvm = skip_gvm

        ##############################################################

        self.project_directory = project_dir(project)

        ##############################################################

        db.clear_project_scan_data(project)
        
        db.ensure_project(

            project,

            root_domain=self.target,

        )

        ##############################################################

        self.memory = MemoryManager(

            self.project_directory

        )

        ##############################################################

        self.state = CTEMState(

            project=project,

            target=target,

        )

        ##############################################################

        self.ai = AIPlanner()

        ##############################################################

        self.running = True

        ##############################################################

        self.register_tools()

        ##############################################################

        logger.info("Project      : %s", project)

        logger.info("Target       : %s", target)

        logger.info("Monitoring   : %s", monitor)

        logger.info("Interval     : %ss", interval)

    ####################################################################
    # Register all tools
    ####################################################################

    def register_tools(self):

        self.tools = {

            "subdomain_enum": self.run_subdomain_enum,

            "naabu": self.run_naabu,

            "nmap": self.run_nmap,

            "httpx": self.run_httpx,

            "virustotal": self.run_virustotal,   

            "nuclei": self.run_nuclei,

            "gvm": self.run_gvm,

        }

    ####################################################################
    # CTRL+C support
    ####################################################################

    def stop(

        self,

        signum=None,

        frame=None,

    ):

        logger.info("Stopping CTEM...")

        self.running = False

    ####################################################################
    # Save current state
    ####################################################################

    def save_state(self):

        self.memory.update(

            self.state.to_dict()

        )

    ####################################################################
    # Compare against previous scan
    ####################################################################

    def compare_memory(self):

        return self.memory.compare(

            self.state.to_dict()

        )

    ####################################################################
    # Planner
    ####################################################################

    def next_action(self):

        state = self.state.to_dict()

        plan = self.ai.plan(state)

        logger.info(

            "Planner selected: %s",

            plan.get("tool"),

        )

        self.state.add_planner_decision(

            reasoning=plan.get(

                "reason",

                "",

            ),

            tool=plan.get(

                "tool",

                "",

            ),

            arguments=plan.get(

                "arguments",

                {},

            ),

            goal=plan.get(

                "reason",

                "",

            ),

        )

        return plan

    ####################################################################
    # Execute one tool
    ####################################################################

    def execute(self, tool_name: str, arguments=None):
        if tool_name not in self.tools:
            logger.error("Unknown tool: %s", tool_name)
            return False

        try:
            return self.tools[tool_name]()
        except Exception as exc:
            logger.exception("Tool %s failed: %s", tool_name, exc)
            return False

        if arguments is None:

            arguments = {}

        if tool_name not in self.tools:

            logger.error(

                "Unknown tool: %s",

                tool_name,

            )

            return False

        try:

            return self.tools[tool_name](

                **arguments

            )

        except Exception as e:

            logger.exception(e)

            return False

    ####################################################################
    # Subdomain Enumeration
    ####################################################################

    def run_subdomain_enum(self):

        logger.info("=" * 70)
        logger.info("Running Subdomain Enumeration")
        logger.info("=" * 70)

        subdomains = subdomain_enum.enumerate_subdomains(
            self.target
        )

        subdomain_enum.save_results(
            subdomains,
            self.project_directory / "subdomains.json",
        )

        self.state.update_subdomains(subdomains)

        for host in subdomains:

            db.upsert_asset(
                self.project,
                host,
                source="subdomain_enum",
            )

        self.state.add_tool_result(
            "subdomain_enum",
            True,
            {
                "count": len(subdomains),
            },
        )

        logger.info(
            "Discovered %d subdomains",
            len(subdomains),
        )

        return True

    ####################################################################
    # Naabu
    ####################################################################

    def run_naabu(self):

        if self.skip_ports:

            logger.info("Skipping Naabu")

            return True

        logger.info("=" * 70)
        logger.info("Running Naabu")
        logger.info("=" * 70)

        ports = naabu.scan_ports(
            self.state.subdomains
        )

        naabu.save_results(
            ports,
            self.project_directory / "naabu.json",
        )

        self.state.update_ports(ports)

        for host, plist in ports.items():

            for port in plist:

                db.upsert_port(

                    self.project,

                    host,

                    port,

                )

        self.state.add_tool_result(

            "naabu",

            True,

            {

                "hosts": len(ports),

            },

        )

        logger.info(

            "Naabu completed",

        )

        return True

    ####################################################################
    # Nmap
    ####################################################################

    def run_nmap(self):

        if self.skip_nmap:

            logger.info("Skipping Nmap")

            return True

        logger.info("=" * 70)
        logger.info("Running Nmap")
        logger.info("=" * 70)

        services = nmap_module.scan_hosts(

            self.state.open_ports

        )

        nmap_module.save_results(

            services,

            self.project_directory / "nmap.json",

        )

        self.state.update_services(

            services

        )

        for host, host_services in services.items():

            for _, svc in host_services.items():

                db.upsert_port(

                    self.project,

                    host,

                    svc["port"],

                    svc.get(

                        "protocol",

                        "tcp",

                    ),

                    svc.get(

                        "service",

                        "",

                    ),

                    svc.get(

                        "product",

                        "",

                    ),

                    svc.get(

                        "version",

                        "",

                    ),

                )

        self.state.add_tool_result(

            "nmap",

            True,

            {

                "hosts": len(services),

            },

        )

        logger.info(

            "Nmap completed"

        )

        return True

    ####################################################################
    # HTTPX
    ####################################################################

    def run_httpx(self):

        if self.skip_httpx:

            logger.info("Skipping HTTPX")

            return True

        logger.info("=" * 70)
        logger.info("Running HTTPX")
        logger.info("=" * 70)

        results = httpx_probe.probe(

            self.state.subdomains

        )

        httpx_probe.save_results(

            results,

            self.project_directory / "httpx.json",

        )

        self.state.update_http(

            results

        )

        for item in results:

            db.upsert_http_service(

                self.project,

                item["url"],

                item.get(

                    "host",

                    "",

                ),

                item.get(

                    "status_code",

                ),

                item.get(

                    "title",

                    "",

                ),

                item.get(

                    "webserver",

                    "",

                ),

                ", ".join(

                    item.get(

                        "tech",

                        [],

                    )

                ),

            )

        self.state.add_tool_result(

            "httpx",

            True,

            {

                "urls": len(results),

            },

        )

        logger.info(

            "HTTPX completed"

        )

        return True
    
####################################################################
# VirusTotal
####################################################################

    def run_virustotal(self):

        logger.info("=" * 70)
        logger.info("Running VirusTotal")
        logger.info("=" * 70)

        result = virustotal_tool.execute({
            "domains": [self.target],
            "urls": []
        })

        with open(
            self.project_directory / "virustotal.json",
            "w",
        ) as fp:
            json.dump(result, fp, indent=2)

        self.state.add_tool_result(
            "virustotal",
            True,
            result,
        )

        logger.info("VirusTotal completed")

        return True
    
####################################################################
# Nuclei
####################################################################

    def run_nuclei(self):

        if self.skip_nuclei:
            logger.info("Skipping Nuclei")
            return True

        if not self.state.urls:
            logger.warning("No URLs available for Nuclei.")
            return True

        logger.info("=" * 70)
        logger.info("Running Nuclei")
        logger.info("=" * 70)

        findings = nuclei_scan.scan(self.state.urls)

        nuclei_scan.save_results(
            findings,
            self.project_directory / "nuclei.json",
        )

        self.state.update_nuclei(findings)

        for finding in findings:

            db.upsert_finding(
                self.project,
                source="nuclei",
                name=finding.get("name", finding.get("template_id", "")),
                severity=finding.get("severity", ""),
                severity_score=finding.get("cvss_score", 0.0),
                host=finding.get("matched_at", ""),
                cve=", ".join(finding.get("cve", [])),
                matched_at=finding.get("matched_at", ""),
                description=finding.get("description", ""),
                raw=finding,
            )

        self.state.add_tool_result(
            "nuclei",
            True,
            {"findings": len(findings)},
        )

        logger.info(
            "Nuclei completed (%d findings)",
            len(findings),
        )

        return True

    ####################################################################
    # GVM
    ####################################################################

    def run_gvm(self):

        if self.skip_gvm:
            logger.info("Skipping GVM")
            return True

        logger.info("=" * 70)
        logger.info("Running GVM")
        logger.info("=" * 70)

        hosts = (
            sorted(self.state.open_ports.keys())
            or self.state.subdomains
            or [self.target]
)

        result = gvm_client.scan(
            hosts,
            scan_name=self.project,
        )

        with open(
            self.project_directory / "gvm.json",
            "w",
        ) as fp:
            json.dump(result, fp, indent=2)

        findings = result.get(
            "vulnerabilities",
            [],
        )

        self.state.update_gvm(findings)

        for finding in findings:

            db.upsert_finding(
                self.project,
                source="gvm",
                name=finding.get("name", ""),
                severity=finding.get("severity_class", ""),
                severity_score=finding.get("severity_score", 0.0),
                host=finding.get("host", ""),
                cve=", ".join(finding.get("cve", [])),
                matched_at=f"{finding.get('host','')}:{finding.get('port','')}",
                description=finding.get("description", ""),
                raw=finding,
            )

        self.state.add_tool_result(
            "gvm",
            True,
            {
                "findings": len(findings),
            },
        )

        logger.info(
            "GVM completed (%d findings)",
            len(findings),
        )

        return True

    ####################################################################
    # Risk Calculation
    ####################################################################

    def calculate_risk(self):

        snapshot = db.get_project_snapshot(
            self.project
        )

        risk = compute_risk_score(snapshot)

        db.save_risk_score(
            self.project,
            risk["score"],
            risk["grade"],
            risk["breakdown"],
        )

        self.state.set_risk(
            risk["score"],
            risk["grade"],
        )

        logger.info(
            "Risk Score %.1f (%s)",
            risk["score"],
            risk["grade"],
        )

        return risk

    ####################################################################
    # Report
    ####################################################################

    def generate_report(self):

        report = generate_report(
            self.project,
            make_pdf=self.make_pdf,
        )

        logger.info(
            "Report generated: %s",
            report,
        )

        return report
    
    def run_pipeline(self, max_steps=12):
        logger.info("Starting Gemini-controlled CTEM pipeline")
    
        if not self.state.subdomains:
            self.state.update_subdomains([self.target])
    
        for step in range(max_steps):
            self.state.iteration = step + 1
            self.save_state()
    
            plan = self.next_action()
            tool = plan.get("tool")
    
            logger.info("Gemini selected: %s", tool)
            logger.info("Reason: %s", plan.get("reason", ""))
    
            if tool == "done":
                break
    
            if not self.execute(tool, plan.get("arguments", {})):
                logger.error("Pipeline stopped because %s failed", tool)
                break
    
        self.calculate_risk()
        self.generate_report()
        self.save_state()
        logger.info("CTEM pipeline completed")
# ==========================================================
# Execute Tool
# ==========================================================

def execute_tool(
    tool_name: str,
    arguments: dict,
    state: CTEMState,
):
    """
    Executes one tool chosen by Gemini.
    """

    try:

        # --------------------------------------------------
        # Subdomain Enumeration
        # --------------------------------------------------

        if tool_name == "subdomain_enum":

            result = subdomain_enum.enumerate_subdomains(
                arguments["domain"]
            )

            state.update_subdomains(result)

            for host in result:
                db.upsert_asset(
                    state.project,
                    host,
                    source="subdomain_enum",
                )

            return result

        # --------------------------------------------------
        # Naabu
        # --------------------------------------------------

        if tool_name == "naabu":

            result = naabu.scan_ports(
                arguments["hosts"]
            )

            state.update_ports(result)

            for host, ports in result.items():

                for port in ports:

                    db.upsert_port(
                        state.project,
                        host,
                        port,
                    )

            return result

        # --------------------------------------------------
        # Nmap
        # --------------------------------------------------

        if tool_name == "nmap":

            result = nmap_module.scan_hosts(
                arguments["host_ports"]
            )

            state.update_services(result)

            for host, services in result.items():

                for svc in services.values():

                    db.upsert_port(
                        state.project,
                        host,
                        svc["port"],
                        svc.get("protocol", "tcp"),
                        svc.get("service", ""),
                        svc.get("product", ""),
                        svc.get("version", ""),
                    )

            return result

        # --------------------------------------------------
        # HTTPX
        # --------------------------------------------------

        if tool_name == "httpx":

            result = httpx_probe.probe(
                arguments["hosts"]
            )

            state.update_http(result)

            for r in result:

                db.upsert_http_service(
                    state.project,
                    r["url"],
                    r.get("host", ""),
                    r.get("status_code"),
                    r.get("title", ""),
                    r.get("webserver", ""),
                    ", ".join(r.get("tech", [])),
                )

            return result

        # --------------------------------------------------
        # Nuclei
        # --------------------------------------------------

        if tool_name == "nuclei":

            result = nuclei_scan.scan(
                arguments["urls"]
            )

            state.update_nuclei(result)

            for finding in result:

                db.upsert_finding(
                    project=state.project,
                    source="nuclei",
                    name=finding.get(
                        "name",
                        finding.get("template_id", "")
                    ),
                    severity=finding.get("severity", ""),
                    severity_score=finding.get(
                        "cvss_score",
                        0.0,
                    ),
                    host=finding.get(
                        "matched_at",
                        "",
                    ),
                    cve=", ".join(
                        finding.get("cve", []) or []
                    ),
                    matched_at=finding.get(
                        "matched_at",
                        "",
                    ),
                    description=finding.get(
                        "description",
                        "",
                    ),
                    raw=finding,
                )

            return result

        # --------------------------------------------------
        # GVM
        # --------------------------------------------------

        if tool_name == "gvm":

            result = gvm_client.scan(
                arguments["hosts"],
                scan_name=state.project,
            )

            findings = result.get(
                "vulnerabilities",
                [],
            )

            state.update_gvm(findings)

            for finding in findings:

                db.upsert_finding(
                    project=state.project,
                    source="gvm",
                    name=finding.get("name", ""),
                    severity=finding.get(
                        "severity_class",
                        "",
                    ),
                    severity_score=finding.get(
                        "severity_score",
                        0.0,
                    ),
                    host=finding.get("host", ""),
                    cve=", ".join(
                        finding.get("cve", []) or []
                    ),
                    matched_at=f"{finding.get('host','')}:{finding.get('port','')}",
                    description=finding.get(
                        "description",
                        "",
                    ),
                    raw=finding,
                )

            return result
        
                # --------------------------------------------------
        # Unknown Tool
        # --------------------------------------------------

        print(f"[planner] Unknown tool: {tool_name}")

        return None

    # ======================================================
    # Error Handling
    # ======================================================

    except Exception as e:

        print(f"[{tool_name}] failed: {e}")

        state.add_tool_result(
            tool=tool_name,
            success=False,
            result=str(e),
        )

        return None
    
def main():
    parser = argparse.ArgumentParser(
        description="Gemini-controlled CTEM scanner"
    )

    parser.add_argument("-d", "--target", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--skip-gvm", action="store_true")
    parser.add_argument("--skip-nuclei", action="store_true")
    parser.add_argument("--skip-ports", action="store_true")
    parser.add_argument("--skip-nmap", action="store_true")
    parser.add_argument("--skip-httpx", action="store_true")
    parser.add_argument("--pdf", action="store_true")
    parser.add_argument(
        "--i-have-authorization",
        action="store_true",
        required=True,
    )

    args = parser.parse_args()

    orchestrator = CTEMOrchestrator(
        project=args.project,
        target=args.target,
        skip_gvm=args.skip_gvm,
        skip_nuclei=args.skip_nuclei,
        skip_ports=args.skip_ports,
        skip_nmap=args.skip_nmap,
        skip_httpx=args.skip_httpx,
        pdf=args.pdf,
    )

    orchestrator.run_pipeline()


if __name__ == "__main__":
    main()
