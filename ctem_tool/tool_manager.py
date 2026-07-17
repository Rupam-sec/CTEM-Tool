#!/usr/bin/env python3
"""
tool_manager.py

Central execution layer for CTEM.
"""

from __future__ import annotations

import traceback
import time
from typing import Dict, Any

from modules import (
    subdomain_enum,
    naabu,
    nmap as nmap_module,
    httpx_probe,
    nuclei_scan,
)

from gvm_modules import gvm_client

# NEW IMPORT
from modules.virustotal import VirusTotalTool

class ToolManager:

    def __init__(self):
        self.virustotal_tool = VirusTotalTool()  # Initialize once

        self.tools = {
            "subdomain_enum": self.run_subdomain,
            "naabu": self.run_naabu,
            "nmap": self.run_nmap,
            "httpx": self.run_httpx,
            "nuclei": self.run_nuclei,
            "gvm": self.run_gvm,
            "virustotal": self.run_virustotal,   # ← Added
        }

    ###############################################################

    def available_tools(self):
        return list(self.tools.keys())

    ###############################################################

    def execute(
        self,
        tool: str,
        arguments: Dict[str, Any],
    ) -> Dict[str, Any]:

        start = time.time()

        if tool not in self.tools:
            return {
                "success": False,
                "tool": tool,
                "result": None,
                "error": f"Unknown tool '{tool}'.",
                "duration": 0,
            }

        try:
            result = self.tools[tool](arguments)
            duration = round(time.time() - start, 2)

            return {
                "success": True,
                "tool": tool,
                "duration": duration,
                "result": result,
                "error": None,
            }

        except Exception as e:
            duration = round(time.time() - start, 2)
            return {
                "success": False,
                "tool": tool,
                "duration": duration,
                "result": None,
                "error": str(e),
                "traceback": traceback.format_exc(),
            }

    ###############################################################
    # VirusTotal - NEW
    ###############################################################

    def run_virustotal(self, args: Dict[str, Any]):
        """Run VirusTotal scan on domains/URLs"""
        result = self.virustotal_tool.execute(args)
        return result

    ###############################################################
    # Subdomain Enumeration
    ###############################################################

    def run_subdomain(self, args):
        domain = args["domain"]
        subs = subdomain_enum.enumerate_subdomains(domain)
        return {
            "count": len(subs),
            "subdomains": subs,
        }

    ###############################################################
    # Naabu
    ###############################################################

    def run_naabu(self, args):
        hosts = args["hosts"]
        ports = naabu.scan_ports(hosts)
        return {
            "host_count": len(ports),
            "ports": ports,
        }

    ###############################################################
    # Nmap
    ###############################################################

    def run_nmap(self, args):
        host_ports = args["host_ports"]
        services = nmap_module.scan_hosts(host_ports)
        return {
            "services": services,
        }

    ###############################################################
    # HTTPX
    ###############################################################

    def run_httpx(self, args):
        hosts = args["hosts"]
        results = httpx_probe.probe(hosts)
        return {
            "count": len(results),
            "services": results,
        }

    ###############################################################
    # Nuclei
    ###############################################################

    def run_nuclei(self, args):
        urls = args["urls"]
        findings = nuclei_scan.scan(urls)
        return {
            "count": len(findings),
            "findings": findings,
        }

    ###############################################################
    # GVM
    ###############################################################

    def run_gvm(self, args):
        hosts = args["hosts"]
        project = args.get("project", "CTEM")
        result = gvm_client.scan(
            hosts,
            scan_name=project,
        )
        return result