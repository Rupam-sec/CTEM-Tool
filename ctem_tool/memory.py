#!/usr/bin/env python3
"""
memory.py

Persistent CTEM memory.

Stores information from previous scans so the AI can compare
current results against historical data.

Responsibilities
----------------
- Remember previous scans
- Detect newly discovered assets
- Detect removed assets
- Detect new ports
- Detect new vulnerabilities
- Detect resolved vulnerabilities
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Any


class MemoryManager:

    def __init__(self, project_dir: Path):

        self.project_dir = Path(project_dir)

        self.memory_file = self.project_dir / "memory.json"

        self.state = self.load()

    ###########################################################

    def load(self) -> Dict[str, Any]:

        if self.memory_file.exists():

            try:

                return json.loads(
                    self.memory_file.read_text(
                        encoding="utf-8"
                    )
                )

            except Exception:

                pass

        return {

            "subdomains": [],

            "ports": {},

            "services": {},

            "http_services": [],

            "findings": [],

            "history": [],
        }

    ###########################################################

    def save(self):

        self.memory_file.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self.memory_file.write_text(

            json.dumps(

                self.state,

                indent=2,

            ),

            encoding="utf-8",
        )

    ###########################################################

    def update(self, current_state: Dict[str, Any]):

        self.state = current_state

        self.save()

    ###########################################################

    def compare(self, current_state: Dict[str, Any]) -> Dict[str, Any]:

        previous = self.state

        result = {}

        #######################################################

        old_subdomains = set(previous.get("subdomains", []))

        new_subdomains = set(current_state.get("subdomains", []))

        result["new_subdomains"] = sorted(

            new_subdomains - old_subdomains

        )

        result["removed_subdomains"] = sorted(

            old_subdomains - new_subdomains

        )

        #######################################################

        old_ports = previous.get("ports", {})

        new_ports = current_state.get("ports", {})

        added_ports = {}

        removed_ports = {}

        hosts = set(old_ports) | set(new_ports)

        for host in hosts:

            before = set(old_ports.get(host, []))

            after = set(new_ports.get(host, []))

            if after - before:

                added_ports[host] = sorted(after - before)

            if before - after:

                removed_ports[host] = sorted(before - after)

        result["new_ports"] = added_ports

        result["removed_ports"] = removed_ports

        #######################################################

        previous_findings = {

            (

                f.get("host"),

                f.get("name"),

                f.get("severity"),

            )

            for f in previous.get("findings", [])

        }

        current_findings = {

            (

                f.get("host"),

                f.get("name"),

                f.get("severity"),

            )

            for f in current_state.get("findings", [])

        }

        result["new_findings"] = [

            {

                "host": x[0],

                "name": x[1],

                "severity": x[2],

            }

            for x in current_findings - previous_findings

        ]

        result["resolved_findings"] = [

            {

                "host": x[0],

                "name": x[1],

                "severity": x[2],

            }

            for x in previous_findings - current_findings

        ]

        #######################################################

        return result

    ###########################################################

    def remember_scan(self, summary: Dict[str, Any]):

        self.state.setdefault("history", []).append(summary)

        self.save()

    ###########################################################

    def last_scan(self):

        history = self.state.get("history", [])

        if not history:

            return None

        return history[-1]


if __name__ == "__main__":

    mem = MemoryManager(Path("./scan_results/demo"))

    current = {

        "subdomains": [

            "example.com",

            "www.example.com",

        ],

        "ports": {

            "example.com": [

                80,

                443,

            ]

        },

        "findings": [

            {

                "host": "example.com",

                "name": "Missing Security Header",

                "severity": "medium",

            }

        ],

    }

    print(mem.compare(current))

    mem.update(current)