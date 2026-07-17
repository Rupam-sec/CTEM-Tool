#!/usr/bin/env python3
"""
gvm/gvm_client.py
-------------------
Fixed version for Docker Desktop on Linux + full main function.
"""

import json
import sys
import time
import os
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import (GVM_SOCKET_PATH, GVM_USERNAME, GVM_PASSWORD,
                     GVM_SCAN_CONFIG, GVM_TASK_TIMEOUT, GVM_POLL_INTERVAL)

try:
    from gvm.connections import UnixSocketConnection
    from gvm.protocols.gmp import Gmp
    from gvm.transforms import EtreeTransform
    from gvm.errors import GvmError
    GVM_AVAILABLE = True
except ImportError:
    GVM_AVAILABLE = False
    GvmError = Exception


class GVMClient:
    """Fixed GVM Client for Docker Desktop."""

    def __init__(self, socket_path: str = None, username: str = None, password: str = None,
                 scan_config: str = None, task_timeout: int = None, poll_interval: int = None):
        if not GVM_AVAILABLE:
            raise RuntimeError("python-gvm is not installed. Run: pip install python-gvm")

        # FIXED SOCKET DETECTION FOR DOCKER DESKTOP
        self.socket_path = socket_path or GVM_SOCKET_PATH
        if not os.path.exists(self.socket_path):
            fallback_paths = [
                "/var/run/docker.sock",
                "/.docker/desktop/docker.sock",
                "/run/docker.sock"
            ]
            for path in fallback_paths:
                if os.path.exists(path):
                    self.socket_path = path
                    print(f"[gvm] Using socket: {self.socket_path}")
                    break

        self.username = username or GVM_USERNAME
        self.password = password or GVM_PASSWORD
        self.scan_config_name = scan_config or GVM_SCAN_CONFIG
        self.task_timeout = task_timeout if task_timeout is not None else GVM_TASK_TIMEOUT
        self.poll_interval = poll_interval if poll_interval is not None else GVM_POLL_INTERVAL

        self._connection = None
        self._gmp_dispatcher = None  # the outer Gmp() wrapper (needed to close cleanly)
        self.gmp: Optional["Gmp"] = None  # the real, version-specific GMP client
        self.scanner_id = None
        self.config_id = None
        self.port_list_id = None

    def connect(self, max_retries: int = 25, retry_interval: int = 12) -> bool:
        for attempt in range(1, max_retries + 1):
            try:
                print(f"[gvm] Attempt {attempt}/{max_retries} - Connecting via {self.socket_path}")
                self._connection = UnixSocketConnection(path=self.socket_path)
                transform = EtreeTransform()

                # python-gvm >= 25.x: Gmp(...) is a version-dispatching wrapper.
                # It only exposes real GMP methods (authenticate, get_tasks, ...)
                # on the object returned by entering it as a context manager.
                self._gmp_dispatcher = Gmp(connection=self._connection, transform=transform)
                self.gmp = self._gmp_dispatcher.__enter__()

                self.gmp.authenticate(self.username, self.password)

                self._cache_scanner_id()
                self._cache_config_id()
                self._cache_port_list_id()

                print(f"[gvm] ✅ Successfully connected to GVM")
                return True

            except Exception as e:
                if attempt < max_retries:
                    print(f"[gvm] Waiting... ({attempt}/{max_retries}): {e}")
                    time.sleep(retry_interval)
                else:
                    print(f"[gvm] ❌ Connection failed: {e}")
                    return False
        return False

    def disconnect(self):
        try:
            if self._gmp_dispatcher:
                # mirrors Gmp.__exit__, which calls self.gmp.disconnect() for us
                self._gmp_dispatcher.__exit__(None, None, None)
            elif self._connection:
                self._connection.disconnect()
        except Exception:
            pass
        finally:
            self._gmp_dispatcher = None
            self.gmp = None

    def _cache_scanner_id(self):
        scanners = self.gmp.get_scanners()
        for scanner in scanners.findall(".//scanner"):
            if "OpenVAS" in (scanner.find("name").text or ""):
                self.scanner_id = scanner.get("id")
                return
        raise RuntimeError("OpenVAS scanner not found")

    def _cache_config_id(self):
        configs = self.gmp.get_scan_configs()
        for cfg in configs.findall(".//config"):
            if self.scan_config_name in (cfg.find("name").text or ""):
                self.config_id = cfg.get("id")
                return
        raise RuntimeError(f"Scan config '{self.scan_config_name}' not found")

    def _cache_port_list_id(self):
        port_lists = self.gmp.get_port_lists()
        for preferred in ("All IANA assigned TCP and UDP", "All IANA assigned TCP"):
            for pl in port_lists.findall(".//port_list"):
                if pl.find("name").text == preferred:
                    self.port_list_id = pl.get("id")
                    return
        # Fallback
        first = port_lists.find(".//port_list")
        if first is not None:
            self.port_list_id = first.get("id")

    def scan_targets(self, hosts: List[str], scan_name: str = "ctem_scan", cleanup: bool = True) -> Dict:
        if not hosts:
            return {"error": "no hosts provided", "vulnerabilities": []}

        target_id = task_id = None
        try:
            target_resp = self.gmp.create_target(
                name=f"ctem_{scan_name}_{datetime.now():%Y%m%d_%H%M%S}",
                hosts=",".join(hosts),
                port_list_id=self.port_list_id,
            )
            target_id = target_resp.get("id")

            task_resp = self.gmp.create_task(
                name=f"ctem_scan_{scan_name}_{datetime.now():%Y%m%d_%H%M%S}",
                config_id=self.config_id,
                target_id=target_id,
                scanner_id=self.scanner_id,
            )
            task_id = task_resp.get("id")

            self.gmp.start_task(task_id)
            status, report_id = self._wait_for_task(task_id)

            if report_id:
                findings = self._get_findings(report_id)
                return {
                    "scan_name": scan_name,
                    "hosts": hosts,
                    "status": status,
                    "vulnerability_count": len(findings),
                    "vulnerabilities": findings
                }
            return {"scan_name": scan_name, "status": status, "error": "No report generated"}

        except Exception as e:
            return {"scan_name": scan_name, "status": "error", "error": str(e), "vulnerabilities": []}
        finally:
            if cleanup:
                for _id, deleter in ((task_id, self.gmp.delete_task if task_id else None),
                                     (target_id, self.gmp.delete_target if target_id else None)):
                    if _id and deleter:
                        try:
                            deleter(_id, ultimate=True)
                        except Exception:
                            pass

    def _wait_for_task(self, task_id: str):
        start = time.time()
        while True:
            if self.task_timeout > 0 and (time.time() - start) > self.task_timeout:
                raise TimeoutError(f"Task timeout")

            task = self.gmp.get_task(task_id)
            status = task.find(".//status").text if task.find(".//status") is not None else "Unknown"
            progress = task.find(".//progress").text if task.find(".//progress") is not None else "0"

            print(f"[gvm] Status: {status} | Progress: {progress}%")

            if status == "Done":
                report_el = task.find(".//report")
                report_id = report_el.get("id") if report_el is not None else None
                return status, report_id

            time.sleep(self.poll_interval)

    def _get_findings(self, report_id: str) -> list:
        report_xml = self.gmp.get_report(report_id=report_id, ignore_pagination=True, details=True)
        findings = []
        for result in report_xml.findall(".//results/result"):
            findings.append({
                "name": result.findtext("name", ""),
                "host": result.findtext("host", ""),
                "port": result.findtext("port", ""),
                "severity_score": float(result.findtext("severity", 0)),
                "severity_class": self._classify(float(result.findtext("severity", 0))),
                "description": result.findtext("description", "")[:2000],
            })
        findings.sort(key=lambda f: f["severity_score"], reverse=True)
        return findings

    @staticmethod
    def _classify(score: float) -> str:
        if score >= 9.0: return "critical"
        if score >= 7.0: return "high"
        if score >= 4.0: return "medium"
        if score > 0.0: return "low"
        return "info"


# High-level function used by ToolManager
def scan(hosts: list[str], scan_name: str = "ctem_scan", cleanup: bool = True) -> dict:
    client = GVMClient()
    if not client.connect():
        return {"error": "Failed to connect to GVM", "vulnerabilities": []}
    try:
        return client.scan_targets(hosts, scan_name, cleanup)
    finally:
        client.disconnect()


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 gvm_client.py <hosts> [output.json]")
        sys.exit(1)
    
    target_arg = sys.argv[1]
    hosts = [h.strip() for h in target_arg.split(",") if h.strip()]
    
    results = scan(hosts)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()