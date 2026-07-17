#!/usr/bin/env python3
"""
config.py
---------
Loads .env and exposes all settings the pipeline needs. Every other module
imports from here instead of reading os.environ directly, so there's one
place to see/change defaults.
"""
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent
load_dotenv(ROOT_DIR / ".env")

# --- paths -----------------------------------------------------------------
SCAN_RESULTS_DIR = ROOT_DIR / "scan_results"
REPORTS_DIR = ROOT_DIR / "reports"
DB_PATH = ROOT_DIR / "ctem.db"

SCAN_RESULTS_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)

# --- Gemini ------------------------------------------------------------
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")

# --- GVM ---------------------------------------------------------------
GVM_SOCKET_PATH = os.environ.get("GVM_SOCKET_PATH", "/run/gvmd/gvmd.sock")
GVM_USERNAME = os.environ.get("GVM_USERNAME", "admin")
GVM_PASSWORD = os.environ.get("GVM_PASSWORD", "admin")
GVM_SCAN_CONFIG = os.environ.get("GVM_SCAN_CONFIG", "Full and fast")
GVM_TASK_TIMEOUT = int(os.environ.get("GVM_TASK_TIMEOUT", "14400"))
GVM_POLL_INTERVAL = int(os.environ.get("GVM_POLL_INTERVAL", "30"))

# --- tool tuning ---------------------------------------------------------
HTTPX_RATE_LIMIT = int(os.environ.get("HTTPX_RATE_LIMIT", "150"))
HTTPX_THREADS = int(os.environ.get("HTTPX_THREADS", "50"))
NUCLEI_RATE_LIMIT = int(os.environ.get("NUCLEI_RATE_LIMIT", "150"))
NUCLEI_SEVERITY = os.environ.get("NUCLEI_SEVERITY", "critical,high,medium,low")


def project_dir(project: str) -> Path:
    d = SCAN_RESULTS_DIR / project
    d.mkdir(parents=True, exist_ok=True)
    return d
