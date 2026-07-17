#!/usr/bin/env bash
# setup/install_tools.sh
# ------------------------
# Installs (or reports how to install) the external tools CTEM-Lite shells
# out to: nmap, and the ProjectDiscovery Go tools subfinder/naabu/httpx/nuclei.
# Safe to re-run.

set -uo pipefail

ok()   { echo "  [OK]      $1"; }
miss() { echo "  [MISSING] $1"; }
hdr()  { echo -e "\n==== $1 ===="; }

OS="$(uname -s)"

hdr "nmap"
if command -v nmap >/dev/null 2>&1; then
  ok "nmap is installed ($(nmap --version | head -n1))"
else
  miss "nmap not found"
  case "$OS" in
    Linux)  echo "    Install with: sudo apt install nmap  (or your distro's equivalent)" ;;
    Darwin) echo "    Install with: brew install nmap" ;;
    *)      echo "    Download from: https://nmap.org/download.html" ;;
  esac
fi

hdr "Go toolchain (required for subfinder/naabu/httpx/nuclei)"
if command -v go >/dev/null 2>&1; then
  ok "Go is installed ($(go version))"
  HAVE_GO=1
else
  miss "Go not found"
  case "$OS" in
    Linux)  echo "    Install with: sudo apt install golang-go   (or see https://go.dev/dl/)" ;;
    Darwin) echo "    Install with: brew install go" ;;
    *)      echo "    Download from: https://go.dev/dl/" ;;
  esac
  HAVE_GO=0
fi

if [ "${HAVE_GO:-0}" = "1" ]; then
  hdr "ProjectDiscovery tools (subfinder, naabu, httpx, nuclei)"
  go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
  go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
  go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
  go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

  GOBIN="$(go env GOPATH)/bin"
  echo ""
  echo "Installed to: $GOBIN"
  echo "Make sure it's on your PATH, e.g.: export PATH=\$PATH:$GOBIN"

  if command -v nuclei >/dev/null 2>&1 || [ -x "$GOBIN/nuclei" ]; then
    echo ""
    echo "Fetching nuclei templates..."
    "$GOBIN/nuclei" -update-templates || true
  fi
fi

hdr "libpcap (needed by naabu for SYN-scan mode on Linux)"
if [ "$OS" = "Linux" ]; then
  if ldconfig -p 2>/dev/null | grep -q libpcap; then
    ok "libpcap found"
  else
    miss "libpcap-dev not found"
    echo "    Install with: sudo apt install libpcap-dev"
  fi
fi

hdr "Docker (needed for the GVM/OpenVAS stack)"
if command -v docker >/dev/null 2>&1; then
  ok "docker is installed ($(docker --version))"
else
  miss "docker not found — install from https://docs.docker.com/engine/install/"
fi

echo -e "\nDone. See README.md for GVM setup and Gemini API key configuration."
