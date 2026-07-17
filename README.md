CTEM-Lite

CTEM-Lite is an authorized-security-assessment tool that coordinates asset discovery, port scanning, service detection, HTTP probing, vulnerability checks, GVM scanning, AI-assisted analysis, and Markdown/PDF reporting.

Repository: https://github.com/Rupam-sec/CTEM-Tool

> Use this tool only against systems you own or have explicit written permission to test.

## Features

- Subdomain discovery using `subfinder` and crt.sh
- Port discovery using `naabu`, with Nmap fallback
- Service/version detection using Nmap
- HTTP/HTTPS probing using ProjectDiscovery `httpx`
- Nuclei vulnerability template scanning
- Greenbone/OpenVAS (GVM) vulnerability scanning
- Gemini-generated summaries, SQLite scan history, and risk scoring
- Markdown reports with optional PDF output
- VirusTotal reputation reporting

## Requirements

- Python 3.10 or later
- Git
- Nmap
- Docker Desktop and Docker Compose for GVM scans
- Go, recommended for ProjectDiscovery tools

## Installation

```bash
git clone https://github.com/Rupam-sec/CTEM-Tool.git
cd CTEM-Tool/ctem_tool
```

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Python Dependencies

Use this `requirements.txt`:

```txt
python-dotenv>=1.0.0
requests>=2.31.0
google-genai>=0.3.0
python-gvm>=25.0.0
python-nmap>=0.7.1
Markdown>=3.6
weasyprint>=61.0
```

Install packages:

```bash
python -m pip install -r requirements.txt
```

## External Tools

Install Nmap and confirm it works:

```bash
nmap --version
```

Install ProjectDiscovery tools with Go:

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -update-templates
```

Verify commands are on `PATH`:

```bash
subfinder -version
naabu -version
httpx -version
nuclei -version
```

`subfinder`, `naabu`, and `httpx` have fallbacks. `nuclei` is required for Nuclei vulnerability findings.

## Configuration

Create `.env` in the `ctem_tool` directory:

```env
GEMINI_API_KEY=
GEMINI_MODEL=gemini-2.5-flash

GVM_SOCKET_PATH=/run/gvmd/gvmd.sock
GVM_USERNAME=admin
GVM_PASSWORD=admin

VIRUSTOTAL_API_KEY=

HTTPX_RATE_LIMIT=150
HTTPX_THREADS=50
NUCLEI_RATE_LIMIT=150
NUCLEI_SEVERITY=critical,high,medium,low
```

Gemini is optional. Without `GEMINI_API_KEY`, CTEM-Lite uses a deterministic fallback analysis.

## Start GVM / OpenVAS

```bash
docker compose -f gvm_modules/docker-compose.yml -p gvm up -d
docker compose -f gvm_modules/docker-compose.yml -p gvm logs -f gvmd
```

Wait until GVM is ready and the OpenVAS feed has finished starting before scanning.

> GVM uses a Linux Unix socket. Run the pipeline in Linux, WSL, or a container that can access the socket. A Windows Python process cannot directly access `/run/gvmd/gvmd.sock`.

## Run a Scan

Run only against an authorized target:

```bash
python orchestrator.py --target example.com --project example-scan --i-have-authorization
```

Generate a PDF report:

```bash
python orchestrator.py --target example.com --project example-scan --pdf --i-have-authorization
```

Skip GVM when it is not configured:

```bash
python orchestrator.py --target example.com --project example-scan --skip-gvm --i-have-authorization
```

## Generate a Report Again

```bash
python report.py --project example-scan
python report.py --project example-scan --pdf
```

Reports are stored in `reports/<project>_report.md` and `reports/<project>_report.pdf`. Raw results are stored in `scan_results/<project>/`.

## Project Structure

```text
ctem_tool/
├── ai/                 # Gemini planner and analysis
├── gvm_modules/        # GVM Docker configuration and client
├── modules/            # Scanner integrations
├── scan_results/       # Per-project raw output
├── reports/            # Generated reports
├── orchestrator.py     # Main scan pipeline
├── report.py           # Report generator
├── db.py               # SQLite storage layer
├── config.py           # Settings and paths
└── requirements.txt    # Python dependencies
```

## Troubleshooting

### HTTPX runs repeatedly

If HTTPX finds no URLs, update `ai/planner.py` so the Nuclei dependency proceeds to GVM instead of selecting HTTPX again.

### GVM target creation fails

In `gvm_modules/gvm_client.py`, pass the host list directly:

```python
hosts=hosts,
```

Do not use `hosts=",".join(hosts)`.

### Gemini says there are no findings

Gemini summarizes the SQLite snapshot. Ensure Nuclei/GVM findings are stored in the database, and use a new project name per scan or clear prior scan data.

### VirusTotal is absent from the report

Ensure `report.py` loads `scan_results/<project>/virustotal.json` and renders it. The current VirusTotal module must use the real VirusTotal API before it can return live reputation data.

## Security Notes

- Never commit `.env`, `ctem.db`, generated reports, or sensitive scan results.
- Add `.env`, `.venv/`, `venv/`, `ctem.db`, `scan_results/`, and `reports/` to `.gitignore`.
- Respect rate limits and authorization boundaries.
- Review findings manually before acting on them.

## License

Add your chosen license, for example the MIT License.
