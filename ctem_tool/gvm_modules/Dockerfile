# Minimal container that only needs to reach the gvmd Unix socket and run
# the orchestrator's GVM stage. Kept separate from the main host env so you
# can run GVM scans from inside the docker network without installing
# python-gvm on your host.
FROM python:3.11-slim

WORKDIR /app

# ---- System dependencies for scanning tools ----
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        curl \
        wget \
        ca-certificates \
        git \
        unzip \
        libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

# ---- Install Go (needed to build naabu/httpx/nuclei) ----
ENV GO_VERSION=1.22.4
RUN wget -q https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz \
    && tar -C /usr/local -xzf go${GO_VERSION}.linux-amd64.tar.gz \
    && rm go${GO_VERSION}.linux-amd64.tar.gz

ENV PATH="/usr/local/go/bin:/root/go/bin:${PATH}"

# ---- ProjectDiscovery tools: naabu, httpx, nuclei ----
RUN go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    ls -l /root/go/bin

# ---- Pull nuclei templates (nuclei is useless without these) ----
RUN /root/go/bin/nuclei -update-templates || true

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Source is bind-mounted at runtime (see docker-compose.yml), this COPY is
# just a fallback so `docker build` alone still produces a usable image.
COPY . /app

ENTRYPOINT ["python3"]
CMD ["gvm/gvm_client.py", "--help"]