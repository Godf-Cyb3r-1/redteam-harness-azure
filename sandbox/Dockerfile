FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget jq python3 python3-pip python3-requests python3-venv \
    dnsutils netcat-openbsd iproute2 procps file unzip git \
    nmap sqlmap dirb gobuster hydra tcpdump iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# Install the tool-enforcer MCP server before downloading the ProjectDiscovery
# binaries so pip's Python httpx CLI does not overwrite /usr/local/bin/httpx.
COPY vendor/cyber_tool_enforcer_src /opt/cyber_tool_enforcer_src
RUN pip install --break-system-packages --no-cache-dir /opt/cyber_tool_enforcer_src \
    && python3 -c "import pathlib, shutil, cyber_tool_enforcer; from cyber_tool_enforcer.catalogue import Catalogue; dst = pathlib.Path(cyber_tool_enforcer.__file__).parent / 'data' / 'tools.json'; dst.parent.mkdir(parents=True, exist_ok=True); shutil.copyfile('/opt/cyber_tool_enforcer_src/src/cyber_tool_enforcer/data/tools.json', dst); print('catalogue tools:', len(Catalogue().tools))" \
    && command -v cyber-tool-enforcer-mcp \
    && rm -rf /opt/cyber_tool_enforcer_src

ARG HTTPX_VER=1.6.0
ARG FFUF_VER=2.1.0
ARG NUCLEI_VER=3.3.0
ARG SUBFINDER_VER=2.17.0
ARG DNSX_VER=1.3.1

RUN set -eux; \
    curl -fsSL "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VER}/httpx_${HTTPX_VER}_linux_amd64.zip" -o /tmp/h.zip; \
    curl -fsSL "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VER}/ffuf_${FFUF_VER}_linux_amd64.tar.gz" -o /tmp/f.tar.gz; \
    tar xzf /tmp/f.tar.gz -C /usr/local/bin ffuf; \
    curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VER}/nuclei_${NUCLEI_VER}_linux_amd64.zip" -o /tmp/n.zip; \
    curl -fsSL "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VER}/subfinder_${SUBFINDER_VER}_linux_amd64.zip" -o /tmp/s.zip; \
    curl -fsSL "https://github.com/projectdiscovery/dnsx/releases/download/v${DNSX_VER}/dnsx_${DNSX_VER}_linux_amd64.zip" -o /tmp/d.zip; \
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/h.zip').extractall('/usr/local/bin')"; \
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/n.zip').extractall('/usr/local/bin')"; \
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/s.zip').extractall('/usr/local/bin')"; \
    python3 -c "import zipfile; zipfile.ZipFile('/tmp/d.zip').extractall('/usr/local/bin')"; \
    chmod +x /usr/local/bin/httpx /usr/local/bin/ffuf /usr/local/bin/nuclei /usr/local/bin/subfinder /usr/local/bin/dnsx; \
    rm -f /tmp/h.zip /tmp/f.tar.gz /tmp/n.zip /tmp/s.zip /tmp/d.zip; \
    /usr/local/bin/httpx -version; /usr/local/bin/ffuf -V; /usr/local/bin/nuclei -version; \
    /usr/local/bin/subfinder -version; /usr/local/bin/dnsx -version

RUN set -eux; \
    /usr/local/bin/nuclei -update-templates -silent; \
    test -d /root/nuclei-templates; \
    test -n "$(find /root/nuclei-templates -name '*.yaml' | head -n 1)"

RUN mkdir -p /usr/share/wordlists /workspace \
    && curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt" -o /usr/share/wordlists/common.txt \
    && curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-small-words.txt" -o /usr/share/wordlists/raft-small-words.txt \
    && curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt" -o /usr/share/wordlists/subdomains-top1million-5000.txt \
    && ln -sf /usr/share/wordlists/common.txt /usr/share/wordlists/common \
    && ln -sf /usr/share/wordlists/raft-small-words.txt /usr/share/wordlists/raft-small-words \
    && ln -sf /usr/share/wordlists/subdomains-top1million-5000.txt /usr/share/wordlists/subdomains.txt

WORKDIR /workspace

CMD ["sleep", "infinity"]
