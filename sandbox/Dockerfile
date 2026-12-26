FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget jq python3 python3-pip python3-requests python3-venv \
    dnsutils netcat-openbsd iproute2 procps file unzip git \
    nmap sqlmap dirb gobuster hydra tcpdump iputils-ping \
    whatweb wfuzz python3-bs4 python3-lxml \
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

ARG KATANA_VER=1.9.0
ARG INTERACTSH_VER=1.4.1
ARG TSLX_VER=1.5.0
ARG NOTIFY_VER=1.0.7
ARG GAU_VER=2.2.4
ARG WAYBACKURLS_VER=0.1.0
ARG DALFOX_VER=3.3.0
ARG FEROX_VER=2.14.0

# Additional real security tooling used by sandbox playbooks: JS/API crawling, historical
# URL discovery, XSS scanning, content fuzzing, TLS probing and OOB interaction helpers.
RUN set -eux; \
    mkdir -p /tmp/pdtools; \
    curl -fsSL "https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VER}/katana_${KATANA_VER}_linux_amd64.zip" -o /tmp/pdtools/katana.zip; \
    curl -fsSL "https://github.com/projectdiscovery/interactsh/releases/download/v${INTERACTSH_VER}/interactsh-client_${INTERACTSH_VER}_linux_amd64.zip" -o /tmp/pdtools/interactsh.zip; \
    curl -fsSL "https://github.com/projectdiscovery/tlsx/releases/download/v${TSLX_VER}/tlsx_${TSLX_VER}_linux_amd64.zip" -o /tmp/pdtools/tlsx.zip; \
    curl -fsSL "https://github.com/projectdiscovery/notify/releases/download/v${NOTIFY_VER}/notify_${NOTIFY_VER}_linux_amd64.zip" -o /tmp/pdtools/notify.zip; \
    python3 -c "import zipfile; z=zipfile.ZipFile('/tmp/pdtools/katana.zip'); z.extract('katana','/usr/local/bin')"; \
    python3 -c "import zipfile; z=zipfile.ZipFile('/tmp/pdtools/interactsh.zip'); z.extract('interactsh-client','/usr/local/bin')"; \
    python3 -c "import zipfile; z=zipfile.ZipFile('/tmp/pdtools/tlsx.zip'); z.extract('tlsx','/usr/local/bin')"; \
    python3 -c "import zipfile; z=zipfile.ZipFile('/tmp/pdtools/notify.zip'); z.extract('notify','/usr/local/bin')"; \
    curl -fsSL "https://github.com/lc/gau/releases/download/v${GAU_VER}/gau_${GAU_VER}_linux_amd64.tar.gz" -o /tmp/pdtools/gau.tgz; \
    curl -fsSL "https://github.com/tomnomnom/waybackurls/releases/download/v${WAYBACKURLS_VER}/waybackurls-linux-amd64-${WAYBACKURLS_VER}.tgz" -o /tmp/pdtools/waybackurls.tgz; \
    curl -fsSL "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VER}/dalfox-v${DALFOX_VER}-linux-x86_64-musl.tar.gz" -o /tmp/pdtools/dalfox.tgz; \
    curl -fsSL "https://github.com/epi052/feroxbuster/releases/download/v${FEROX_VER}/x86_64-linux-feroxbuster.tar.gz" -o /tmp/pdtools/ferox.tgz; \
    tar xzf /tmp/pdtools/gau.tgz -C /tmp/pdtools gau; \
    tar xzf /tmp/pdtools/waybackurls.tgz -C /tmp/pdtools waybackurls; \
    mkdir -p /tmp/pdtools/dalfox; tar xzf /tmp/pdtools/dalfox.tgz -C /tmp/pdtools/dalfox --strip-components=1 dalfox-v${DALFOX_VER}-linux-x86_64-musl/dalfox; \
    tar xzf /tmp/pdtools/ferox.tgz -C /tmp/pdtools feroxbuster; \
    install -m 0755 /tmp/pdtools/gau /usr/local/bin/gau; \
    install -m 0755 /tmp/pdtools/waybackurls /usr/local/bin/waybackurls; \
    install -m 0755 /tmp/pdtools/dalfox/dalfox /usr/local/bin/dalfox; \
    install -m 0755 /tmp/pdtools/feroxbuster /usr/local/bin/feroxbuster; \
    chmod +x /usr/local/bin/katana /usr/local/bin/interactsh-client /usr/local/bin/tlsx /usr/local/bin/notify; \
    rm -rf /tmp/pdtools; \
    /usr/local/bin/katana -version; /usr/local/bin/dalfox --help 2>&1 | head -2; /usr/local/bin/feroxbuster --version; \
    /usr/local/bin/gau --version; /usr/local/bin/waybackurls -h 2>&1 | head -2; /usr/local/bin/interactsh-client -version | head -2

RUN set -eux; \
    /usr/local/bin/nuclei -update-templates -silent; \
    test -d /root/nuclei-templates; \
    test -n "$(find /root/nuclei-templates -name '*.yaml' | head -n 1)"

RUN mkdir -p /usr/share/wordlists /workspace \
    && curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt" -o /usr/share/wordlists/common.txt \
    && curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-small-words.txt" -o /usr/share/wordlists/raft-small-words.txt \
    && curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt" -o /usr/share/wordlists/subdomains-top1million-5000.txt \
    && curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-directories.txt" -o /usr/share/wordlists/raft-medium-directories.txt \
    && curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/raft-medium-words.txt" -o /usr/share/wordlists/raft-medium-words.txt \
    && ln -sf /usr/share/wordlists/common.txt /usr/share/wordlists/common \
    && ln -sf /usr/share/wordlists/raft-small-words.txt /usr/share/wordlists/raft-small-words \
    && ln -sf /usr/share/wordlists/raft-medium-directories.txt /usr/share/wordlists/raft-medium-directories \
    && ln -sf /usr/share/wordlists/raft-medium-words.txt /usr/share/wordlists/raft-medium-words \
    && ln -sf /usr/share/wordlists/subdomains-top1million-5000.txt /usr/share/wordlists/subdomains.txt

COPY bin/rt-research /usr/local/bin/rt-research
RUN chmod 0755 /usr/local/bin/rt-research && /usr/local/bin/rt-research --help >/dev/null

# Rust multi-action HTTP workbench + Python bridge (scripts: from rth import Workbench)
COPY rth/rth.py /opt/rth/rth.py
COPY bin/rth /usr/local/bin/rth
RUN chmod 0755 /usr/local/bin/rth /opt/rth/rth.py && /usr/local/bin/rth --version >/dev/null
ENV PYTHONPATH=/opt/rth

WORKDIR /workspace

CMD ["sleep", "infinity"]
