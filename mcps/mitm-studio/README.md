# MITM Studio + mitmproxy-mcp

Bundled source for the local MITM Studio proxy console and its companion MCP bridge.

- `server.py` — local web console/API (`127.0.0.1:8082`) plus in-process mitmproxy
  listener (`--listen`, default `127.0.0.1:8080`), with SQLite storage shared with
  `mitmproxy-mcp`.
- `analyzer.py` — passive flow/request/response analysis helpers used by the console.
- `index.html` — single-page console UI served by `server.py`.
- `requirements.txt` — installs `mitmproxy-mcp==0.6.1` (which brings in `mitmproxy`
  and its dependencies) into a dedicated `venv/`.

Runtime files (`mitm_mcp_traffic.db*`, `mitm_studio*.json`, `*.log`, lock files) are
created next to `server.py` at runtime and are gitignored.

## Start

```bash
./mcps/mitm-studio/start.sh
# UI/API: http://127.0.0.1:8082/
# Proxy listener: 127.0.0.1:8080
```

Environment overrides:

- `MITM_STUDIO_PORT` (default `8082`), `MITM_PROXY_PORT` (default `8080`)
- `MITM_DB` (default `<this dir>/mitm_mcp_traffic.db`)
- `MITM_STUDIO_UPSTREAM_PROXY` (optional upstream proxy for mitmproxy, e.g.
  `http://127.0.0.1:8118`)

## MCP configuration

`install.sh` generates this server in `config.yaml` under `engine.extraMcpServers`:

```yaml
mitm-studio:
  command: /path/to/repo/mcps/mitm-studio/venv/bin/mitmproxy-mcp
  env:
    MITM_STUDIO_URL: http://127.0.0.1:8082
    MITM_DB: /path/to/repo/mcps/mitm-studio/mitm_mcp_traffic.db
  timeoutSeconds: 60
```

The harness runs `mitmproxy-mcp` as a stdio MCP server per agent when a tool call
targets `mitm-studio`; start `server.py` with `start.sh` first so the MCP bridge can
reach the console API and shared traffic database. Capture scope starts disabled;
configure allowed hosts/scope in the MITM Studio UI (`http://127.0.0.1:8082/`).
Only use this against systems you are authorized to test.
