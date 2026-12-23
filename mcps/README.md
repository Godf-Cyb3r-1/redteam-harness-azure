# Bundled MCP servers

This repository ships the real MCP servers used by the current Azure-installed
RedTeam Harness build:

| MCP server | Source | How it is installed / exposed |
| --- | --- | --- |
| **cybersecurity-tool-enforcer** | `sandbox/vendor/cyber_tool_enforcer_src/` | Installed into the harness `.venv` by `install.sh` (host/local backend) and baked into `sandbox/Dockerfile` (Docker backend). Always available to agents as `cybersecurity-tool-enforcer`. |
| **ProofFrame MCP v0.2.0** | `mcps/proofframe-mcp/` | Pure-Python stdio MCP server using `Pillow`; runs with `.venv/bin/python mcps/proofframe-mcp/server.py`. Provides original-first screenshot capture (native CDP/window), provenance sidecars, `inspect_provenance`, `capture_browser_tab`, source snapshots and strict PoC packaging. Used by vulnerability reports for screenshot verification/capture. |
| **MITM Studio + mitmproxy-mcp** | `mcps/mitm-studio/` | Local console/API (`server.py` + `analyzer.py` + `index.html`) and `mitmproxy-mcp==0.6.1` installed in `mcps/mitm-studio/venv`. Runs as stdio MCP via `mcps/mitm-studio/venv/bin/mitmproxy-mcp`; start the local console with `mcps/mitm-studio/start.sh`. |
| **Playwright MCP** | npm package `@playwright/mcp@0.0.86` | Installed by `install.sh` under `mcps/npm/bin/playwright-mcp` (not vendored source; installed from npm). Configured in `config.yaml` when installed. |
| **Chrome DevTools MCP** | npm package `chrome-devtools-mcp@1.15.0` | Installed by `install.sh` under `mcps/npm/bin/chrome-devtools-mcp` (not vendored source; installed from npm). Configured in `config.yaml` when installed. |

All entries in `engine.extraMcpServers` are real stdio MCP servers (no mocks). The
installer generates absolute command lines for the current checkout directory and
only adds a server when its executable is actually present.

See each subdirectory's `README.md` for details. Review the authorization/scope
rules in the main `README.md` before running agents against any target.
