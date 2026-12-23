# RedTeam Harness

A standalone red-team operations console. Phase 1 ships **Agentic Recon**: a live
multi-agent LLM runtime. A root orchestrator agent spawns child agents; every agent runs
its own LLM loop and has **no built-in recon or scanner tools**. Instead, agents choose
tools through the real **cybersecurity-tool-enforcer MCP** server and execute the chosen
tools inside their own **Docker sandbox container**.

There is no deterministic fallback. If the configured LLM is missing/unreachable, the
tool-enforcer MCP fails, Docker/sandbox setup fails, an agent never finishes, the
orchestrator spawns no agent, the team never consults the MCP, or no sandbox command is
executed, the run fails and records the real error in the trace, events and report.

Every target added by the operator is treated as authorized under an always-signed
Statement of Work (auto-applied). There is no authorization checkbox or reference,
and runs are never rejected for authorization or scope reasons. There is no request
budget, rate limit or policy engine: only configurable technical guards remain (sandbox
command timeout/output caps, agent depth/step/agent-count/parallelism guards and operator
stop). Engine guards live under `engine:` in `config.yaml` and in Settings → Engine.

This app is fully independent from the PatchPilot app that lives in this repo:
it has its own folder, config, secrets, SQLite database, `data/`, ports, process
supervision and console. PatchPilot's config, data and running stack are not
touched.

- **Console:** http://127.0.0.1:4291/
- **API:** http://127.0.0.1:8013/ (OpenAPI docs at `/docs`)
- **Version:** `0.1.0` · **Phase:** 1 — Agentic Recon
- **Sandbox image:** `redteam-harness-sandbox:latest` (built from `sandbox/Dockerfile`)

## What a run does

For each target the engine performs LLM preflight, then creates a root orchestrator
agent and hands control to the live LLM:

1. **Agent creation & spawning** — every agent is persisted with `id`, `runId`,
   `targetId`, `parentId`, `name`, `role`, `objective`, `depth`, `spawnOrder`, status,
   provider/model, steps, tool calls, findings, children, token usage, summary/error and
   timestamps. The root meta-agent orchestrator is created by the engine; children are
   spawned by agents calling their `spawn` tool on any turn, with names, roles and
   objectives chosen dynamically by the LLM (no fixed roster or templates). Any agent
   below the depth/agent guard may recursively spawn children; sibling and gap-agent
   batches execute concurrently up to `engine.maxParallelAgents` (default 8); the meta-agent
   may create as many agents as it judges useful, and extra agents queue automatically.
2. **Own execution sandbox per agent** — `engine.sandboxBackend` selects the backend:
   `docker` (default; persistent Debian container with `--network host`,
   `NET_RAW`/`NET_ADMIN`, removed when the target finishes), `instabox` (remote shell
   commands through `ibx.sh` in a per-agent workspace on the configured Instabox
   account/machine: `engine.instaboxAccount` + `engine.instaboxMachine`, or
   `account:machine` in `instaboxMachine`; optional `engine.instaboxScript` path to
   `ibx.sh`), or `local` (per-agent workspace directory on the harness host). All
   three backends and the Instabox shell fields are selectable in Settings → Engine.
3. **MCP tool selection inside the sandbox** — for the Docker backend the same
   `cybersecurity-tool-enforcer` MCP server runs inside each agent's container; for
   `local` and `instabox` backends it runs as a local stdio process on the harness host
   (advisory catalogue; verify remote tools in the shell). Thus `recommend_tool`, `search_tools`,
   `list_tools`, `get_tool`, `compare_tools`, `environment_info`, `check_installed`,
   `install_plan`, `verify_install`, `list_categories` and `catalogue_stats` describe
   the sandbox where tools are actually executed. `install_tool` is not exposed to
   agents (tools are installed inside the sandbox instead of on the host). Additional
   real stdio MCP servers can be configured under `engine.extraMcpServers` (for example
   **MITM Studio**, **Playwright**, and **Chrome DevTools**); each configured server's
   tool catalog is exposed to agents in `extraMcpServers`, and tool calls are routed to
   the owning server (a per-agent process is started lazily for each server used).
4. **Per-agent tool loop** — each tool turn returns JSON with `thought`, `spawn`, `mcp`
   (`{action, input}` MCP calls), `sandbox` (`{command, timeoutSeconds}` real bash
   commands), `findings`, `coverage`, `messages`, `skills` (`search`/`load` into the
   bundled skill library), `knowledge` (graph entities) and `links` (graph relations),
   plus `done` and `summary`. Agents run up to
   `engine.maxStepsPerAgent` steps (default 40: 39 tool turns plus one tool-free
   **finalize** turn) and declare coverage every turn. Agents are encouraged to
   proactively search/load relevant skill playbooks, adapt them intelligently to live
   evidence (no forced skill gate), and use the knowledge graph as shared working memory
   by tracing observations, evidence, relationships, tested paths and dead ends into
   `knowledge`/`links` as they work. After the team finishes, a
   tool-free coverage self-evaluation reviewer either confirms 100% coverage or dispatches
   parallel gap agents (up to `maxCoverageRounds` rounds, `maxGapAgentsPerRound` agents
   per round). Coverage is advisory for run completion: if coverage is still incomplete
   when the gap-round budget is reached (or the reviewer cannot return a valid result),
   the engine emits a `coverage.incomplete` warning and finishes the target/run as
   `completed` with `coverageComplete: false`, the remaining gaps and a `coverageWarning`
   in the target/run summaries and report. The coverage reviewer uses a compact
   decision-only retry with an ultra-compact fallback prompt/schema when a response is
   truncated or invalid JSON, recording each failed attempt and `coverage.retry` events.
5. **Findings, multi-board knowledge graphs and report** — findings are upserted by
   fingerprint (operator triage preserved across reruns; duplicate within-run
   fingerprints are suppressed). Knowledge graphs are updated live as agents record
   findings, entities and relations, across the `attack-surface`, `findings`,
   `knowledge` and any custom topic-specific boards they create. An LLM-authored
   report with exactly eight sections (`summary`, `targets`, `methodology`, `coverage`,
   `findings`, `controls`, `recommendations`, `limitations`) is generated automatically.
6. **Cumulative cross-run context** — every run on a target automatically receives the
   execution memory of earlier runs on the same target (run 2 sees run 1; run 3 sees
   runs 1 and 2; and so on). The `previousRuns` payload includes each prior run's
   summary, status/error, coverage and remaining gaps, agent results, findings,
   sandbox commands, MCP calls, agent-step thoughts, knowledge-graph actions and the
   previous report's executive summary. Recent runs keep full detail and older runs
   remain as compact summaries. Every agent prompt (root, child and finalize), the
   coverage evaluator and the report narrator receive this context; the run summary
   records `runNumber`, `priorRunCount` and `priorRunIds`, and a `context.loaded` event
   is emitted. Existing findings and knowledge-graph boards remain persistent as well.
7. **Ask the agent (run-grounded Q&A)** — operators can ask the live or finished run
   questions from the **Ask Agent** tab or from the run detail page. Answers are
   generated from that run's recorded outputs (agents, findings, agent steps, sandbox
   commands, MCP calls, coverage reviews, events, stored report and earlier runs on the
   target) with citations and suggested follow-ups, and can be focused on a specific
   target or agent. Q&A history is persisted per run.
8. **LLM cost & token accounting** — every provider response (including rejected JSON
   retries) records token counts and cost in the `llm_usage` table. For OpenCode Go/Zen,
   exact per-response cost comes from the provider API (`usage.opencode.list_cost`,
   `allowance`, billing source) and exact quota windows/remaining percentages plus model
   list rates are read from the provider's `/usage` and `/models` endpoints (30s quota
   cache). For other providers, tokens are shown with a clearly labelled estimated cost
   from built-in list rates (or tokens-only if the model has no matching rate). Totals
   appear in the Overview **LLM cost · USD vendor rates** KPI, per run, per agent and in
   the connection test; alongside token counts.
9. **Collapsible panels** — major panels in Overview, Runs/run detail, Ask Agent,
   Activity Log and Settings are collapsible (with state remembered in `localStorage`),
   including Report, Findings, Targets & agents, Agents & actions and Agent results.
10. **Resume failed/stopped runs in place** — a failed or stopped run (or a run with
   incomplete targets) can be resumed with `POST /api/runs/{id}/resume` or the **Resume
   run** button on the run page. The same run id is reopened: earlier agents, actions,
   events, findings and report stay in the trace, completed targets are skipped, failed
   targets run a new attempt with `attempt`/`resumeContext` (including the previous
   attempt's error, agent summaries and existing findings), and counters/coverage are
   carried forward cumulatively.
11. **Assign live tasks through Ask Agent** — the Ask Agent panel has an **Assign task**
   mode for giving the focused agent (or root) an instruction to execute between steps,
   not only asking status questions. Tasks are persisted in `run_tasks`, delivered into
   the agent's inbox on its next active turn (`operator.task` action/event and prompt
   `operatorTasks`), and appear in the same thread with queued/delivered status. If the
   task is sent to a failed/stopped run, assigning it optionally resumes the same run in
   place (`autoResume`) and delivers the queued task to the new attempt.

The sandbox image includes common tools (`curl`, `httpx`, `ffuf`, `nuclei`, `nmap`,
`sqlmap`, `gobuster`, `dirb`, `subfinder`, `dnsx`, `python3`, `jq`, `dig`, `nc`, `git`,
plus SecLists `common.txt`/`raft-small-words.txt`/`subdomains-top1million-5000.txt`
wordlists in `/usr/share/wordlists` and nuclei templates). Agents can also install
missing tools inside their own sandbox (root + apt/pip inside the container).

Operator triage statuses are `open`, `confirmed`, `fixed`, `accepted` and
`false_positive`. Re-runs spawn a fresh agent team; findings upsert by fingerprint,
preserve operator status and notes, and append triage history only when triage changes.
Triage changes are mirrored onto the stored attack-surface graph immediately.

Reports are generated automatically for completed, stopped and failed runs. When the
LLM cannot write the narrative, the run is marked failed and the saved report records
`meta.reportError` with the real error while keeping the factual tables. Reports can be
exported as `json`, `md` or `html` (`?download=1` forces a download).

## Per-finding vulnerability reports

Operators can generate a clear, evidence-grounded report for any single finding from the
**finding dossier** in the Console (click a finding row → Vulnerability report → **Generate
report** / **Regenerate report**) or directly through the API. The report drawer shows the
LLM-authored fields, the code-computed CVSS 3.1 score/severity/vector, provenance-labeled
screenshots and links to export **JSON**, **Markdown**, standalone **HTML** (screenshots
embedded as base64 data URIs) and **PDF** via headless Chromium.

- **Grounding**: the prompt contains the finding record, triage status history, public target
  config, linked run metadata, bounded relevant run actions (matched by host/path/endpoint
  keywords, with a latest-target-action fallback) and verified screenshot metadata only.
  The LLM writes the finding narrative (13 fields); it never supplies the numeric score or
  severity.
- **CVSS 3.1 computed in code**: the model must return a valid `CVSS:3.1/` base vector with
  exactly the eight base metrics (`AV,AC,PR,UI,S,C,I,A`, canonicalized in that order). The
  server computes the official base score with Roundup and assigns severity
  (`none` 0.0, `low` 0.1–3.9, `medium` 4.0–6.9, `high` 7.0–8.9, `critical` 9.0–10.0); any
  model-provided `cvssScore`/`severity` is ignored.
- **Retries**: up to 3 attempts — attempt 1 uses the full 13-field schema with
  `reporting.maxTokens`; attempts 2–3 use a compact 9-field schema capped at 4000 tokens and
  append a `CORRECTION:` note. Optional fields default honestly in compact mode; usage is
  recorded under `llm_usage.kind = "finding_report"`; events are
  `finding.report.completed` / `finding.report.failed`. A failed regeneration never
  overwrites the stored report and cleans up newly created screenshot files.
- **Screenshot reuse (ProofFrame MCP)**: existing `.png` paths referenced in the finding's
  `evidence` or in linked-run `mcp.call` arguments/result/outputText are checked through the
  real ProofFrame server's `inspect_provenance`. Only verified `native_screenshot`,
  `annotated_image` and `comparison_composite` artifacts are accepted; verified
  `imported_external_screenshot` artifacts are accepted only with explicit unverified-origin
  labeling and an honest limitations note. Rendered log illustrations, untracked files and
  integrity mismatches are rejected. Native evidence is listed before external imports.
  Verified PNGs are copied into `dataDir/finding-proofs/` (sidecars are not copied; the
  original provenance snapshot/path and verified SHA-256 are recorded and re-verified at
  serve/export time).
- **Fresh screenshot capture**: when `captureScreenshot` is true (default) the harness
  resolves the finding's location URL (stripping ` (endpoint=...)` annotations) or uses the
  validated `screenshotUrl`, starts an ephemeral headless Chromium with a free
  `--remote-debugging-port`, `--remote-allow-origins=http://localhost:<port>`, temp
  `--user-data-dir`, proxy/UA settings, navigates with a plain GET, then invokes ProofFrame's
  real `capture_browser_tab` (`full_page=true`) and verifies the result with
  `inspect_provenance`. The Chromium process group and temp profile are always cleaned up.
  Failures are recorded honestly as `unavailable`/`failed` with a reason and limitation note
  (reused verified screenshots are kept); images are never fabricated. Every report includes
  the honest plain-GET re-navigation limitation.
- **Storage/cleanup**: one report per finding in `finding_reports`; deleting a target or
  purging orphan targets removes its finding reports (`findingReports` cleanup count) without
  changing `/api/status` stats keys.

Configuration lives under `reporting:` (see `config.example.yaml`):

```yaml
reporting:
  proofframeServer: proofframe   # name in engine.extraMcpServers; blank disables ProofFrame
  chromiumPath: ""               # explicit Chromium executable; blank => env/PATH discovery
  browserProxy: ""               # e.g. http://127.0.0.1:8118 for screenshot navigation
  browserUserAgent: ""           # blank => REDTEAM_BROWSER_USER_AGENT / Chrome 131 UA
  captureTimeoutSeconds: 45.0    # 5..180
  maxTokens: 6000                # 1000..32000; compact retries cap at 4000
```

Chromium resolution order is explicit `reporting.chromiumPath` (invalid explicit path never
falls back), then `REDTEAM_CHROMIUM` / `CHROMIUM_PATH`, then `chromium`, `chromium-browser`,
`google-chrome` on `PATH` and `/usr/bin/chromium`. Proxy resolution is
`reporting.browserProxy`, `REDTEAM_BROWSER_PROXY`, `HTTPS_PROXY`, `HTTP_PROXY`; Chromium
bypasses the proxy for `localhost;127.0.0.1;::1;169.254.169.254`. Install ProofFrame MCP
locally/on the harness host and reference it in `engine.extraMcpServers.proofframe.command`.

## Technical guards & SoW model

The signed Statement of Work is applied automatically in the backend for every
configured target:

- no authorization flag, checkbox or reference is required — the signed SoW
  (`Signed SoW (auto-applied)`) is recorded on every target, action, graph node and
  report;
- runs never reject a target for authorization or scope reasons;
- no request budget or rate limit: the agents choose every MCP call, shell command and
  tool;
- configurable engine guards (`engine:` in `config.yaml`, editable in Settings):
  `maxStepsPerAgent` (default 40, 3–200), `maxAgentsPerTarget` (256, 1–1000),
  `maxParallelAgents` (8, 1–32 concurrent per target), `maxDepth` (3, 1–8),
  `coverageReview` (true), `maxCoverageRounds` (8, 0–20), `maxGapAgentsPerRound`
  (4, 1–8), `sandboxBackend` (`docker` | `instabox` | `local`), `instaboxMachine`,
  `instaboxAccount` and `instaboxScript`; sandbox command timeout 1–300 s,
  stdout cap 12 000 chars, stderr cap 6 000 chars;
- one active run at a time; operators can stop a run at the next safe step (active
  sandbox commands are killed and pending agent loops stop).

## Quick start

### One-command install (recommended)

```bash
git clone https://github.com/Godf-Cyb3r-1/redteam-harness-azure.git redteam-harness
cd redteam-harness
./install.sh
```

`install.sh` sets up the Python virtualenvs, the bundled MCP servers
(`mcps/proofframe-mcp`, `mcps/mitm-studio`, the vendored cyber-tool-enforcer and the
Playwright/Chrome DevTools MCP npm packages), the console build, a starter
`config.yaml` with the installed MCP paths, and detects Chromium and Docker. See
[install.sh](install.sh) for flags (`--skip-system`, `--skip-browser-mcps`,
`--skip-mitm`, `--skip-console`, `--skip-docker-image`).

Start the API + built console on port 8013 (FastAPI serves `console/dist`):

```bash
.venv/bin/python run.py serve -c config.yaml --host 127.0.0.1 --port 8013
# open http://127.0.0.1:8013/
```

For the optional MITM Studio proxy console + MCP companion, run:

```bash
./mcps/mitm-studio/start.sh
```

`./start.sh` remains the development/stack launcher: it starts the API on 8013 and
the Vite console dev server on 4291 (then `./stop.sh` stops both). If Docker is
available, build the full isolated agent sandbox image once:

```bash
docker build -t redteam-harness-sandbox:latest sandbox
```

If Docker is not available, set `engine.sandboxBackend: local` in `config.yaml`
(generated automatically by `install.sh` when Docker is missing); the local backend
runs agents in per-agent host workspaces and uses the bundled cyber-tool-enforcer MCP.

`config.yaml` defaults to **OpenCode Go** (`provider: opencode-go`, base URL
`https://opencode.ai/zen/go/v1`, model `deepseek-v4.1-flash`). No API key is stored
by the installer: open `http://127.0.0.1:8013/` (or `:4291/` for the dev console),
go to **Settings → LLM**, paste your API key into **API key (stored — blank keeps
current)**, click **Save LLM**, then **Test connection** (or curl
`POST /api/config/llm/test`, or set `REDTEAM_LLM_API_KEY`). The key is write-only and
stored only in `secrets/llm.key` with mode 600.

Targets support mixed kinds: web/API URLs (`http://`/`https://`), bare domains,
wildcard domains (`*.example.com`), single IPs, CIDR networks (`10.0.0.0/24`) and
IP ranges (`192.168.1.10-192.168.1.50`). In **Settings → Targets** you can add one
target (with optional auto-generated ID and auto-detected kind) or use **Add multiple /
ranges** to paste many mixed targets one per line; `POST /api/config/targets` also
accepts `{"targets": [...]}` for atomic batch creation with optional shared
`description`/`tags`.

### CLI

```bash
.venv/bin/python run.py validate-config -c config.yaml
.venv/bin/python run.py init-db -c config.yaml
.venv/bin/python run.py run -c config.yaml --goal "Recon" [--target lab]
.venv/bin/python run.py serve -c config.yaml --host 127.0.0.1 --port 8013
```

## Configuration

`config.yaml` is the live config; `config.example.yaml` is the documented template.
Key fields:

- `llm` — provider, base URL, model, write-only API key file and env fallback,
  timeout (5–600 s);
- `engine.extraMcpServers` — optional stdio MCP servers exposed to agents alongside
  `cybersecurity-tool-enforcer`, keyed by server name
  (`^[a-z0-9][a-z0-9_-]{0,39}$`): each entry has `command` (string, split like a shell
  command line), optional `env` (string-to-string map) and optional `timeoutSeconds`
  (5–600, default 60). Example:
  ```yaml
  engine:
    extraMcpServers:
      proofframe:
        command: /opt/redteam-harness/.venv/bin/python /opt/redteam-harness/mcps/proofframe-mcp/server.py
        timeoutSeconds: 120
      mitm-studio:
        command: /opt/redteam-harness/mcps/mitm-studio/venv/bin/mitmproxy-mcp
        env:
          MITM_STUDIO_URL: http://127.0.0.1:8082
      playwright:
        command: /opt/redteam-harness/mcps/npm/bin/playwright-mcp --headless --no-sandbox --isolated --executable-path /usr/bin/chromium
        timeoutSeconds: 180
      chrome-devtools:
        command: /opt/redteam-harness/mcps/npm/bin/chrome-devtools-mcp --headless --isolated --executablePath /usr/bin/chromium --chromeArg=--no-sandbox --chromeArg=--disable-dev-shm-usage --chromeArg=--disable-gpu --usageStatistics=false --performanceCrux=false
        timeoutSeconds: 180
  ```
  The legacy `engine.mitmStudioMcpCommand` / `engine.mitmStudioUrl` fields still work
  as a shortcut for a `mitm-studio` server when `extraMcpServers` has no `mitm-studio`
  entry. Settings → Engine has an editor for `extraMcpServers`.
- `targets` — targets (`id`, `kind`, `url`, optional `description`, `tags`), each
  covered by the auto-applied signed SoW;
- `reporting` — `proofframeServer`, `chromiumPath`, `browserProxy`, `browserUserAgent`,
  `captureTimeoutSeconds` (5–180) and `maxTokens` (1000–32000) for per-finding
  vulnerability reports, ProofFrame screenshot verification/capture and PDF export.

Supported LLM providers:

| Provider | Wire shape | Key | Notes |
| --- | --- | --- | --- |
| `opencode-go` (configured default) | `/chat/completions` | required | OpenCode Go at `https://opencode.ai/zen/go/v1`, model `deepseek-v4.1-flash`; add the API key in Settings |
| `ollama` | native `/api/chat` | not required | `think:false`, JSON-schema `format`; local keyless backend |
| `openai-compatible` | `/chat/completions` | required | vLLM, LM Studio, gateways |
| `openai` | `/chat/completions` | required | hosted OpenAI API |
| `anthropic` | `/v1/messages` | required | hosted Anthropic API |
| `codex` | `codex exec` CLI | not required | optional; requires the `codex` CLI on `PATH` |

Legacy `policy`, authorization, scope, redirect and timeout/User-Agent policy
fields are rejected by config validation. The API key is stored in
`secrets/llm.key` with mode `600`, is write-only from the UI/API, and is never
echoed back or logged (error text is redacted). `REDTEAM_LLM_API_KEY` is used as a
fallback when the file is absent. `Settings → Test connection` sends a small live
schema-constrained round trip using the saved configuration and reports provider,
model, base URL, duration, token usage and any error.

Environment overrides (optional):

- `REDTEAM_SANDBOX_IMAGE` — sandbox image (default `redteam-harness-sandbox:latest`);
- `REDTEAM_TOOL_ENFORCER_CONTAINER_BIN` — MCP binary inside the sandbox
  (default `cyber-tool-enforcer-mcp`);
- `REDTEAM_SANDBOX_PROXY` — optional HTTP proxy URL injected into Docker/local
  sandbox shell commands via `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (and lowercase
  variants). Useful for routing sandbox traffic through a VPN/proxy on the harness
  host; containers use `--network host`, so `127.0.0.1` reaches the host proxy.
- `REDTEAM_SANDBOX_NO_PROXY` — optional comma-separated `NO_PROXY` list used with
  `REDTEAM_SANDBOX_PROXY` (default excludes loopback, link-local metadata and private
  RFC1918 ranges).
- Recon HTTP fetches (`app/recon.py`, including target connectivity tests) honor the
  standard `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` and `NO_PROXY` environment
  variables, so setting them on the harness service routes target probes through a
  global VPN/proxy as well. LLM provider calls manage their proxy behavior separately.
- `REDTEAM_CHROMIUM` / `CHROMIUM_PATH` — optional Chromium executable for finding report
  screenshot capture and HTML→PDF export when `reporting.chromiumPath` is blank;
- `REDTEAM_BROWSER_PROXY` — optional proxy URL for ephemeral screenshot-navigation Chromium
  (falls back to `HTTPS_PROXY` / `HTTP_PROXY` when `reporting.browserProxy` is blank);
- `REDTEAM_BROWSER_USER_AGENT` — optional user agent override for screenshot capture
  (default is a Chrome 131 desktop UA).

Hand edits to `config.yaml` are hot-reloaded by the API.

## Architecture

```text
redteam-harness/
├── app/                 FastAPI backend, live multi-agent LLM runtime
│   ├── api.py           REST API + static console serving
│   ├── config.py        config models/validation, signed-SoW target config
│   ├── settings.py      config hot-reload and validated settings mutations
│   ├── llm.py           provider clients (openai/openai-compatible/anthropic/ollama/codex), test_connection, redaction
│   ├── mcp_client.py    stdio MCP client for the cybersecurity-tool-enforcer server (runs inside sandboxes)
│   ├── sandbox.py       per-agent Docker sandbox container + command execution
│   ├── engine.py        agent runtime: root orchestrator, recursive spawning, MCP/sandbox tools, finalize step
│   ├── kg.py            attack-surface knowledge graph
│   ├── db.py            SQLite schema/queries (agents, actions, findings, events, graph, reports, finding_reports)
│   ├── report.py        LLM narrative report generation, markdown/HTML rendering
│   ├── vuln_report.py   per-finding reports: CVSS 3.1, grounded LLM retries, ProofFrame screenshots, HTML/MD/PDF export
│   ├── recon.py         operator target-test fetch helpers + parsing constants
│   └── cli.py           validate-config / init-db / serve / run
├── sandbox/             Dockerfile + vendored cyber-tool-enforcer MCP source for the sandbox image
├── mcps/                bundled MCP source: proofframe-mcp/, mitm-studio/ (+ npm MCPs installed under mcps/npm)
├── install.sh           one-command installer: venvs, bundled MCPs, browser MCPs, console build, starter config
├── console/             React + Vite console (shares PatchPilot's design system)
│   └── src/redteam/     Runs (agents, MCP/sandbox timeline), ScopeGraph, ActivityLog, RedTeamSettings
├── tests/               pytest backend suite (119 tests) with a real local fake LLM + HTTP lab + MCP + Docker
├── config.yaml          live config
├── config.example.yaml  documented template
├── secrets/llm.key      write-only LLM key, mode 600 (gitignored)
├── data/redteam.db      SQLite database (gitignored, recreated on demand)
├── data/logs/           start/stop logs and PID file
├── start.sh / stop.sh   detached stack supervision
└── run.py               CLI entry point
```

The console intentionally reuses PatchPilot's design system (`standalone.css`,
`patchmanagement.css`, page CSS) and class vocabulary (`.patch-management`,
`.pm-*`, `.pm2-*`, `.ppx-*`, `.pp-*`), including the top-right Dark/Light toggle.
Theme preference is stored under `redteam-theme`; it defaults to the OS preference
and persists across reloads.

## API overview

All query parameters are camelCase. Reads return camelCase fields.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/healthz` | Liveness + service/phase metadata |
| GET | `/api/status` | Config summary, stats (incl. agent count), findings, active/latest run |
| GET/POST/DELETE | `/api/config/targets[...]` | List/add/remove targets (signed SoW auto-applied) |
| POST | `/api/config/targets/{id}/test` | Single reachability probe for the operator (not an agent tool) |
| GET | `/api/config` | Public config (secrets never returned) |
| PUT | `/api/config/llm` | Update LLM settings (key is write-only; `clearApiKey` removes the key file) |
| POST | `/api/config/llm/test` | Live schema-constrained LLM round trip using saved config |
| GET | `/api/llm/usage` | Global/run/target LLM token + cost totals, per-model breakdown, and vendor quota windows (`runId`, `targetId`, `refresh=true` forces vendor refresh) |
| GET | `/api/findings`, `/api/findings/{id}` | List/detail findings with history |
| PATCH | `/api/findings/{id}` | Triage status + operator note (syncs graph) |
| POST | `/api/findings/{id}/report` | Generate/regenerate the per-finding vulnerability report (`captureScreenshot` default true, optional validated `screenshotUrl`); returns stored report, screenshots, LLM metadata and export links. 400 invalid URL, 404 missing finding, 502 LLM failure |
| GET | `/api/findings/{id}/report?format=json\|md\|html\|pdf[&download=1]` | Stored vulnerability report export (JSON metadata, Markdown, standalone HTML with embedded verified screenshots, PDF via Chromium); 404 missing finding/report, 422 invalid format, 503 Chromium unavailable/failed |
| GET | `/api/findings/{id}/report/screenshots/{shotId}` | Serve a DB-registered managed screenshot after SHA-256/PNG verification; 404 on missing/tampered/non-PNG |
| POST | `/api/runs` | Start a run (`goal`, optional `targetIds`) |
| GET | `/api/runs`, `/api/runs/{id}` | List/detail runs (detail includes persisted agents) |
| POST | `/api/runs/{id}/stop` | Stop at the next safe step |
| POST | `/api/runs/{id}/resume` | Resume a failed/stopped run (or one with incomplete targets) in place on the same run id |
| GET | `/api/runs/{id}/trace` | Agents, actions and findings for the run |
| GET | `/api/runs/{id}/actions/{actionId}` | Exact action input/output |
| GET | `/api/runs/{id}/report?format=json\|md\|html[&download=1]` | Report |
| GET | `/api/runs/{id}/questions` | Persisted "Ask the agent" Q&A history for the run |
| POST | `/api/runs/{id}/ask` | Ask the run agent a question (`question`, optional `targetId`, `agentId`) — grounded answer with citations + follow-ups |
| GET | `/api/runs/{id}/tasks` | Persisted operator tasks assigned to agents in the run |
| POST | `/api/runs/{id}/tasks` | Assign a task (`task`, optional `targetId`, `agentId`, `autoResume`) — delivered on the agent's next active turn, or queued/resumed for failed/stopped runs |
| GET | `/api/events` | Filterable activity log (`runId`, `targetId`, `type`, `failedOnly`) |
| GET | `/api/graph/targets`, `/api/graph/stats`, `/api/graph/target/{id}?board=...` | Knowledge graph directory and boards (`attack-surface`, `findings`, `knowledge`, custom) |

Run detail/trace agents include `parentId`, `depth`, `spawnOrder`, `role`,
`objective`, `status`, `steps`, `requests` (tool calls), `findings`, `children`,
`tokenUsage`, `summary` and `error`. Actions include `agentId` and cover
`llm.ready`, `agent.step`, `agent.spawn`, `mcp.call`, `sandbox.exec` and
`finding.record`; events include `mcp.tool`, `mcp.failed`, `sandbox.started`,
`sandbox.exec` and `sandbox.failed`.

## Tests

```bash
# Backend
.venv/bin/python -m pytest -q          # 119 tests collected

# Console
cd console
npm run typecheck
npm test      # 7 passed
npm run build
```

The backend tests run against a real local HTTP lab server, a real local fake LLM
server implementing both the OpenAI-compatible and native Ollama wire shapes, the
real cybersecurity-tool-enforcer MCP server and real Docker sandbox containers; no
application modules are mocked. They cover root and nested agent spawning, the depth
guard, MCP tool calls inside the container, real sandbox commands reaching the lab,
finding duplicate suppression, triage preservation, stop during a running sandbox
command, MCP failure, missing sandbox image, invalid agent output, the finalize step,
report failure handling, per-finding vulnerability reports (CVSS 3.1, full→compact
retries, HTML/Markdown escaping, screenshot verification/cleanup) and — when Pillow,
the real ProofFrame MCP server and Chromium are present on the host — real
ProofFrame provenance reuse, fresh headless Chromium `capture_browser_tab` capture
and Chromium PDF export.

## Notes and limits

- The root orchestrator spawns its children on its first turn only; children may
  recursively spawn sub-agents subject to the depth/agent guards. Agents execute
  sequentially.
- Findings, knowledge graphs and run history persist across reruns of a target;
  deleting a target removes that target's runs, findings, events, questions and graph
  data as described in the data-lifecycle notes.
- The harness has no built-in HTTP/DNS/scanner tools; the evidence is limited to what
  the agents chose via the MCP and executed in their Docker sandboxes.
- Sandbox containers use host networking so targets on `127.0.0.1` are reachable;
  filesystem and processes remain isolated from the host. Containers are removed when
  the target finishes.
- The graph stores recorded facts (target, host, findings, agent-recorded entities and
  relations); raw command output and cookie values are not stored in the graph.
- The built console is served by the API at `:8013/`; the dev console runs at
  `:4291/` via Vite. Rebuild with `npm run build` after frontend changes.

See [PHASES.md](PHASES.md) for the roadmap and what is intentionally not built yet.
