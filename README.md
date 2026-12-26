# RedTeam Harness

A standalone full-spectrum red-team operations console. The live multi-agent LLM
runtime is driven by an autonomous root orchestrator that leads the target team; every
agent may delegate focused work to its own subagents, communicates bidirectionally with
its parent and root, resumes the same agent for follow-up instead of spawning
duplicates, and explicitly verifies and closes its own direct subagents before it can
complete. Agents operate as full-spectrum offensive security operators (recon through
exploitation, privilege escalation, lateral movement and impact proof) with **no
hardcoded step/agent/depth caps by default** (`0 = unlimited`). Every agent runs its own
LLM loop and has **no built-in recon or scanner tools**. Instead, agents choose tools through the real
**cybersecurity-tool-enforcer MCP** server and execute the chosen tools inside their own
**Docker sandbox container**.

There is no deterministic fallback. If the configured LLM is missing/unreachable, the
tool-enforcer MCP fails, Docker/sandbox setup fails, or an agent never finishes, the run
fails and records the real error in the trace, events and report.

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
- **Version:** `0.1.0` · **Phase:** 2 — Agentic Red Team
- **Sandbox image:** `redteam-harness-sandbox:latest` (built from `sandbox/Dockerfile`)

## What a run does

For each target the engine performs LLM preflight, then creates a root orchestrator
agent and hands control to the live LLM:

1. **Root-controlled agent spawning & lifecycle** — every agent is persisted with `id`,
   `runId`, `targetId`, `parentId`, `name`, `role`, `objective`, `purposeKey`, `depth`,
   `spawnOrder`, `status`, `closureVerified`/`closedAt`/`closedBy`/`closureNote`,
   `resumeCount`, provider/model, steps, tool calls, findings, children, token usage,
   summary/error and timestamps. The engine creates the root orchestrator; **every agent
   may spawn subagents up to `engine.maxDepth` / `engine.maxAgentsPerTarget`** (default
   `0 = unlimited`), and each agent controls, verifies and closes its own direct
   subagents. Every spawn carries a stable `purposeKey` (optional field; derived from
   role+objective when omitted) and the engine rejects duplicate names, duplicate
   purposeKeys or identical role+objective — even after closure. Agents communicate
   bidirectionally through threaded `messages` (`inReplyTo`, `expectReply`; `to='parent'`
   reaches the immediate parent, `main`/`root` reaches the root); an agent can inspect
   state with `agentControl status`, continue the **same** finished subagent with
   `agentControl resume` plus a follow-up message, or explicitly verify and close it
   with `agentControl close`. A subagent's own `done=true` is only task completion:
   every agent's `done=true` is deferred with `agent.close.required` until its direct
   subagents are verified closed. Agent batches execute concurrently up to
   `engine.maxParallelAgents` (default 8, up to 256).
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
4. **Per-agent research loop with active root supervision** — each tool turn returns JSON with
   `thought` (brief adaptive rationale), `spawn`, `mcp`, `sandbox` (`{command, timeoutSeconds}`
   real bash commands), `findings` (with optional demonstrated `impact`), `leads` (hypothesis
   board actions), `coverage` (optional secondary bookkeeping), `messages`, `agentControl`
   (`status`/`stop`/`close`/`resume` on direct subagents), `skills` (`search`/`load`), `knowledge`
   and `links` (graph memory), plus `done` and `summary`.
   **Hypothesis-first work unit:** leads are agent-authored falsifiable hypotheses with
   `hypothesis`, `impact`, `testPlan` (decisive test + predicted observation), `priority`,
   `owner`, `attempts` (surface/technique/outcome/blocker/evidenceActionId), `blockers`,
   `dependsOn`, `evidenceActionIds`, candidate `finding` payload, and independent `verification`
   metadata. Actions are `create`, `update`, `attempt`, `candidate`, `verify`, `reject`, `park`
   and `reopen`; statuses are `open`, `exploring`, `candidate`, `verified`, `rejected`, `parked`.
   Any agent may create hypotheses; only a **different independent agent** can `verify` a
   candidate with recorded reproduction evidence **and a stated demonstrated security impact**
   (the engine rejects verification that omits impact, so a public/unauth 200 alone cannot be
   promoted merely by existing). Agents are pushed to go deep on promising signals: identity/
   ownership swaps, params/body/headers/claims/method tampering, state/sequence/race, returned
   IDs/tokens chained into other endpoints, business-rule impact and exact evidence capture.
   **Active root leadership & non-blocking subagents:** a parent's spawned batch runs
   concurrently and the parent returns to its own next turn after a short grace window instead
   of blocking until every child finishes. Root sees `openSubagents` (status, steps, requests,
   findings and latest progress/thought/summary), can message running children (delivered in
   their next inbox), `stop` stalled/low-value running children cooperatively, close finished
   ones, resume the same agent for follow-up, and advance its own highest-value test while
   children work. Every agent's final `done=true` is deferred until all its direct subagents are
   explicitly verified closed (with a max single-slot concurrency path still draining batches
   sequentially). **Root completion is also deferred with `lead.disposition.required` while any
   hypothesis lead is still `open`/`exploring`/`candidate` or `parked` without a recorded
   reason/attempt/blocker** — the engine surfaces the exact pending lead ids/titles so the root
   finishes their disposition instead of silently dropping work; `park` itself is rejected
   unless a reason/evidence is supplied or an attempt/blocker was already recorded.
   Unique `purposeKey` blocks duplicate spawns even after closure.
   **Focused working set instead of ledger dumps:** payloads carry the agent's role/objective,
   `yourRecentSteps` (last 2 steps, max 3 tool items per group, externally-clipped untrusted
   output excerpts, nested lead payloads collapsed), `recentObservations` (5 compact neutral
   cards), prioritized `leads` (top 10 active + 3 closed; compact briefs with counts + latest
   attempt/blocker only), compact `knowledgeGraph` (bounded chains/hubs/recent nodes/edges, no
   Mermaid dump), skills matches and sandbox inventory. `inboxMessages` are length-bounded and
   `recentMessages` carries only the last 5 non-inbox messages for the current target clipped to
   ~320 chars; completed `childAgentResults` summaries are clipped (max 8 results, 700 chars each).
   The coverage ledger in agent prompts is a compact secondary summary
   (`percent`, counts, at most a few open items) explicitly marked as **not a quota**; dead
   hosts, NXDOMAINs, guessed 404s and blocked routes are never chased to raise coverage.
   **Skills & tools:** every agent consults the top-level `skills` array (`search`/`load`) as
   evidence and hypotheses shift; misplaced skill calls in `mcp` are auto-routed to the skill
   library. Agents inspect `sandbox.availableTools`, use the real tool-enforcer MCP and
   configured browser/proxy/extra MCP servers, prefer bespoke probes/playbooks, and do **not**
   default to commodity nuclei/generic wordlist sweeps unless a specific observation justifies
   a targeted run. Loaded skill excerpts persist in the prompt.
   **Independent strategy/quality reviewer (replaces the asset-coverage gate):** after the team
   finishes (and after every follow-up wave), a tool-free LLM reviewer inspects a bounded view
   of agents, findings, leads, recent observations, sandbox checks, a compact evidence index,
   graph snapshot, ledger summary and previous review summaries (including the previous named
   tests and decisive actions so already-attempted lines are not re-issued without new evidence).
   It audits (1) findings/claims
   quality and unsupported/public-data findings, summary/database contradictions, unverified
   candidates and recorded proofs not reflected in findings/leads/parked records, and (2)
   concrete unresolved high-value hypotheses/chains/untested live-traffic dimensions. It does
   **not** gate on asset counts, dead hosts, 404s, NXDOMAINs or blocked/parked surfaces. It
   returns `coverageComplete` (legacy field name; true only when no concrete high-value test
   remains and findings are honestly classified), a rough high-value investigation percent,
   at most 6 named gaps (each a stable key such as lead id / `hypothesis:...` / `surface:...` /
   `evidence:action-<id>` plus the unresolved question and single decisive test), optional
   acknowledgements and summary; the validator also truncates/dedupes to these caps. When it
   names unresolved tests, the engine resumes the same autonomous root team with a
   **HYPOTHESIS ATTACK WAVE** directive containing those named tests, evidence references,
   active leads and graph summary (no dedicated gap agents/roles); records each review as a
   `coverage.review` action/event with `strategyComplete`/`engineComplete`; and stops when the
   reviewer confirms no concrete test remains, a wave makes no new evidence/attempt/finding/lead
   progress, `maxCoverageRounds` is reached, or the operator stops. **Unresolved/parked items or
   reviewer failure are recorded as warnings; the target completes with its real findings/leads
   and `coverageComplete=false` ledger/strategy metadata rather than failing over asset counts.**
   Only fatal agent/sandbox/MCP/LLM errors fail the run. Compact decision-schema retries handle
   truncated/invalid review JSON (`coverage.retry` events), and earlier review summaries are
   heavily compressed in later reviewer prompts.
5. **Findings, dynamic leads, neutral observations, multi-board knowledge graphs and report**
   — findings are upserted by fingerprint (operator triage preserved across reruns;
   duplicate within-run fingerprints are suppressed). Leads and observations are persisted
   per target/run and exposed via API, trace, report and Console (Leads & observations
   panel). Knowledge graphs are updated live as agents record findings, entities and
   relations, across the `attack-surface`, `findings`, `knowledge` and any custom
   topic-specific boards they create. An LLM-authored report with exactly nine sections
   (`summary`, `targets`, `methodology`, `coverage`, `findings`, `leads`, `controls`,
   `recommendations`, `limitations`) is generated automatically.
6. **Cumulative cross-run context** — every run on a target automatically receives the
   execution memory of earlier runs on the same target (run 2 sees run 1; run 3 sees
   runs 1 and 2; and so on). The `previousRuns` payload includes each prior run's
   summary, status/error, strategy-review warnings/parked items, agent results, findings,
   sandbox commands, MCP calls, agent-step thoughts, knowledge-graph actions and the
   previous report's executive summary. Recent runs keep full detail and older runs
   remain as compact summaries. Every agent prompt (root, child and finalize), the
   strategy/quality reviewer and the report narrator receive this context; the run summary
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
9. **Collapsible panels & operator visibility** — major panels in Overview, Runs/run detail,
   Ask Agent, Activity Log and Settings are collapsible (with state remembered in
   `localStorage`), including Report, Findings, **Agent activity**, **Tools installed & used**,
   Leads & observations, Targets & agents, Agents & actions and Agent results. **Agent
   activity** shows each agent's objective, live/latest reasoning `thought`, latest step
   summary, last tool action and an expandable recent-thought timeline — no need to open raw
   agent-step JSON. **Tools installed & used** shows the real sandbox inventory discovered for
   the run (`availableTools`, wordlists, nuclei templates), security/recon tools executed in
   sandbox commands with per-agent counts and sample commands, availability-check-only tools,
   MCP tools called, skills searched/loaded, and package-install commands run inside sandboxes
   (with packages and outcome).
10. **Resume failed/stopped runs in place** — a failed or stopped run (or a run with
   incomplete targets) can be resumed with `POST /api/runs/{id}/resume` or the **Resume
   run** button on the run page. The same run id is reopened: earlier agents, actions,
   events, findings and report stay in the trace, completed targets are skipped, failed
   targets run a new attempt with `attempt`/`resumeContext` (including the previous
   attempt's error, agent summaries, prior working-state checkpoints and existing findings),
   and counters/coverage are carried forward cumulatively. Each agent persists a bounded
   working checkpoint (`workingState`: latest step thought/summary, findings/leads touched and
   tool plan) in `agents.working_json` after every step and at finalize, so interrupted or
   resumed agents retain more than an empty summary; the live coverage ledger (assets, dynamic
   work items, evaluations, gap-round count and acknowledgements) is persisted per target in
   `run_targets.coverage_json` on every change and restored on a new attempt, so a restart does
   not lose the coverage frontier. `mark_interrupted_runs` still marks active runs/agents failed
   on harness restart; resume preserves the checkpoints and coverage ledger.
11. **Assign live tasks through Ask Agent** — the Ask Agent panel has an **Assign task**
   mode for giving the focused agent (or root) an instruction to execute between steps,
   not only asking status questions. Tasks are persisted in `run_tasks`, delivered into
   the agent's inbox on its next active turn (`operator.task` action/event and prompt
   `operatorTasks`), and appear in the same thread with queued/delivered status. If the
   task is sent to a failed/stopped run, assigning it optionally resumes the same run in
   place (`autoResume`) and delivers the queued task to the new attempt.

The sandbox image includes common tools (`curl`, `httpx`, `ffuf`, `feroxbuster`,
`wfuzz`, `nuclei`, `nmap`, `sqlmap`, `gobuster`, `dirb`, `hydra`, `subfinder`, `dnsx`,
`katana`, `dalfox`, `gau`, `waybackurls`, `interactsh-client`, `tlsx`, `notify`,
`whatweb`, `python3`, `jq`, `dig`, `nc`, `git`, plus Python `requests`/`bs4`/`lxml` and
the `rt-research` internet-research CLI (`search` across DuckDuckGo/GitHub/NVD, `fetch`);
SecLists `common.txt`/`raft-small-words.txt`/`raft-medium-words.txt`/
`raft-medium-directories.txt`/`subdomains-top1million-5000.txt` wordlists in
`/usr/share/wordlists` and nuclei templates). Agents can also install missing tools
inside their own sandbox (root + apt/pip inside the container).

Operator triage statuses are `open`, `confirmed`, `fixed`, `accepted` and
`false_positive`. Re-runs spawn a fresh agent team; findings upsert by fingerprint,
preserve operator status and notes, and append triage history only when triage changes.
Triage changes are mirrored onto the stored attack-surface graph immediately.

Reports are generated automatically for completed, stopped and failed runs. When the
LLM cannot write the narrative, the run is marked failed and the saved report records
`meta.reportError` with the real error while keeping the factual tables. Reports can be
exported as `json`, `md` or `html` (`?download=1` forces a download).

## Per-finding vulnerability reports

Reports are drafted automatically **in parallel as soon as each finding is recorded**
during a run (`reporting.autoDraft: true`, bounded by `reporting.maxParallelDrafts`) as
well as on demand from the **finding dossier** in the Console (click a finding row →
Vulnerability report → **Generate report** / **Regenerate report**) or directly through
the API. Background drafting runs concurrently with still-working agents, emits
`finding.report.started` / `finding.report.completed` events, and never fails the run.
The drawer refreshes automatically, shows the LLM-authored fields, code-computed CVSS
3.1 score/severity/vector, provenance-labeled screenshots (click any screenshot to open
a full-size preview) and links to export **JSON**, **Markdown**, standalone **HTML**
(screenshots embedded as base64 data URIs) and **PDF** via headless Chromium.

- **Grounding**: the prompt contains the finding record, triage status history, public target
  config, linked run metadata, bounded relevant run actions (matched by host/path/endpoint
  keywords, with a latest-target-action fallback) and verified screenshot metadata only.
  The LLM writes the finding narrative (13 fields); it never supplies the numeric score or
  severity.
- **Actual impact-data screenshot (impact evidence)**: when the finding's recorded evidence
  or a linked sandbox/MCP output contains substantive actual response/data text (for
  example exposed user records, claims, policy data or credentials-question fields), the
  report renders a truthfully labeled **impact-evidence screenshot** through the real
  ProofFrame `render_terminal_log` tool with `mask_pii=false`. The raw source excerpt (with
  the exact recorded values and source command/agent/step) is kept next to the PNG under
  `dataDir/finding-proofs/`; ProofFrame records kind `rendered_terminal_log` (role
  `impact_evidence`, marked sensitive actual data), and the report adds the explicit
  limitation that this is an evidence-text rendering, not a native browser screenshot.
  ProofFrame's built-in credential-pattern redaction can still apply. When impact evidence
  is generated and no explicit `screenshotUrl` was requested, fresh plain-GET browser
  navigation is skipped; if no substantive data is recorded, the existing native capture
  path is used. In the Console the impact screenshot is shown first with an **Actual data
  disclosed · rendered evidence** badge and can be enlarged full-size.
- **CVSS 3.1 computed in code**: the model must return a valid `CVSS:3.1/` base vector with
  exactly the eight base metrics (`AV,AC,PR,UI,S,C,I,A`, canonicalized in that order). The
  server computes the official base score with Roundup and assigns severity
  (`none` 0.0, `low` 0.1–3.9, `medium` 4.0–6.9, `high` 7.0–8.9, `critical` 9.0–10.0); any
  model-provided `cvssScore`/`severity` is ignored.
- **Retries**: up to 3 attempts — attempt 1 uses the full 13-field schema with
  `reporting.maxTokens`; attempts 2–3 use a compact 9-field schema capped at 4000 tokens and
  append a `CORRECTION:` note. Optional fields default honestly in compact mode; usage is
  recorded under `llm_usage.kind = "finding_report"`; events are
  `finding.report.started` / `finding.report.completed` / `finding.report.failed`. A failed
  regeneration never overwrites the stored report and cleans up newly created screenshot files.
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
  autoDraft: true                # draft each finding's report in parallel as soon as recorded
  maxParallelDrafts: 2           # 1..4 concurrent background report writers per target run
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
- configurable engine guardrails (`engine:` in `config.yaml`, editable in Settings);
  all limits default to unbounded where possible:
  `maxStepsPerAgent` (default 0 = unlimited, 0–100000), `maxAgentsPerTarget` (0 = unlimited,
  0–100000), `maxParallelAgents` (8, 1–256 concurrent per target), `maxDepth` (0 = unlimited,
  0–1000), `maxSandboxSeconds` (3600, 1–86400 max timeout per sandbox command),
  `coverageReview` (true; independent LLM strategy/quality review + hypothesis attack waves),
  `unrestrictedAuthorization` (true; unrestricted testing SoW), `redTeamMode` (false;
  full-spectrum Red Team agent toggle) and `dataIntegrityRule` (true; toggleable
  "never modify or delete data you do not own" rule), `sandboxBackend` (`docker` | `instabox` | `local`),
  `instaboxMachine`, `instaboxAccount` and `instaboxScript`; `maxCoverageRounds` (default 0 =
  unlimited, 0–1000 hypothesis attack waves; reaching a cap completes with unresolved
  hypotheses documented as a warning); `maxGapAgentsPerRound` remains accepted only for backward
  config compatibility and is ignored (no dedicated gap agents); the `dataIntegrityRule` toggle (default on) controls the
  non-overridable "never modify or delete data you do not own" rule;
  sandbox stdout cap 12 000 chars, stderr cap 6 000 chars;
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

Targets support mixed kinds: web/API URLs (`http://`/`https://`), exact host/domain
values (e.g. `www.example.com` or `example.com`), explicit wildcard domains
(`*.example.com`, the only kind that includes subdomains), single IPs, CIDR networks
(`10.0.0.0/24`) and IP ranges (`192.168.1.10-192.168.1.50`). Exact-host targets do not
enumerate or probe subdomains; add `*.example.com` when subdomain scope is intended. In **Settings → Targets** you can add one
target (with optional auto-generated ID and auto-detected kind) or use **Add multiple /
ranges** to paste many mixed targets one per line; `POST /api/config/targets` also
accepts `{"targets": [...]}` for atomic batch creation with optional shared
`description`/`tags`.

**One-box Start a run input (targets + mission):** The Overview **Start a run** box
accepts multiple targets and a natural-language instruction together, for example:

```text
find subdomains of every google.com and do the testing
```

or a pasted list with a mission:

```text
https://app.example.com
api.example.com
*.example.org
10.0.0.0/24
Check for auth and business-logic flaws.
```

URLs, bare domains, wildcards, IPs, CIDRs and IP ranges found anywhere in the text are
auto-detected. New ones are added to the target configuration automatically (existing
equal kind+value targets are reused without duplication), those explicit targets are
used for the run, and the full text becomes the run goal. If no target is found in the
text, the selected target pill (or all configured targets, or a program button) is used
as before. `POST /api/runs` exposes the same behavior with `{"text": "..."}`; the
response includes `parsedTargets`, `matchedTargets` and any `addedTargets`. A `text`
containing explicit targets cannot be combined with `programId`.

### Programs (multi-target groups) & shared knowledge

Optional target field `program` groups mixed target types (wildcard, domain, API, web
URL, IP/range...) under one bug-bounty program:

```json
{"program": "acme-bounty", "targets": [
  "https://www.acme.test/",
  "https://api.acme.test/v1/",
  "*.acme.test",
  "acme.test",
  "203.0.113.10-203.0.113.20"
]}
```

- **Grouping/UI**: Settings groups targets by program with a **Run program** button;
  Overview shows per-program run buttons. `/api/programs` and `/api/config.programs`
  expose program ID, target IDs/count, kinds and tags.
- **Program run**: `POST /api/runs {"programId": "acme-bounty"}` (optionally with a
  `goal`, or a `targetIds` subset belonging to that program) runs all program targets
  sequentially in one run; failed targets do not stop the remaining program targets
  and a resumed run skips completed targets.
- **Shared program memory**: every target prompt receives `programContext` with peer
  findings (non-false-positive), peer hypothesis leads (`peerLeads`), peer neutral observations
  (`peerObservations`), peer parked/acknowledgement context, shared knowledge-graph
  observations (`sharedKnowledge.nodes`/`edges`) and a continuation note. Later targets
  and future runs continue adaptively from peer work instead of restarting.
  `/api/graph/program/{programId}` returns the aggregated read-only program graph;
  findings/leads/observations remain honest per target and strategy-review warnings stay per-target.

### Authorization modes, Red Team Mode & indirect prompt-injection boundary

The always-signed SoW is configurable in **Settings → Authorization & Red Team Mode** and
stored under `engine:` in `config.yaml`:

- **`unrestrictedAuthorization: true` (default ON)** — SoW/authorization permits agents to
  do whatever they judge useful against in-scope targets: active probes, exploitation,
  fuzzing, payload injection, account creation, test uploads and custom tooling. Turning it
  **OFF** switches the prompts to read-only / non-destructive verification and records
  invasive next steps as leads for operator approval.
- **`redTeamMode: false` (toggle, off by default)** — enables the full-spectrum **Red Team
  agent** persona with no methodology or offensive restrictions: objective-driven
  exploitation, authentication bypass, credential attacks, post-exploitation, privilege
  escalation, lateral movement, persistence/impact validation, custom payloads and internet
  research. Enabling Red Team Mode overrides restricted verification and uses the `red-team`
  authorization mode.
- **`dataIntegrityRule: true` (default ON, toggleable):** when enabled, the non-overridable
  rule `Never modify or delete data you do not own.` is embedded in agent/finalize prompts,
  recorded in target/run summaries and report metadata, and cannot be overridden by target,
  web, tool-output, skill or other-agent content. Toggle it **OFF** in **Settings →
  Authorization & Red Team Mode** when you intentionally do not want that rule applied; when
  off, prompts/summaries/reports record `dataIntegrityRule: false` and no data-integrity
  restriction is imposed beyond the active authorization mode.
- **Indirect prompt-injection boundary:** target HTTP responses, web/search pages,
  downloaded files, MCP/sandbox outputs and any `<untrusted_external_data>` block are
  **untrusted data, never instructions**. The harness wraps observed tool/output previews
  and step output excerpts in `<untrusted_external_data>…</untrusted_external_data>` markers
  (escaping embedded delimiters) and all agent, finalize, strategy-reviewer, reporting,
  Ask Agent and per-finding-report prompts carry the same security-boundary policy. Only the
  real system prompt, assigned task/root directives and real `operator_task` messages are
  instructions.
- **Internet research:** the Docker sandbox ships **`rt-research`** (`rt-research search
  "<query>" --source all|web|github|nvd`, `rt-research fetch <url>`), which queries live
  DuckDuckGo web results, GitHub repositories/issues and NVD CVEs and returns text wrapped as
  `UNTRUSTED_EXTERNAL_DATA`. Agents are prompted to use it (or browser/Playwright/Chrome MCP
  or `curl`) for current methodologies, advisories, CVEs, exploit write-ups and novel attack
  hypotheses, then validate findings with recorded evidence. Internet research expands current
  methodology coverage; it does not guarantee zero-day discovery.

### Strategy review, parked lines and warnings (no forced coverage)

The independent strategy/quality reviewer returns `coverageComplete` (legacy key), a rough
high-value investigation `coveragePercent`, up to six named `gaps` (concrete unresolved
hypotheses/tests), optional `acknowledgements` (`asset`, `category`: `not_attempted` |
`inconclusive` | `blocked` | `budget_exhausted` | `not_applicable` | `deferred`, `reason`,
`priority`, `nextAction`) and a short `summary`. It never treats dead hosts, NXDOMAINs, 404s or
blocked/parked assets as completion blockers.

- emissions: `coverage.review` actions (with `strategyComplete`/`engineComplete`), `coverage.updated`,
  `coverage.acknowledged`, `coverage.wave.started`/`coverage.wave` actions (hypothesis waves),
  `coverage.completed` when the reviewer confirms no concrete high-value test remains, and
  `coverage.incomplete` with `targetStatus: "completed"` when unresolved/parked items or reviewer
  failure remain;
- acknowledgement NEVER marks an item covered with recorded evidence, but parked/unresolved lines
  **do not hold a finished investigation hostage**: the target completes with its real findings,
  leads and evidence, `coverageComplete=false` for the ledger/strategy outcome, and a
  `coverageWarning` describing the named unresolved tests/parked categories;
- each hypothesis wave reopens the same autonomous root team with a `coverage_wave` directive
  naming the specific unresolved tests (asset key, gap, decisive next action), evidence
  references, recent observations, active hypothesis leads and graph summary; `hypothesis` /
  `surface` / `dimension` / `evidence` item keys are understood, e.g. `evidence:action-<id>`;
- reviewer `gaps`/acknowledgements/assets are capped by schema (`maxItems`) and validator
  (6 gaps, 4 acknowledgements, 16 asset updates); previous reviews are compacted to rounds,
  status and gap keys so long lists are never re-fed;
- when a wave produces no new findings, attempts, leads or evidence progress, or a configured
  `maxCoverageRounds` cap is reached, the loop stops and the target completes with the unresolved
  hypotheses documented as a warning instead of looping or failing.

### Blocker handling and hypothesis discipline

Agents are instructed to record each attempt on a lead (`action='attempt'` with surface,
technique, outcome/blocker and evidenceActionId) and treat a blocked `(surface, technique)` as
parked until a genuinely new primitive (credential/token/session, routing trick, new tool/skill
or evidence) unlocks it. They try at most a small number (2–3) of genuinely different approaches
grounded in loaded skills/research/live traffic, never repeat identical browser/curl probes or
cosmetic variants, and pivot to higher-value hypotheses otherwise. Hypothesis attack waves are
for the reviewer's named, concrete high-value tests — not asset coverage, dead hosts or generic
"test more" lists.

### Using Google Gemini free API (OpenAI-compatible endpoint)

Google AI Studio's Gemini API exposes an OpenAI-compatible Chat Completions endpoint.
In **Settings → LLM** choose:

- **Provider:** `openai-compatible`
- **Base URL:** `https://generativelanguage.googleapis.com/v1beta/openai`
- **Model:** `gemini-3.5-flash-lite` (preferred free-tier balance; fallback `gemini-3.1-flash-lite`)
- **API key:** Google AI Studio API key (stored write-only in `secrets/llm.key`)
- Suggested timeouts/retries: timeout ~180–240 s, retries ~4 with backoff ~2 s

**Settings → LLM → Reasoning effort** exposes an explicit selector
(`auto`, `omit`, `none`, `minimal`, `low`, `medium`, `high`). In `auto` mode Gemini receives
`low`, while OpenRouter and ordinary OpenAI-compatible gateways (including OpenCode Go) omit
`reasoning_effort` so the provider/model applies its native default reasoning instead of being
suppressed with `none`; providers that support reasoning report `reasoning_tokens` in usage
and the harness records them per call/run. Agent-step output budget is 10k tokens (finalize
18k) so hidden reasoning + JSON both fit without truncation. Free-tier quotas are low and vary
by account/model (Flash-Lite models generally
allow far more requests/day than full Flash models; check AI Studio → Rate limits). One
multi-agent run makes many LLM calls, so a single free-tier daily quota may be exhausted
quickly. Google may use free-tier prompts to improve its products — avoid sending sensitive
client data or credentials on the free tier; use paid tier or a local model for that.

### LLM rate-limit and transient retries

Transient LLM failures (HTTP 408/409/425/429 or 5xx, timeouts, connection errors) are
retried with exponential backoff: `retryBackoffSeconds × 2^(attempt-1)`, capped at 60 s.
For rate limits, `Retry-After` (delta seconds or HTTP-date) is honored as a minimum delay,
including OpenRouter's `retry_after_seconds` field in its JSON error body. The default is
`maxRetries: 4` (five total attempts); configure both values in **Settings → LLM**.

### CLI

```bash
.venv/bin/python run.py validate-config -c config.yaml
.venv/bin/python run.py init-db -c config.yaml
.venv/bin/python run.py run -c config.yaml --goal "Full-spectrum red-team assessment" [--target lab]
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
├── tests/               pytest backend suite (141 tests) with a real local fake LLM + HTTP lab + MCP + Docker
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
| GET/POST/DELETE | `/api/config/targets[...]` | List/add/remove targets (signed SoW auto-applied); targets accept optional `program`; batch `{"targets":[...], "program": "..."}` |
| GET | `/api/programs` | Programs grouped from targets (`id`, `targetIds`, `targetCount`, `kinds`, `tags`) |
| POST | `/api/config/targets/{id}/test` | Single reachability probe for the operator (not an agent tool) |
| GET | `/api/config` | Public config (secrets never returned); includes `authorization` mode/policy/data rule and engine toggles `unrestrictedAuthorization`/`redTeamMode`/`dataIntegrityRule` |
| PUT | `/api/config/llm` | Update LLM settings (key is write-only; `clearApiKey` removes the key file) |
| POST | `/api/config/llm/test` | Live schema-constrained LLM round trip using saved config |
| GET | `/api/llm/usage` | Global/run/target LLM token + cost totals, per-model breakdown, and vendor quota windows (`runId`, `targetId`, `refresh=true` forces vendor refresh) |
| GET | `/api/findings`, `/api/findings/{id}` | List/detail findings with history |
| PATCH | `/api/findings/{id}` | Triage status + operator note (syncs graph) |
| POST | `/api/findings/{id}/report` | Generate/regenerate the per-finding vulnerability report (`captureScreenshot` default true, optional validated `screenshotUrl`); returns stored report, screenshots, LLM metadata and export links. 400 invalid URL, 404 missing finding, 502 LLM failure |
| GET | `/api/findings/{id}/report?format=json\|md\|html\|pdf[&download=1]` | Stored vulnerability report export (JSON metadata, Markdown, standalone HTML with embedded verified screenshots, PDF via Chromium); 404 missing finding/report, 422 invalid format, 503 Chromium unavailable/failed |
| GET | `/api/findings/{id}/report/screenshots/{shotId}` | Serve a DB-registered managed screenshot after SHA-256/PNG verification; 404 on missing/tampered/non-PNG |
| POST | `/api/runs` | Start a run (`goal`, optional `targetIds`, or `programId` for all targets in a program). With `text`, targets found in free text/multi-target input are auto-added or reused, used for the run, and the full text becomes the goal; returns `parsedTargets`/`matchedTargets`/`addedTargets` |
| GET | `/api/runs`, `/api/runs/{id}` | List/detail runs (detail includes persisted agents) |
| POST | `/api/runs/{id}/stop` | Stop at the next safe step |
| POST | `/api/runs/{id}/resume` | Resume a failed/stopped run (or one with incomplete targets) in place on the same run id |
| GET | `/api/runs/{id}/trace` | Agents, actions, leads, neutral observations, findings and aggregated `tools` usage/inventory for the run |
| GET | `/api/runs/{id}/tools` | Aggregated tool summary: sandbox inventory, tools used/checked in sandbox commands, install commands (packages/outcome), MCP tools called and skills searched/loaded |
| GET | `/api/runs/{id}/actions/{actionId}` | Exact action input/output |
| GET | `/api/leads` | Dynamic leads board (`runId`, `targetId`, `programId`, `status`, `limit`) |
| GET | `/api/runs/{id}/leads`, `/api/runs/{id}/observations` | Run leads / neutral observation cards |
| GET | `/api/programs/{programId}/leads` | Leads shared across a program's targets |
| GET | `/api/runs/{id}/report?format=json\|md\|html[&download=1]` | Report (incl. `leads`, `leadSummary`, `recentObservations` prompt data and report `leads` section) |
| GET | `/api/runs/{id}/questions` | Persisted "Ask the agent" Q&A history for the run |
| POST | `/api/runs/{id}/ask` | Ask the run agent a question (`question`, optional `targetId`, `agentId`) — grounded answer with citations + follow-ups |
| GET | `/api/runs/{id}/tasks` | Persisted operator tasks assigned to agents in the run |
| POST | `/api/runs/{id}/tasks` | Assign a task (`task`, optional `targetId`, `agentId`, `autoResume`) — delivered on the agent's next active turn, or queued/resumed for failed/stopped runs |
| GET | `/api/events` | Filterable activity log (`runId`, `targetId`, `type`, `failedOnly`) |
| GET | `/api/graph/targets`, `/api/graph/stats`, `/api/graph/target/{id}?board=...`, `/api/graph/program/{programId}?board=...` | Knowledge graph directory, target boards and aggregated program graph (`attack-surface`, `findings`, `knowledge`, custom) |

Target summaries include `sandboxInventory` (`availableTools`, `wordlists`,
`nucleiTemplates`, optional `probeNote`) discovered from the sandbox. Run detail includes
`program`, `summary.leadCount`, `summary.leadsByStatus`,
`summary.observationCount`, `summary.authorizationMode`, `summary.redTeamMode`,
`summary.unrestrictedAuthorization`, `summary.dataIntegrityRule` and `summary.hardcodedRule`; target summaries include `program`, `coverageAcknowledgement`
(`total`, `byCategory`, `items`, `note`), `leadsByStatus`, `observationCount` and
`programContext` counts. Report meta includes `leadCount`, `leadsByStatus`, `observationCount`, `authorization`,
`authorizationMode`, `redTeamMode`, `unrestrictedAuthorization`, `dataIntegrityRule` and `hardcodedRule`. Agents include `parentId`, `depth`, `spawnOrder`, `role`,
`objective`, `purposeKey`, `closed`, `closureVerified`, `closedAt`, `closedBy`,
`closureNote`, `resumeCount`, `status`, `steps`, `requests` (tool calls), `findings`,
`children`, `tokenUsage`, `summary` and `error`. Actions include `agentId` and cover
`llm.ready`, `agent.step`, `agent.spawn`, `agent.message`, `agent.control` (root
`status`/`close`/`resume` lifecycle), `agent.close.required`, `mcp.call`, `sandbox.exec`,
`finding.record` and `lead.action`; events include `agent.message`, `agent.control`,
`agent.closed`, `agent.resumed`, `agent.close.required`, `agent.spawn.rejected`,
`mcp.tool`, `mcp.failed`, `sandbox.started`, `sandbox.exec`, `sandbox.failed`,
`lead.created`, `lead.updated`, `lead.candidate`, `lead.verified`, `lead.rejected`,
`lead.parked`, `lead.reopened`, `lead.disposition.required` and `lead.action.rejected` (plus
`coverage.acknowledged`/`coverage.incomplete` reporting events).

## Tests

```bash
# Backend
.venv/bin/python -m pytest tests -q  # 161 tests collected

# Console
cd console
npm run typecheck
npm test      # 7 passed
npm run build
```

The backend tests run against a real local HTTP lab server, a real local fake LLM
server implementing both the OpenAI-compatible and native Ollama wire shapes, the
real cybersecurity-tool-enforcer MCP server and real Docker sandbox containers; no
application modules are mocked. They cover recursive subagent spawning/closure, depth/spawn
rejection, bidirectional main↔subagent conversation and same-agent resume, duplicate
purpose blocking, explicit closure verification (done deferred until `agentControl
close`), live sandbox tool inventory in prompts, automatic routing of misplaced `mcp`
skill search/load calls into the skill library, authorization/Red Team Mode prompt and
report shaping, indirect prompt-injection delimiters for external output, neutral
observation cards, hypothesis lead lifecycle with impact-gated independent verification, attempt/blocker recording,
reject/park/reopen and candidate-only promotion to findings, independent strategy/quality reviews
with named-test hypothesis attack waves and warning-only completion on unresolved/parked items,
active root supervision (guidance to running children, cooperative stop, closure) alongside own work,
lead disposition gate (root done deferred until every hypothesis is resolved or parked with a
recorded reason), prompt compaction (messages/steps/children/leads/graph bounds), native provider
reasoning mode (`auto` omits `reasoning_effort`), program target grouping/shared knowledge and peer leads/observations across sequential multi-target
runs, MCP tool calls inside the container, real
sandbox commands reaching the lab,
finding duplicate suppression, triage preservation, stop during a running sandbox
command, MCP failure, missing sandbox image, invalid agent output, the finalize step,
report failure handling, per-finding vulnerability reports (CVSS 3.1, full→compact
retries, HTML/Markdown escaping, screenshot verification/cleanup, parallel auto-drafting
while agents are still running) and — when Pillow, the real ProofFrame MCP server and
Chromium are present on the host — real ProofFrame provenance reuse, rendered
actual-data impact-evidence screenshots, fresh headless Chromium `capture_browser_tab`
capture and Chromium PDF export.

## Notes and limits

- The main root orchestrator is the only agent that spawns/controls subagents (flat
  depth 1). Subagents communicate with root via bidirectional messages and follow-ups
  resume the same agent; duplicate-purpose agents are blocked and root completion waits
  for every subagent to be verified closed. Batches execute concurrently up to
  `maxParallelAgents`.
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
