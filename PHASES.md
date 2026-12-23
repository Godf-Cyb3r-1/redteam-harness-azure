# RedTeam Harness — Phases

This file records what ships today and the intended build order. Each phase is a
vertical slice: backend runtime + API + console views + tests + operator docs, so the
harness stays usable at every step. Nothing from a later phase is claimed as
implemented until it is merged and verified.

## Phase 1 — Agentic Recon (shipped, v0.1.0)

**Goal:** prove the signed-SoW, live multi-agent workflow end to end: an LLM
orchestrator spawns child agents, each agent chooses security tools through the
cybersecurity-tool-enforcer MCP server and runs them inside its own Docker sandbox
shell, then records evidence-backed findings. Failures are recorded truthfully rather
than masked by deterministic fallbacks.

Shipped:

- Standalone app: own folder, `config.yaml`, `secrets/`, SQLite DB, `data/`,
  ports (`:8013` API / `:4291` console), `start.sh` / `stop.sh`, CLI.
- Always-signed SoW: every target added by the operator is treated as authorized
  under the auto-applied signed Statement of Work; no authorization checkbox or
  reference exists and runs are never rejected for authorization or scope reasons.
- Live LLM providers: `opencode-go` (OpenAI-compatible at `https://opencode.ai/zen/go/v1`, model `deepseek-v4.1-flash`; API key added in Settings and stored write-only in `secrets/llm.key` mode 600), `ollama` (native `/api/chat`, keyless), `openai-compatible`, `openai`, `anthropic` (key from `secrets/llm.key` or env fallback, never echoed or logged; redacted errors) and optional `codex` CLI. Settings → **Test connection** performs a live schema-constrained round trip.
- Real agent runtime with no built-in security tools:
  - a root orchestrator agent is created per target; it may spawn 2-3 children on its
    first turn only; any agent below the depth guard may recursively spawn children
    (max depth 3, max 12 agents per target); each agent is persisted with parent,
    depth, role, objective, status, steps, tool calls, findings, children, token
    usage, summary and error;
  - every agent gets its own persistent Docker sandbox container
    (`redteam-harness-sandbox:latest`, host network, `NET_RAW`/`NET_ADMIN`), removed
    when the target finishes; the image contains curl, httpx (ProjectDiscovery), ffuf,
    nuclei, nmap, sqlmap, gobuster, dirb, python3, jq, dig, nc, git and SecLists
    wordlists;
  - the **cybersecurity-tool-enforcer MCP server runs inside each agent's sandbox**;
    agents call `recommend_tool`, `search_tools`, `list_tools`, `get_tool`,
    `compare_tools`, `environment_info`, `check_installed`, `install_plan`,
    `verify_install`, `list_categories` and `catalogue_stats` (as `{action, input}`
    tool calls) so selection/checks/plans describe the sandbox where tools run;
  - every agent runs its own LLM loop with tools: `spawn`, `mcp`, `sandbox` (real
    bash commands via `docker exec sh -lc`), `findings` and `done` + `summary`;
  - after 3 tool turns a tool-free **finalize** turn (step 4 of 4) asks for
    `done=true`, a concise summary and up to 3 compact findings;
  - actions (`agent.step`, `agent.spawn`, `mcp.call`, `sandbox.exec`,
    `finding.record`) and events (`agent.spawned`, `agent.started`, `agent.step`,
    `agent.completed`/`agent.stopped`/`agent.failed`, `mcp.tool`, `mcp.failed`,
    `sandbox.started`, `sandbox.exec`, `sandbox.failed`) are persisted with `agentId`.
- Failure semantics: missing/failing LLM, MCP start/call failure, Docker/sandbox
  failure, invalid agent output, an agent that never confirms `done`, an orchestrator
  that spawns no child agents, zero MCP calls or zero sandbox commands all fail the
  run with the real error recorded.
- Technical guards only: 4 steps per agent (3 tool + finalize), depth 3, 12 agents
  per target, sandbox timeout 1–300 s, stdout/stderr caps and operator stop (kills the
  running sandbox command). No request budget, rate limit or policy config.
- Findings upsert by fingerprint, preserving operator triage across re-runs;
  duplicate fingerprints within a run are suppressed; triage statuses (`open`,
  `confirmed`, `fixed`, `accepted`, `false_positive`) with history and operator notes;
  triage mirrored onto the attack-surface graph.
- Attack-surface knowledge graph (one board per target) storing recorded target facts
  and findings (no synthetic endpoint/probe nodes, no raw command output).
- Console: Runs view shows the persisted agent tree (parent/child, depth, role,
  objective, result, steps/tool calls/findings/children) and each agent's actions in a
  filterable timeline (agent steps, agent spawns, MCP calls, Docker sandbox commands,
  finding records) with exact input/output; Activity Log filters include MCP and
  sandbox events; Overview shows agent counts and tool-call totals. LLM-authored
  reports export as `json`, `md`, `html` with eight sections: summary, targets,
  methodology, coverage, findings, controls, recommendations, limitations.
- Console parity with PatchPilot's design system, including persistent Dark/Light
  toggle at the top right; responsive header/chips.
- Tests: 54 backend (pytest, real local fake LLM + HTTP lab + real MCP server + real
  Docker sandboxes, no module mocks; covers root/nested spawning, depth guard, MCP
  calls inside sandboxes, sandbox commands, duplicate findings, triage preservation,
  stop during a command, MCP failure, missing image, invalid output, finalize step,
  report failure), 7 console (vitest), TypeScript clean, production build.

Known limits (intentional for Phase 1):

- One active run at a time; agents in a spawn batch execute sequentially; no
  scheduling/daemon mode or diffing across runs.
- Sandbox containers share host networking (needed for `127.0.0.1` targets); no
  per-agent network namespace isolation yet.
- The graph stores recorded facts only; raw command output and cookie values are
  excluded.
- The fixed report structure is eight sections; no audience-specific templates or
  CVSS scoring yet.
- The local default Ollama model is small/slow; quality of tool choice and findings
  depends on the configured LLM.

## Phase 2 — Parallel & Deeper Agents (planned)

**Goal:** let agent teams work concurrently and observe more without weakening the
auditable trace.

Planned:

- Concurrent agent execution within a spawn batch with per-agent cancellation and
  cancellation propagation.
- Direct agent-to-agent messaging, shared evidence store and result hand-off.
- Dedicated sandbox network modes (isolated bridge with target routing instead of
  host networking) and resource quotas.
- Graph expansion: agents/tool-runs as graph nodes, richer target fact extraction
  from agent findings, scheduling and cross-run diffs.

Exit criteria: every new tool/observation path is covered by tests; re-runs remain
idempotent; a run can be replayed from recorded agent actions.

## Phase 3 — Controlled Validation (planned)

**Goal:** let operators validate a narrow set of findings with reproducible,
evidence-preserving steps.

Planned:

- Dedicated validation agents/playbooks for a small set of classes (header/cookie/TLS
  confirmation, open-redirect parameter checks, reflected-input canaries) executed in
  fresh sandboxes with reversible steps.
- Evidence packs: sandbox command snapshots, exit codes, hashes and redaction rules;
  no secrets or PII in exported evidence by default.
- Clear separation between observed, confirmed and exploited states in the data model
  and UI.

Exit criteria: every validation action is replayable and attributable to an agent.

## Phase 4 — Chaining & Reporting Depth (planned)

**Goal:** help operators see multi-step paths and report them credibly.

Planned:

- Chain analysis over findings and the graph with explicit evidence requirements per
  hop.
- Coverage view: what each agent tested, skipped or could not run, with reasons.
- Report templates per audience (executive, engineering, retest) with CVSS 3.1
  scoring and a retest checklist.
- Ticket/issue-tracker integrations and signed report bundles.

## Phase 5 — Team Operations (planned, optional)

**Goal:** multi-operator use with audit trails.

Planned:

- Authentication/roles for the console, per-operator audit trails.
- Shared target catalog with ownership and retest schedules.
- Retention/redaction settings, encrypted evidence storage and export controls.

## Non-goals

- Unattended exploitation, destructive payloads, credential attacks against third
  parties, or any action outside the signed Statement of Work.
- Replacing a full offensive security platform; this harness is for authorized,
  auditable, evidence-first work.
