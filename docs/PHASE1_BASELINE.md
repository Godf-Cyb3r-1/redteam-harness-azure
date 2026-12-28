# Phase 1 Baseline Report — Discovery Bottlenecks

Date: 2026-12-28. Scope: existing RedTeam Harness before new discovery-engine work.
Repository snapshot: `azure-merge` after commit `9ae88a9` plus current working tree.
Evidence sources: implemented code (`app/engine.py`, `app/db.py`, `app/llm.py`,
`app/sandbox.py`, `app/runcontext.py`, `sandbox/rth/`, `tests/`) and production SQLite
read-only analysis of all 12 recorded runs.

## 1. Current discovery pipeline (complete trace)

1. **Target & policy** — `app/config.py` normalizes target (web/api/domain/wildcard/ip/cidr/range),
   applies auto-signed SoW and authorization guidance. No application/credential profile model.
2. **Run creation** — `app/api.py` / `app/db.py` create run + per-target state; `RunEngine._run`
   creates root orchestrator agent and per-agent Docker sandbox (`AgentSandbox`).
3. **Context assembly** — `_run_target` creates `CoverageLedger`, loads prior target history
   (`build_target_history`), program context, skills, tool-enforcer + extra MCP servers.
4. **Agent loop** — `run_agent` asks the LLM for one JSON step (`AGENT_STEP_SCHEMA`) containing:
   spawn/messages/control, skills, MCP, sandbox, `script[]`, observations, hypotheses,
   experiments, planReview, leads, findings, coverage, done.
5. **Tool execution** — engine executes spawn/messages, skills, script[] via `rth` Rust
   workbench, MCP tools, sandbox commands, graph/coverage/lead/finding recorders.
   `script.run` uses concurrent Rust HTTP with cookie sessions, scope check, vars,
   extraction and artifact files. Agents can also run arbitrary shell commands.
6. **Bookkeeping** — leads board + Cognitive Core + knowledge graph + coverage ledger +
   events/actions/observations + LLM token/cost usage. High-priority leads cannot be
   parked without attempt/blocker/evidence (added recently).
7. **Completion** — root must close all direct subagents and resolve/park every lead; then
   independent LLM strategy/quality reviewer audits state. If reviewer returns
   `coverageComplete=false` with gaps, engine resumes root with a hypothesis attack wave.
   Otherwise target completes (or stopped/failed) and post-run quality review runs.
8. **Report** — deterministic factual tables + LLM narrative; findings can draft separate
   vulnerability reports.

## 2. Existing capabilities and limitations

### Capabilities present
- Multi-agent root/subagents, messaging, lifecycle control, parallel batches, token budgets,
  cancellation/stop (in-flight LLM cancellation), per-agent Docker sandbox.
- Fast multi-request Rust HTTP workbench (`rth`) with iterable `BatchResult`, cookie sessions,
  exact/wildcard scope enforcement, `{{var}}` chaining, JSON/header/regex extraction, raw
  evidence artifacts + SHA256.
- Leads lifecycle, findings, independent lead verifier requirement, knowledge graph,
  cross-run history, coverage ledger/triage, strategy/quality LLM reviewer, reports.
- 177 automated tests incl. end-to-end sandbox script action.

### Limitations (verified in code/runs)
- No first-class **Application Intelligence Graph** (routes/schemas/identities/roles/tenants/
  objects/workflows/state transitions/source relationships). Coverage counts assets/routes,
  not relationships or invariants.
- No **identity/role/tenant/session profile** support in the harness. Agents only create
  ad-hoc cookies/headers inside scripts; production runs are essentially anonymous.
- No **source-code discovery engine** (AST/SAST/dataflow/guard-vs-sink/source-to-runtime).
  Source-repo runs rely on LLM shell greps.
- Hypothesis generation is LLM-improvised from generic prompts; no differential, invariant,
  workflow-state, source-runtime, or chain engines. Structured Cognitive Core is optional
  bookkeeping, not a discovery engine.
- Verification is form-based (LLM verifier must pass finding payload/evidence/impact);
  no deterministic expected-vs-actual replay assertions or persisted
  confirmed/probable/inconclusive/rejected classification.
- Coverage closure is LLM-decided; observed 112/112 assets closed after 138 calls on
  `*.google.com`. No relationship-level coverage or investigation state machine.
- Cost/context overhead: ~29k tokens/step; mandatory plan-review cadence removed by
  default now, but prompt/system/context remain large. No model routing/compression.

## 3. Run-by-run failure classification (all 12 production runs)

Failure-stage labels: S=surface not discovered; I=identity/role not explored;
U=application behavior misunderstood; H=hypothesis never generated; T=correct test not
executed; X=test executed incorrectly; A=failed test not adapted/retried; R=observed but
not recognized; V=recognized but not independently verified.

| Run | Target / goal | Outcome & cost | Failure stage(s) |
| --- | --- | --- | --- |
| `20261225-172345-c2a1` | Ping Identity GitHub repo | 31 calls, 0 findings, 100% cov, 1m37s | H, T: source audit shallow (8-step subagent), no source/dataflow engine; generic checks only |
| `20261225-173002-4563` | `*.skin.club` wildcard | 812 calls, 14 agents, **2 findings later triaged false_positive**, 50.6% cov, run failed at wave 7 no-progress, 59m | V + A: unauthenticated data accepted as finding without demonstrated impact/verification; coverage wave could not progress and became fatal failure |
| `20261225-184442-8a1f` | `www.vinted.com` (“Hunt on”) | 375 calls, 0 findings, 1 lead rejected, stopped 20m | I, H: anonymous-only; no identity/business logic model; stopped before deeper hypotheses |
| `20261226-015420-bd67` | `*.cs2.club` wildcard | 1078 calls, 6 agents, 0 findings, 13 leads parked, 100% cov, 59m | H, I: breadth-heavy recon; leads parked; no workflow/authz/tenant analysis; LLM reviewer accepted closure |
| `20261226-033425-a270` | virohan.com | 1420 calls, 10 agents, 0 findings, 10 parked, 7.3% cov, stopped 4h13m | H, A, efficiency: sustained breadth; many parked lines; no chain/identity exploration; orchestrator error/stop |
| `20261226-095329-9c44` | virohan.com (“Find all impactful bugs”) | 194 calls, 3 agents, 0 findings, 2 parked, stopped 20m | I, H: route/status sweeps; leaked-key lead tested and refuted; no auth/session testing; stop before deeper logic |
| `20261226-101901-e0ea` | `www.masterclass.com` | 122 calls, 3 agents, 0 findings, stopped 26m | X/efficiency: 33/72 LLM calls exhausted 10k tokens on reasoning (fixed); scope drift to subdomains; identity/session missing |
| `20261226-124236-7d57` | `www.virohan.com` full assessment | 109 calls, 2 agents, 0 findings, 2 parked, 100% cov, 8m44s | H, I: shallow coverage closure; no authenticated state/business workflows |
| `20261226-125457-431a` | `www.vinted.com` | 88 calls, 3 agents, 0 findings, 1 parked, 100% cov, 5m24s | X (3/19 pre-fix script API failures: `KeyError:0`), I: JWT/Next.js checks anonymous only; no business logic |
| `20261226-130817-df3e` | `*.google.com` | 138 calls, 1 agent (0 subagents), 0 findings, 100% cov (112/112), 17m38s | X (31/89 pre-fix script API failures), I, A, premature closure: single serial agent; reviewer closed 112 assets after 138 calls; no auth |
| `20261226-142303-8066` | `*.paytmmall.com` wildcard | after operator pilot: 429 calls, 4 agents, 121 scripts (11 failures), 0 findings, 3.7% cov, 23m; wave 1 no-progress warning | S/I/T/A: surface discovered (OpenAPI 96 paths) but WAF-blocked hosts / DNS-dead / RFC1918 hosts; apex APIs 401; no credentials/session; hypothesis engine could not pivot past blocked/auth surfaces |
| `20261226-181209-1efd` | GitHub omarchy source repo | 55 calls, 3 agents, 0 findings, 2 leads rejected, 100% cov, 2m32s | H, T: source review generic grep/read; no dataflow/source-runtime correlation; no test/build execution of suspected paths |

Production corpus has **2 findings total, both triaged false_positive**: confirmed
validated findings = 0. `paytmmall` pilot showed parallel focus raised calls from
112→429 and scripts from 39→121 in comparable run time, but still lacked credentials/
application model to reach authz/business logic.

## 4. Root causes of missed vulnerabilities

1. **Application understanding is absent.** Agents see raw HTML/JS/JSON/OpenAPI; no persisted
   semantic model of identities, roles, tenants, objects, ownership, workflows or state.
2. **Identity/role/tenant testing is unreachable by default.** No session/profile store or
   multi-identity snapshots; most impactful bugs are behind authentication/roles/tenants.
3. **Hypothesis generation is generic.** No explicit invariant/differential/workflow/source
   engines; LLM tends to re-run endpoint/route probes and park leads.
4. **Verification is weak.** Form-based independent verify accepted public-data “findings”
   as confirmed (later false_positive). Need deterministic replay assertions and explicit
   confirmed/probable/inconclusive/rejected states with rejection reasons.
5. **Coverage is asset-centric and LLM-closable.** 100% was reached in as little as 88–138
   calls; relationship/workflow/invariant coverage untracked.
6. **Execution failures/friction** (mostly fixed): reasoning-token exhaustion, script bridge
   API mismatch, early stop; post-fix evidence: 0 reasoning tokens, ~6–7s/step, scripts ~1s,
   script error rate dropped from 35% to ~9% in paytmmall post-pilot.
7. **Context/cost pressure:** ~29k tokens/step, long prompts, no model routing/compression;
   large scopes like wildcards encourage shallow breadth.
8. **No source-code intelligence** (only LLM shell grep), no baseline benchmark or
   competitor harness to verify discovery claims.

## 5. Current execution/resource costs (observed)

- `*.google.com`: 117 steps in 17m38s; 3.38M LLM tokens (**~28.7k/step**), ~$0.48; scripts
  avg ~1.2s; 0 findings.
- `*.paytmmall.com`: 339 agent steps / 23m with 4 agents; 429 calls; 121 scripts (11 errors);
  0 findings.
- `www.vinted.com`: 77 steps / 5m24s; 88 calls; 19 scripts (3 pre-fix errors).
- Rust workbench is fast (~0.9–1.2s/script avg); **LLM turns and context dominate**.
- No fixed benchmark baseline exists yet; production runs are heterogeneous and not a
  controlled benchmark. Building the private benchmark suite is a required Phase 1/8
  prerequisite before architectural changes can be judged.

## 6. Ranked implementation priorities

1. **Benchmark harness + hidden private lab targets** (measurement prerequisite): fixed
   targets/credentials/budgets, hidden ground truth, metrics for recall/precision/unique/
   authz/business-logic/workflow/chain/time/cost.
2. **Identity/session/role/tenant profile support + Application Intelligence Graph v1**:
   persisted components/operations/objects/identities/roles/workflows/edges with evidence
   provenance/confidence; extract from OpenAPI/JS/runtime and optional source.
3. **Application-driven hypothesis/investigation engine v1**: differential, invariant,
   workflow-state, authz/ownership, source-runtime hypotheses; structured contract with
   expected/vulnerable behavior, evidence, info-gain priority, dedupe, attempt history,
   termination reason; deterministic extractors + LLM reasoning where valuable.
4. **Independent verification engine v1**: minimal replay script, deterministic assertions,
   raw artifact hashes, persisted confirmed/probable/inconclusive/rejected + rejection reasons.
5. **Coverage Intelligence upgrade**: relationships/workflows/identities/roles/tenants/
   invariants + unresolved hypotheses; gaps feed investigation generator.
6. **Source-to-runtime module** for source-available targets (guards/sinks/dataflow + runtime).
7. **Competitor baseline verification** with pinned commits and equivalent conditions;
   competitor-missed findings register only after controlled runs.
8. **Model routing/context compression** once discovery works on benchmark; preserve strong
   model for difficult app-specific reasoning, cheaper models for summarization/extraction.

No large rewrite should start before priorities 1–2 provide a measured baseline and
structured application data.
