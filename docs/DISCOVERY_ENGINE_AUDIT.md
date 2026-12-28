# RedTeam Harness — Discovery Engine Audit & Baseline (2026-12-28)

Status: Phase 0 baseline. This is an evidence-backed audit of the current harness and a
measurement plan for turning it into a discovery engine. It does not claim competitor
weaknesses that have not been verified from their implementations.

## 1. Current architecture (as implemented)

| Layer | Current implementation | File(s) |
| --- | --- | --- |
| Control plane | FastAPI + SQLite + console | `app/api.py`, `app/db.py`, `console/` |
| Orchestrator loop | Root + child LLM agents, JSON step schema, spawn/message/control | `app/engine.py` |
| Tool execution | Per-agent Docker sandbox (or local/Instabox), tool-enforcer MCP, extra MCP servers (Playwright, mitm-studio, ProofFrame) | `app/sandbox.py`, `app/mcp_client.py` |
| Fast HTTP workbench | Rust `rth` concurrent batch executor + Python `Workbench` bridge | `sandbox/rth/` |
| Reasoning records | Leads board, Cognitive Core observations/hypotheses/experiments, knowledge graph | `app/db.py`, `app/engine.py`, `app/kg.py` |
| Scope/coverage | Exact-host vs wildcard scope ledger, auto triage, coverage reviews | `app/engine.py` |
| Verification | Independent-agent lead `verify` action with finding payload + impact/evidence fields | `app/engine.py` |
| Review/termination | Post-team LLM strategy/quality reviewer + attack waves | `app/engine.py` |
| Reporting | LLM narrative + factual bounded tables | `app/report.py` |

### Capabilities already present
- Multi-agent delegation, messaging, lifecycle supervision, budgets, cancellation.
- Script-first probe action (`script[]`) backed by Rust `rth`:
  HTTP/HTTPS concurrency, cookie sessions, exact/wildcard scope guard, `{{var}}`
  chaining, JSON/header/regex extraction, response fingerprints + raw evidence artifacts.
- Lead lifecycle (`open → exploring → candidate → verify → finding`), high-priority
  park guard, findings with evidence and impact.
- Knowledge graph and coverage ledger; cross-run target history.
- LLM strategy reviewer after team completion with follow-up attack waves.
- Research console for cognitive records.

### Missing relative to the directive
1. **No application model.** Endpoints, schemas, identities, roles, object ownership,
   workflows, state transitions and component relationships are not modeled as a
   first-class graph. Coverage counts assets, not security-relevant relationships.
2. **Hypothesis generation is mostly LLM improvisation.** No explicit invariant,
   differential-behavior, workflow-precondition/postcondition or cross-component
   hypothesis engines.
3. **No source-code analysis or source-to-runtime correlation.**
4. **No identity/role/tenant matrix or authenticated session/profile management** in
   the harness (agents can create ad-hoc cookies/headers inside scripts only).
5. **Coverage Intelligence is asset-centric**, not relationship/invariant/workflow
   coverage, and the LLM reviewer has closed large wildcard scopes too cheaply.
   Observed: `*.google.com` run closed 112/112 assets after 1 review and 138 tool calls.
6. **Verification is form-based.** Independent verifier must cite evidence and impact,
   but no deterministic assertion/reproduction engine or artifact diff requirement.
7. **No finding classification** (`confirmed/probable/inconclusive/rejected`) persisted
   separately from finding status, and no rejection-reason ledger tied to evidence.
8. **No differential benchmark harness or competitor matrix backed by pinned commits.**
9. **Model routing / context compression** absent; every step sends ~25–30k tokens.
10. **Investigation termination** depends on the LLM reviewer; no explicit info-gain,
    dependency task graph, or backtracking state.

## 2. Measured bottlenecks from production runs

| Run | Outcome | Evidence |
| --- | --- | --- |
| `*.google.com` (`run-20261226-130817-df3e`) | 0 findings, 17m38s, 117 steps, 138 tool calls | 3.38M LLM tokens (~28.7k/step), 0 subagents, 24 plan reviews, 31/89 pre-fix script errors; reviewer closed 112/112 assets after 138 calls |
| `*.paytmmall.com` (`run-20261226-142303-8066`) pilot | 0 findings at 63 steps before pilot; 3 subagents after operator task | 39 scripts/3 errors (fixed bridge), drift into host enumeration; after pilot all agents ran live API probes |
| `www.vinted.com` (`run-20261226-125457-431a`) | 0 findings, 5m24s, 88 tool calls | 3/19 pre-fix scripts failed on `BatchResult` indexing; Next.js/JWT surfaces tested and refuted |

Key quantitative facts:
- Rust `rth` execution is not the bottleneck (avg script ~0.9–1.2s).
- LLM step latency/context dominates: ~6–7s/step and ~29k tokens/step even after
  reasoning was disabled for OpenCode Go.
- Script API ergonomics caused 35% script failures before the `BatchResult` fix.
- Agent allocation is often serial: broad wildcard targets spawned 0 subagents until
  an operator pilot task forced three.
- Zero-finding runs are accepted by the LLM reviewer while most "covered" assets were
  only auto-triaged or status-probed.

## 3. Preliminary competitor baseline (to verify)

The matrix below is a research plan, not a verified claim. Public documentation and
repo source must be inspected at pinned commit/release before any "missing in
competitor" statement is treated as fact. Commercial products (XBOW, Pentera,
NodeZero) are marked access-dependent; vendor claims are not treated as evidence.

| Capability | Strix | PentAGI | PentestGPT | OpenHack | Decepticon | ARTEX | XBOW / Pentera / NodeZero | RedTeam Harness today |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Multi-agent orchestration | public repo, inspect | public repo, inspect | public repo, inspect | public repo, inspect | public repo, inspect | public repo, inspect | closed/vendor | yes |
| App model (routes/roles/workflows) | unknown | partial (graph memory?) | unknown | unknown | unknown | unknown | vendor claims | **no** (gap) |
| Source-code analysis / SAST | public repo claims, verify | verify | verify | verify | verify | verify | limited/unknown | **no** (gap) |
| Authenticated multi-role testing | verify | verify | verify | verify | verify | verify | vendor | ad-hoc only (gap) |
| Business-logic / stateful workflows | verify | verify | verify | verify | verify | verify | vendor | ad-hoc (gap) |
| Differential behavior analysis | unknown | unknown | unknown | unknown | unknown | unknown | unknown | **no explicit engine** (gap) |
| Invariant checking | unknown | unknown | unknown | unknown | unknown | unknown | unknown | **no** (gap) |
| Cross-component chains | graph? verify | graph? verify | no | unknown | unknown | unknown | vendor | graph exists; chain reasoning ad-hoc |
| Independent verification engine | verify | verify | verify | verify | verify | verify | vendor | form-based only (gap) |
| Reproducible evidence artifacts | verify | verify | verify | verify | verify | verify | vendor | `rth` artifacts + SHA256 (partial) |
| Benchmark with unique-discovery category | no public equivalent known | verify | verify | verify | verify | verify | private | **planned** |

Verification protocol for every matrix row:
1. Checkout pinned commit / release; record commit hash and license.
2. Read actual orchestration/prompt/verification code (not README claims).
3. Identify discovery-relevant capabilities and failure modes.
4. Only then record `verified`, `claimed-only`, or `not found`.
5. Re-run comparisons on identical authorized targets and budgets.

## 4. Target architecture for measurable superiority

### 4.1 Application Intelligence Graph (new core)
A first-class persisted application model with evidence provenance + confidence:
- `components` (hosts/services/apps)
- `operations` (method + path + request/response schema, auth requirement)
- `identities` / `roles` / `sessions` (credentials/profile references, not secrets in logs)
- `objects` (types, ownership/tenant fields, ID formats, sample IDs)
- `workflows` (preconditions, ordered state transitions, postconditions)
- `edges` (`owns`, `reads`, `writes`, `requires`, `transitions_to`, `trusts`, `derived_from`)
- every node/edge carries `source` (browser/OpenAPI/source/JS/runtime/inference),
  `evidence_action_id`, artifact path/hash, `confidence`.
- Discrepancy records: documented vs source vs runtime behavior.

### 4.2 Discovery engines (specialist, measurable)
Each engine consumes the app graph and emits structured hypotheses/investigations:
- `differential` — compare equivalent operations/roles/tenants for unexpected deltas.
- `invariant` — expected security invariants (ownership, tenant isolation, role gates,
  write preconditions) and violations.
- `workflow_state` — preconditions/postconditions, skipped steps, replay/reorder.
- `identity_authz` — identity/role/attribute matrix; BOLA/BFLA/mass assignment.
- `source_runtime` — source sinks/guards correlated with observed runtime behavior.
- `chain` — combines individually weak observations into hypothesized impact paths.
- `novelty` — application-specific anomalies not matching known classes.
All share an investigation contract (`hypothesis`, `context`, `expected`, `unknowns`,
`objective`, `expected_information_gain`, `status`, `history`, `verification_requirements`).

### 4.3 Investigation Engine
- Persistent investigation table: status, dependency graph, priority/info-gain,
  attempts, evidence refs, termination reason.
- Dynamic task planning with backtracking, dedupe by `(surface, technique, context)`,
  evidence-based reprioritization, reusable validated knowledge.
- LLM planner used only where symbolic determinism cannot decide; deterministic
  components handle parsing, normalization, assertions, replay, diff.

### 4.4 Verification Engine
- Hypothesis -> minimal repro script -> independent execution by another agent/context.
- Deterministic assertions (expected vs actual) + artifact hashes.
- Classification persisted: `confirmed | probable | inconclusive | rejected` with
  reasons and reproduction command/artifact refs.

### 4.5 Coverage Intelligence
Coverage dimensions: routes/operations, identities, roles, tenants, objects, workflows,
state transitions, invariants, components, source components, relationships, unresolved
hypotheses. Reports unexplored *relationships*, not just route counts.

## 5. First implementation slice (smallest measurable change)

1. Persist application graph + investigations in DB (additive tables, API read views).
2. Add deterministic route/operation/schema extractor from OpenAPI + JS/runtime
   traffic into the graph; LLM enrichment only for semantics.
3. Add differential + invariant hypothesis generators that read the graph and emit
   investigation records with expected/observed/evidence refs.
4. Add verification runner that must replay a minimal script and satisfy assertions.
5. Add benchmark harness skeleton with two modes:
   - private opaque-target lab (source + black-box variants),
   - comparative runs with pinned competitor containers.
6. Baseline metrics recorded before/after on the same targets:
   recall, precision, unique validated discoveries, business-logic recall,
   authorization recall, workflow recall, chain discovery, verification accuracy,
   time/cost to first confirmed finding, run-to-run consistency.

## 6. Non-goals in this development phase
- SaaS/billing/dashboards/multi-tenancy.
- Claiming capabilities from README/vendor marketing without source-level verification.
- Rewriting the harness before measuring the baseline.
