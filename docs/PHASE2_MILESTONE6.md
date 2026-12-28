# Phase 2 Milestone 6 — Autonomous Runtime Instrumentation & Deep Source Analysis

## Summary

Milestone 6 adds two connected capabilities to the existing discovery engine:

1. **Live browser/runtime instrumentation** (`app/browser_intel.py`) — a raw Chrome
   DevTools Protocol (CDP) WebSocket client, a CDP page adapter (navigate/click/fill/
   submit/storage capture), an event ingestion pipeline for externally collected
   Playwright/CDP events, and a `BrowserObserver` that feeds every observation into
   `app_interactions`, a versioned `browser_events` log, and the Application
   Intelligence Graph. Finalization automatically mines browser workflows, discovers
   relationships, registers invariants, generates investigations and executable plans.
2. **Source-code intelligence** (`app/source_intel.py`) — Python `ast` analysis plus
   structural parsers for JavaScript/TypeScript, Java and PHP (Express/Fastify/NestJS
   style, Spring MVC, Laravel/Symfony), persisted as graph nodes/edges with exact
   source locations and evidence. Source expectations are correlated with runtime
   observations to create deduplicated, executable investigation hypotheses.
3. **Expanded authorization model** (`app/relationships.py`) with explicit
   `documented` / `observed` / `inferred` / `source` / `unknown` provenance, role and
   permission inheritance, tenant memberships, resource ownership rules, operation
   policies and context tasks for unresolved policies. Successful responses are never
   used as permission grants.
4. **Combined-evidence investigation reasoning** (`source_intel.build_combined_investigations`)
   merging source, runtime, browser, identity, authorization, workflow and invariant
   evidence into one deduplicated investigation.
5. **Graph traversal and evidence-backed queries/traces** (`app/graph_query.py`,
   API + tests), including a complete source → graph → runtime/browser → execution →
   verification trace.
6. **Independent cross-framework benchmark v6** (`benchmarks/run_benchmark_v6.py`)
   with two separate local applications:
   - `benchmarks/apps/ledger_node/server.js` — Node.js HTTP server with an Express-style
     router, bearer tokens, accounts/invoices/orders, role guards and browser workflow.
   - `benchmarks/apps/helpdesk_fastapi/app.py` — FastAPI service with dependency-injected
     auth, tenant-scoped tickets, escalation and admin audit.

The existing v5 synthetic benchmark remains intact and is executed inside the full v6
run (`legacy_v5` section); no benchmark answers or route names are embedded in the
discovery engine.

## Files changed

| File | Purpose |
| --- | --- |
| `app/source_intel.py` (new) | AST Python + structural JS/TS/Java/PHP source analysis, source graph persistence, source/runtime correlation, combined-evidence investigations |
| `app/browser_intel.py` (new) | CDP WebSocket client + adapter, `BrowserObserver`, event ingestion, storage/session metadata redaction, automatic workflow/investigation integration |
| `app/graph_query.py` (new) | Evidence-backed graph traversal and complete investigation evidence trace |
| `app/relationships.py` | Policy ingestion, provenance-rich authorization model, improved source/runtime correlation with executable plans, evidence enrichment, browser session merge fixes |
| `app/intelligence.py` | Schema migration v6 (`browser_events`), workflow operation-property merge, context brief source/browser/authorization summaries, agent `record_browser_event` action |
| `app/intelligence_api.py` | Browser events/capture, source analyze/correlate, combine, graph query, authorization policy, evidence-trace endpoints |
| `app/discovery.py` | Canonical normalization of `{param}`, `:param`, `<param>`, `[param]` and concrete IDs |
| `app/plan_generator.py` | Generic param-name → sample-id fallback; do not emit false authorization plans when documented `allowedRoles` already allow the test identity |
| `app/engine.py` | `record_browser_event` agent intel action schema + application-intelligence prompt update |
| `benchmarks/apps/...`, `benchmarks/run_benchmark_v6.py` (new) | Cross-framework local evaluation labs + metrics |
| `tests/test_source_intel.py`, `tests/test_browser_intel.py` (new) | 9 tests covering source analysis, correlation, authorization provenance, combined evidence, API, browser observer, external ingestion, CDP socket/adapter, benchmark v6 |
| `tests/test_intelligence.py` | Schema version expectations updated for migration v6 |

## Priority-by-priority implementation

### Priority 1 — Live browser instrumentation
- `CDPConnection`: minimal RFC6455 WebSocket client (masked client frames, fragmented
  messages, ping/pong, handshake, JSON-RPC `call`, `pump` event loop) using stdlib only.
- `CDPBrowserAdapter`: discovers page target from `http://host:port/json/list` (or
  attaches to `ws://`), enables Page/Network/Runtime, drives navigate/click/fill/submit,
  captures responses via `Network.getResponseBody`, captures storage metadata, and
  routes events into `BrowserObserver`.
- `BrowserObserver.emit` handles navigation, UI actions/form fields, network request/
  response correlation by `requestId`, storage metadata, session transitions and
  external origins. Observations are persisted to `browser_events` and
  `app_interactions`, graph nodes/edges (`browser_session`, `browser_page`, `ui_state`,
  `frontend_action`, `browser_storage`, object `sampleIds`, `sensitive_data`,
  `calls_backend`, `visited_page`, `performed`, `observed_operation`, etc.), invariants
  and investigations.
- Raw cookie/token/storage values, request Authorization headers and password-like body
  fields are hashed/metadata-only or redacted before persistence. Tests assert raw
  secrets never appear in `browser_events` or graph properties.
- Integrated entry points: API `POST /api/targets/{id}/browser/events`,
  `POST /api/targets/{id}/browser/capture` (loopback CDP + configured target origin
  only), and agent `intel` action `record_browser_event`. Browser summary is exposed to
  agents through `applicationIntel.browserSummary`.

### Priority 2 — Source-code intelligence engine
- Python uses real `ast` (routes/decorators, async functions, `Depends`/`Security`,
  Django `urlpatterns` `path()` resolution, validation, sinks, models, workflow
  conditions, sensitive fields).
- JavaScript/TypeScript, Java and PHP use structural parsers (explicitly not claimed as
  full ASTs) that capture: Express/Fastify/NestJS decorators/routes, Spring MVC
  mappings with class-level prefixes and security annotations, Laravel groups/chained
  middleware and Symfony `#[Route]`; named handler references are resolved to helper
  guard/validation/sink facts in the same file.
- Every fact stores file, line, sourceLocation, guard types/evidence (with mechanism,
  middleware name, snippet), allowedRoles, validation + evidence, sinks + evidence,
  DB/ORM models, ownership/tenant/role auth flags, workflow conditions, sensitive
  fields and framework.
- Graph: `source_file`, `controller`, `source_function`, `operation` (`handles_operation`),
  `guard/middleware` (`guarded_by`, `uses_middleware`, `enforces_guard`),
  `validator` (`validates_input`), `sink` (`calls_sink`, `source_to_sink`),
  `data_model` (`accesses_model`), `sensitive_data` (`handles_sensitive_data`),
  `condition` (`enforces_condition`), plus `session`/browser nodes.

### Priority 3 — Source/runtime correlation
- `correlate_source_runtime` / `correlate_source_analysis` match canonicalized source
  routes with runtime interactions and create investigations for:
  - anonymous 2xx under a source auth guard (`missing_auth_guard`);
  - authenticated identity whose role is outside source/documented allowed roles,
    respecting role inheritance (`role_guard_bypass`);
  - source tenant/owner guard contradicted by response boundary values
    (`tenant_boundary_violation` / `ownership_boundary_violation`).
- Discrepancy investigations carry executable `auto` plans with identity/body/path and
  impact model; secure negative controls produce no discrepancy.
- Source-only routes and runtime-only routes produce deduplicated inventory-gap
  investigations (non-executable `open` hypotheses).
- Validation contracts are captured as validator nodes/evidence (not auto-confirmed;
  a dedicated validation-contract differential rule remains future work).

### Priority 4 — Advanced authorization intelligence
- `ingest_authorization_policy` persists documented roles, inheritance, permissions,
  operation policies (allowedRoles/requiredPermissions/tenantScoped/ownership/object
  access rules) and resource rules.
- `build_authorization_model` returns: `roleInheritance`, `effectivePermissions`,
  `operationPolicies` (documented + effective + inferred roles from permissions),
  `resources`, `memberships`, `tenants`, `observedDenials`,
  `observedBoundaryAnomalies`, `sourceExpectations`, `objectAccessRules`,
  `unknownPolicies`, `contextTasksCreated`, and a `provenance` summary distinguishing
  documented / observed / inferred / source / unknown.
- Unresolved policies enqueue deduplicated `identity_policy` context tasks.
- Successful responses are never converted into `grants_permission`; tested explicitly.
- `_auth_plan` refuses to generate a contradictory low-role plan when documented
  `allowedRoles` already allow the chosen test identity (prevents false positives on
  policy-consistent access).

### Priority 5 — Graph evolution
- Graph supports source functions, controllers, middleware, database models, sensitive
  data, runtime endpoints, browser actions/sessions/states/storage, guards, resource
  policies/ownership and workflow states/transitions.
- `graph_query.query_graph`: BFS traversal with relation/direction/depth filters,
  node/edge provenance and linked interaction/browser evidence.
- `graph_query.evidence_trace`: investigation + supporting/combined evidence + related
  graph nodes/edges + matching runtime interactions + browser events/sequences +
  invariants + execution runs + verification records.
- Endpoints: `GET /api/targets/{id}/graph/query`,
  `GET /api/investigations/{id}/evidence-trace`.

### Priority 6 — Investigation intelligence
- `build_combined_investigations` collects source, runtime, browser, identity,
  authorization, workflow and invariant evidence:
  - enriches source/runtime discrepancy investigations with all available evidence
    sources;
  - creates executable documented-policy/runtime boundary investigations (tenant or
    ownership) with source-policy-gap evidence when source guards omit tenant/owner
    checks;
  - enriches browser-mined workflow/business-logic investigations with source/runtime/
    identity/authorization evidence.
- Deterministic fingerprints plus re-enrichment avoid duplicate investigations; tests
  assert rerunning the combiner leaves the investigation count unchanged.

### Priority 7 — Independent evaluation (benchmark v6)
- Existing v5 lab is run unchanged and summarized (`legacy_v5`: 7 auto-confirmed,
  1 auto-rejected, 1 manual-rejected, 3 mined workflows, recall 1.0).
- Two independent local apps with different architecture/frameworks (Node HTTP router
  and FastAPI) are analyzed from their real source files, exercised over local HTTP,
  browser-event flows are recorded through `BrowserObserver`, and ground truth is kept
  only in `benchmarks/run_benchmark_v6.py`.
- Execution command:
  `.venv/bin/python benchmarks/run_benchmark_v6.py --output <report.json>`.

#### Benchmark v6 measured results (local controlled labs)

| Metric | Result |
| --- | --- |
| Source analysis coverage | **1.0** (10/10 routes; 6 Node + 4 FastAPI) |
| Source guard detection exact match | **1.0** (10/10 expected guard sets) |
| Runtime observation coverage | **1.0** (10/10 operations) |
| Workflow reconstruction accuracy | **1.0** (2/2 expected transitions, 0 spurious) |
| Authorization relationship accuracy | **1.0** (16/16 checks) |
| Unique confirmed findings | **5** / 5 hidden ground-truth findings |
| Confirmed investigations (raw) | 6 (1 duplicate root-cause confirmation collapsed) |
| Vulnerability recall | **1.0** |
| False positives / negative controls confirmed | **0 / 0** |
| False-positive rate / precision | **0.0 / 1.0** |
| Context tasks created / resolved / unavailable | 29 / 24 / 5 (resolution 0.8276) |
| Time to first confirmed finding | ~17–30 s (varies with local startup/load) |
| Total local runtime | ~30–44 s |
| Model tokens / estimated API cost / cost per confirmed finding | 0 / $0.0 / $0.0 (deterministic local engine, no LLM calls in pipeline) |

Per-app details:
- **ledger_node**: 6/6 routes, 6/6 guard sets, 6/6 runtime ops, workflow
  `POST /v1/orders/{id}/approve: draft→approved` matched, 8 executed plans,
  4 raw confirmed / 3 unique true (account cross-tenant boundary,
  invoice anonymous source-guard bypass, order approve role guard bypass),
  0 false positives. Combined evidence count 5 (source/runtime/browser/identity/
  authorization/workflow/invariant sources present in combined bundle).
- **helpdesk_fastapi**: 4/4 routes, 4/4 guard sets, 4/4 runtime ops, workflow
  `POST /helpdesk/tickets/{id}/escalate: open→escalated` matched, 5 executed plans,
  2 raw/2 unique confirmed (ticket cross-tenant boundary, escalate role guard bypass),
  0 false positives. Raw browser storage secret was not persisted.

## Complete trace examples (covered by tests and graph_query)

1. **Source → runtime → verification (invoice anonymous leak)**
   - Source: `routes.js` route `GET /v1/invoices/:id` with `requireAuth` guard
     (structural parser records file/line/guard evidence).
   - Runtime: anonymous `GET /v1/invoices/2` returns 200 with tenant data.
   - Correlation: `correlate_source_runtime` creates a `source_runtime` investigation
     `missing_auth_guard` with auto plan `GET /v1/invoices/2` (no identity, expect
     401/403/404, impact `unauthorized_access`).
   - Execution/verification: live HTTP returns 200; replay consistent; integrity-valid
     artifacts; verifier → **confirmed**.
2. **Combined evidence → boundary impact (account/ticket cross-tenant)**
   - Source guard (`requireAuth` only) + documented policy (`tenantScoped` resource
     rule) + runtime observation by `alice` (tenant acme) receiving `org=beta` +
     browser observer request/response/storage metadata + identity profile + invariant.
   - `build_combined_investigations` creates `Combined policy/runtime tenant boundary
     violation...` with `evidenceSources`
     `[authorization, browser, identity, invariant, runtime, source, source_policy_gap]`,
     auto plan with identity alice and impact `tenant_boundary_violation`.
   - Execution returns 200 with foreign boundary value `beta`; impact model demonstrates
     tenant boundary; verification → **confirmed**.
   - `evidence_trace` returns graph nodes/edges, matching interactions (including
     browser sequence), browser events, execution run, assertions and verification.

## Tests executed

- `pytest tests/test_api.py tests/test_config.py tests/test_intelligence.py tests/test_relationships.py tests/test_source_intel.py tests/test_browser_intel.py -q` → **68 passed** (1 Starlette deprecation warning).
- New M6 tests: `tests/test_source_intel.py` (6) + `tests/test_browser_intel.py` (3) → 9 passed.
- Existing v5 benchmark via `run_benchmark.py` and v6 `legacy_v5`: 7 auto-confirmed,
  1 auto-rejected, 1 manual-rejected, recall 1.0.
- Non-Docker broad suite (`pytest -q --ignore=tests/test_run.py`): 137 passed, 3 skipped,
  5 failed: 3 project tests fail solely because Docker CLI is not installed in Termux
  (`test_cli_report::test_cli_run_llm_driven_against_lab`, two Docker-dependent
  `test_cognitive_core` end-to-end tests), plus 2 `skills/semgrep/scripts` tests outside
  the app.
- `tests/test_run.py` (51 failures) fails at startup with
  `Docker sandbox failed: Docker CLI is not installed or not on PATH` — Termux has no
  Docker; this is an environment limitation, not a regression in M6 code.

## Limits & honesty notes

- Python parsing is real AST; JS/TS/Java/PHP parsing is structural with source-line
  evidence, not full AST/dataflow. Cross-file call graphs/aliasing are not resolved
  beyond same-file handler/helper guard propagation.
- Live CDP code was tested through a local fake CDP WebSocket server and adapter event
  normalization tests; no real Chrome/Chromium binary is available in this Termux
  environment, so live Chrome navigation was not executed here. The CDP adapter uses the
  standard protocol shape; benchmark browser flows feed scripted event sequences whose
  request/response data comes from real HTTP calls to the local apps.
- Browser storage metadata stores hashes/keys, not raw secret values; response evidence
  retains excerpts needed for verification (secret-like keys in stored event payloads
  are redacted).
- Context tasks for unknown authorization policies remain `unavailable` when policy
  evidence cannot be derived safely from observations; they are not forced into plans.
- Dedicated semantic validation-difference planning is not yet implemented; validators
  are captured as graph facts/evidence.
- Benchmark v6 is two controlled local labs; it is **not** evidence of mature-program
  or competitor superiority and does not establish production readiness.
- Production deployment for M6 was **not performed**: SSH to `74.225.189.38:22` timed
  out and `http://74.225.189.38:8013/healthz` timed out during this session. Production
  remains at last known deployed commit `3962044` with the earlier Milestone-1 backup;
  no production DB migration/backup was performed.
