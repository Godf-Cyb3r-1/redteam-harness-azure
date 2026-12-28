# Phase 2 Milestone 1 — Bug Bounty Discovery Intelligence (initial vertical slice)

Date: 2026-12-28. Status: initial working implementation + controlled benchmark.
This is an incremental first milestone, not a claim of mature-app/competitor superiority.

## Deliverables and file paths

| Deliverable | Files | What works |
| --- | --- | --- |
| Identity/session profiles | `app/intelligence.py`, `app/intelligence_api.py` | Additive `identity_profiles` table; CRUD API `/api/targets/{id}/identity-profiles`; name, role, tenant, headers, cookies, notes; exposed to agents via `applicationIntel.identityProfiles` context packet |
| Application Intelligence Graph v1 | `app/intelligence.py`, API `/api/targets/{id}/application-graph` + `.../ingest-openapi` | Additive `app_nodes`/`app_edges` with kind, properties, source, confidence (`observed`/`inferred`), evidence_action_id; deterministic OpenAPI ingest creates component/auth/operation/resource nodes and exposes/uses_auth/operates_on/addresses_object/requires_auth edges |
| Structured hypothesis/investigation engine | `app/intelligence.py`, API `.../investigations/generate`, `.../investigations` | Additive `investigations` with fingerprint dedupe, category, component, identity, objectRef, weakness, evidence, assumptions, expectedSecure, expectedVulnerable, testPlan, verificationCriteria, priority, confidence, infoGain, status, history. Deterministic generators: object authorization/IDOR, business-logic/write state transitions, auth differential, identity/role/tenant matrix, cross-interface chain consistency |
| Relationship-aware coverage | `app/intelligence.py`, API `.../coverage-intelligence` | Additive `coverage_cells`: operations/resources/components/auth/workflows/objects/identities/roles/tenants/hypotheses/investigations/invariants with discovered→mapped→tested→verified statuses; refreshed after ingest/generate/verify |
| Independent verification v1 | `app/intelligence.py`, API `POST /api/investigations/{id}/verify` + `GET .../verifications` | Additive `verification_records`; deterministic classification: `confirmed` requires assertion passed + reproducible + artifact hash; `probable` assertion passed without reproducibility/hash; `rejected` assertion failed; otherwise `inconclusive`. No LLM assertion can confirm by itself |
| Controlled benchmark | `benchmarks/run_benchmark.py` | Local mock application with 4 hidden ground-truth bugs (IDOR, BFLA/viewer delete, stateful unpaid refund, tenant isolation members) + OpenAPI spec; runs baseline anonymous endpoint scanner and upgraded profile+graph+hypothesis+verification pipeline |
| Tests | `tests/test_intelligence.py` | Profile CRUD; graph ingest; deterministic generation + dedupe; required hypothesis fields; coverage dimensions; confirmed/probable/rejected/inconclusive verification; API CRUD/generate/verify; benchmark assertions |
| Agent integration | `app/engine.py` | Each agent step payload includes compact `applicationIntel` context (identity profiles, graph summary, top investigations, coverage) with system instruction to test multi-identity/ownership/workflow hypotheses |

## Controlled before/after result

Run: `python benchmarks/run_benchmark.py`

- Ground truth vulnerabilities: 4
- **Baseline (endpoint/status scanner, no identities/app graph)**: 3 routes seen, 0 identities, anonymous protected request = 401, **0 confirmed findings**.
- **Upgraded (identity profiles + graph + generated investigations + deterministic probes + verification)**:
  - 15 structured investigations generated (deduped)
  - **4/4 ground-truth vulnerabilities confirmed** (recall 1.0)
  - 1 negative-control probe rejected (precision 0.8 including the negative control)
  - coverage dimensions populated: auth, components, hypotheses, identities, invariants, investigations, operations, resources, roles, tenants

Scope caveat: this benchmark measures the graph/generation/verification/coverage modules on a known local lab. It is **not** evidence of mature-application or competitor superiority; those require the hidden benchmark suite and differential runs.

## Test evidence (local)

- `tests/test_intelligence.py`: **4 passed**
- `tests/test_intelligence.py tests/test_api.py tests/test_config.py`: **51 passed** (1 warning)
- `python -m py_compile app/intelligence.py app/intelligence_api.py app/api.py app/engine.py benchmarks/run_benchmark.py`: OK

## Remaining gaps after this milestone

1. App graph ingest currently supports OpenAPI + identity profiles; browser/JS/runtime/source extraction and discrepancy records are not yet wired into the graph.
2. Hypothesis generators cover object authz, write business-logic, auth differential, role/tenant matrix and resource cross-interface chain; workflow precondition/postcondition graphs, invariant DSL, source-runtime, and app-change diffing are next.
3. The benchmark's HTTP probes are deterministic scripted probes for the controlled app, not an autonomous probe planner; need generic probe executor from investigation `testPlan`/assertions.
4. Engine prompts expose the app graph/investigations but agents cannot yet write graph/investigation actions directly via step schema (only API/benchmark currently); add agent actions next.
5. Coverage is module-level relationship coverage; full coverage-driven task generation and completion gating not yet tied into engine termination.
6. Source-to-runtime analysis, vulnerability-chain graph reasoning, app-change snapshots, mature-app benchmark suite, competitor benchmark and model routing remain for subsequent milestones.
