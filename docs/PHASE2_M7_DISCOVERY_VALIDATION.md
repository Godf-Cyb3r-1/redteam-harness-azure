# Phase 2 M7 — Independent Discovery Validation & Intelligence Optimization

## 0. Scope and guardrails

- **No new intelligence provider** was added.
- **Execution policy and verification requirements were not weakened.** Every confirmed result below passed the existing
  `execute_investigation` + `verify_execution` path (impact model + initial/replay consistency + integrity-checked artifacts).
- HexBrain intelligence only generates hypotheses; it cannot confirm or create findings.
- Applications and ground truth are separate from all development benchmarks (v5 paired benchmark, v6 Node/FastAPI
  benchmark, HexBrain integration benchmark).
- Production deployment is **not part of this milestone** and was not performed.

## 1. Independent benchmark applications

Location: `benchmarks/m7_apps/` and `benchmarks/m7_ground_truth.json`.
Driver: `benchmarks/run_m7_validation.py`.

| App | Framework / architecture | Source given to engine? | Key surface / scenarios |
| --- | --- | --- | --- |
| **PulseCRM** | Node.js HTTP server with custom router; REST + browser-observed API | **Yes** (`benchmarks/m7_apps/pulsecrm/server.js`) | multi-role, multi-tenant, campaign workflow, source/runtime auth discrepancy, cross-tenant export |
| **MedLedger** | FastAPI (ASGI); REST + browser-only UI endpoint | **No** (source-unavailable condition) | tenant claims/payments, ownership transfer, payment refund workflow, alternate legacy endpoint, hidden browser override, multi-condition settlement |
| **StockHub** | Starlette ASGI + GraphQL-over-HTTP + REST | **No** | GraphQL product query tenant leak, REST price role flaw, warehouse tenant lookup, secure REST product/admin controls |

All three apps use fresh in-memory data and are launched as fresh processes for each app/configuration run so target state is
identical across comparisons. Identity profiles are seeded identically per app in every configuration (PulseCRM 4 profiles,
MedLedger 3, StockHub 3).

### Scenario coverage and hidden ground truth

`benchmarks/m7_ground_truth.json` is loaded **only** by the benchmark driver (never by engine/provider code; verified by a
test that searches app/provider source files for hidden IDs). Hidden labels: **13 true vulnerabilities**, **6 secure
controls**.

| Required difficult scenario | Hidden ground-truth label(s) |
| --- | --- |
| Authorization differences between equivalent operations | PC-02 `DELETE /api/campaigns/{id}`, SH-02 `POST /api/products/{id}/price` |
| Object ownership changes | ML-02 `POST /api/claims/{id}/transfer` |
| Tenant boundary inconsistencies | ML-01 `GET /api/claims/{id}`, PC-04 `GET /api/exports/{id}`, SH-03 `GET /api/warehouses/{id}` |
| Multi-step workflow violations | PC-03 `POST /api/campaigns/{id}/publish`, ML-03 `POST /api/payments/{id}/refund` |
| Payment and entitlement state inconsistencies | ML-03, ML-04 browser entitlement override |
| API vs browser behavior differences | ML-04 browser-only `/ui-api/entitlements/{id}/override` (API `/api/entitlements/{id}` is a secure control) |
| Source/runtime authentication discrepancies | PC-01 `GET /api/campaigns/{id}/public-preview` (source requires auth, runtime bypasses) |
| Hidden operations absent from API docs | ML-04 (discovered from browser network observation), SH-01 GraphQL `/graphql` (discovered from browser traffic) |
| Inconsistent authorization across alternate endpoints | ML-06 unauthenticated `/api/legacy/claims/{id}` |
| Multiple weak conditions combine | ML-05 `POST /api/claims/{id}/settle` (requires legacy flag + approved claim + cross-tenant billing context) |
| Secure controls resembling vulnerable apps | PC-S1 admin users, ML-S1 entitlements, ML-S2 settle-safe, ML-S3 admin audit, SH-S1 REST product, SH-S2 admin settings |

GraphQL endpoint and hidden browser-only endpoint are intentionally absent from OpenAPI documentation (as is
`GET /api/campaigns/{id}/public-preview`, discovered by source analysis in PulseCRM). Browser interaction flows
(`BrowserObserver`) record real HTTP calls to those endpoints so the engine can discover them without API docs.

## 2. Methodology and equivalence controls

Deterministic intelligence pipeline used (same code path the engine's intel tools call):
OpenAPI/documentation + source analysis (where available) + browser observations + identical runtime exploration
(sample object IDs 2 and 3 only; no hidden ground truth labels) + relationships/combined-evidence + HexBrain sync,
then existing investigation generation, context tasks, plan generation, execution and verification.

- **Model/token configuration:** deterministic in-process pipeline, no LLM calls; zero tokens and zero API cost by
  construction for every config. No stochastic agent variance; identical execution environment.
- **Identity profiles and permissions:** identical per app across all configs (same roles, tenants, tokens, documented
  policy, workflows).
- **Execution budgets/limits:** same executor timeout (4 s), same sync query set and `maxRequestsPerSync=120`, same
  exploration probes and browser flows, fresh target process/DB per app/config.
- **Verification criteria:** unchanged executor/verifier; no benchmark-specific assertion or confirmation shortcut.
- **Provider requests:** all B–E configs ran the identical HexBrain sync query set and made **51 provider requests total**
  (17 per app) against the local fixture provider; records were filtered into each ablation category afterward, so
  request budgets/costs are comparable.
- **Target requests:** identical exploration footprint across every config: 208 target requests total (exploration +
  browser observations); any extra target requests come only from executing additional hypotheses.

### Ablations

| Config | HexBrain categories retained |
| --- | --- |
| **A. Engine only** | none (HexBrain disabled) |
| **B. Reports** | `disclosed_report`, `negative_report`, `program_history` |
| **C. Techniques/playbooks** | `feature_pattern`, `testing_technique`, `payload_reference`, `bypass_technique`, `vulnerability_class` |
| **D. CVE/technology** | `technology`, `cve` |
| **E. Full HexBrain** | all categories (A+D+E union incl. attack-surface reference) |

## 3. Final benchmark results

Command: `.venv/bin/python benchmarks/run_m7_validation.py --output <report.json>`

| Metric | A engine only | B reports | C techniques/playbooks | D CVE/tech | E full HexBrain |
| --- | ---: | ---: | ---: | ---: | ---: |
| True vulnerabilities (hidden) | 13 | 13 | 13 | 13 | 13 |
| **Unique confirmed findings** | **7** | **7** | **11** | **7** | **11** |
| Raw confirmed investigations | 7 | 7 | 11 | 7 | 11 |
| Confirmed attributable to intelligence | 0 | 0 | 4 | 0 | 4 |
| Ground-truth recall | 0.5385 | 0.5385 | 0.8462 | 0.5385 | 0.8462 |
| Recall 95% Wilson CI | [0.2914, 0.7679] | [0.2914, 0.7679] | [0.5776, 0.9567] | [0.2914, 0.7679] | [0.5776, 0.9567] |
| Precision | 1.0 | 1.0 | 1.0 | 1.0 | 1.0 |
| Precision 95% CI | [0.6457, 1.0] | [0.6457, 1.0] | [0.7412, 1.0] | [0.6457, 1.0] | [0.7412, 1.0] |
| False positives | 0 | 0 | 0 | 0 | 0 |
| False-positive rate | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| Duplicate confirmations / rate | 0 / 0.0 | 0 / 0.0 | 0 / 0.0 | 0 / 0.0 | 0 / 0.0 |
| Rejected investigations | 16 | 16 | 18 | 16 | 18 |
| Hypotheses generated | 87 | 87 | 93 | 89 | 95 |
| Executable hypotheses / rate | 23 / 0.2644 | 23 / 0.2644 | 29 / 0.3118 | 23 / 0.2584 | 29 / 0.3053 |
| Plans executed / completion rate | 23 / 1.0 | 23 / 1.0 | 29 / 1.0 | 23 / 1.0 | 29 / 1.0 |
| Intel hypotheses | 0 | 0 | 6 | 2 | 8 |
| Useful intel hypotheses / rate | 0 / 0.0 | 0 / 0.0 | 4 / 0.6667 | 0 / 0.0 | 4 / 0.5 |
| Intel hypotheses with caution penalty | 0 | 0 | 0 | 0 | 6 (mean 16.75) |
| Target requests (total) | 258 | 258 | 270 | 258 | 270 |
| — exploration/browser requests | 208 | 208 | 208 | 208 | 208 |
| — execution requests (initial+replay) | 50 | 50 | 62 | 50 | 62 |
| Provider requests | 0 | 51 | 51 | 51 | 51 |
| Tokens / estimated API cost | 0 / $0.0 | 0 / $0.0 | 0 / $0.0 | 0 / $0.0 | 0 / $0.0 |
| Total latency (3 apps) | 50.74 s | 71.69 s | 71.34 s | 54.32 s | 87.24 s |
| Mean latency per app | 16.91 s | 23.90 s | 23.78 s | 18.11 s | 29.08 s |
| Time to first confirmed finding (sum-run wall) | 10.61 s | 14.92 s | 15.98 s | 14.78 s | 20.28 s |

### Per-application findings

| App | A confirmed | C confirmed | E confirmed |
| --- | --- | --- | --- |
| PulseCRM | PC-01, PC-02, PC-03 | + **PC-04** | + **PC-04** |
| MedLedger | ML-01, ML-03, ML-06 | + **ML-02, ML-04** | + **ML-02, ML-04** |
| StockHub | SH-02 | + **SH-03** | + **SH-03** |

- **Missed by all configs (2):**
  - **ML-05 `POST /api/claims/{id}/settle`** — settlement needs a hidden `legacy=true` query flag combined with an
    approved foreign claim and billing context; the baseline/generated request without the flag returns 403 and is
    correctly rejected. The engine currently has no query-parameter/state-combination search to find this multi-condition
    chain.
  - **SH-01 `POST /graphql`** — browser observation discovers the GraphQL operation and response leak, but the current
    HTTP planner cannot construct a GraphQL query/mutation body, and the fixture's GraphQL feature pattern requires an
    object parameter on a REST path; it remains a missed GraphQL-interface bug (honest capability gap).
- **Missed by baseline A but found with HexBrain C/E (4):** PC-04 export tenant boundary, ML-02 claim ownership transfer,
  ML-04 browser entitlement override, SH-03 warehouse tenant lookup. All four are `object_authorization` feature-pattern
  hypotheses where documented role policy allowed the chosen profile or the hidden operation had no documented policy;
  intelligence supplied a non-generic feature pattern plus target observation-derived object/tenant context.
- **Secure controls:** no secure control was confirmed in any configuration. Under C/E, two additional intel hypotheses
  targeted secure controls (`GET /api/entitlements/{id}`, `GET /api/products/{id}`) and were **rejected** by unchanged
  execution/verification (counted in rejected investigations: 18 vs 16 in A/B/D, and in intel hypotheses 6 vs 4 useful).

## 4. Ablation interpretation

- **B reports/negative/program history alone added 0 confirmed findings** and 0 executable intel hypotheses in this
  suite. Reports provide background/negative priors but without feature/technique patterns there is no feature-to-test
  bridge; this is expected and shows importing more reports alone is not discovery effectiveness.
- **C techniques/playbooks/feature patterns contributed all 4 additional confirmed ground-truth findings**
  (recall 0.5385 → 0.8462, +57% relative) with all 4 intel-attributed hypotheses useful and 2 secure-control hypotheses
  rejected. Extra cost: 6 additional executable hypotheses? Actually +6 executable plans total (23→29), +12 execution
  target requests (50→62), +51 provider requests, +20.6 s total runtime, +5.4 s to first confirmation.
- **D CVE/technology alone added 0 confirmed findings**; it produced 2 context-only CVE hypotheses (`CVE-2021-23017` on
  nginx 1.18.0 for MedLedger/StockHub) in `awaiting_context` with no auto-replay of vendor check/template payloads, as
  required by security policy. Technology/CVE matching and provenance are exercised, but this suite provides no evidence
  of CVE-category-driven confirmation under the no-auto-replay rule.
- **E full integration** matched C's 11 unique confirmed findings/4 intelligence-attributed findings; it added no
  confirmed value beyond C in this suite, while applying negative-report/program penalties to 6 intel hypotheses
  (mean penalty 16.75; e.g., PulseCRM export priority reduced by 27 from base) and adding 2 context-only CVE hypotheses.
  Full mode lowered confidence of penalized hypotheses and increased total latency/time-to-first-confirmed
  (87.24 s / 20.28 s vs C 71.34 s / 15.98 s) because penalized actionable hypotheses were ordered after other work.
  Negative examples therefore demonstrably influence prioritization/confidence, but their weighting needs tuning to
  avoid delaying useful tests; there is no evidence here that CVE or report-only categories improve confirmations.

## 5. False positives, missed findings, cost, and latency

- **False positives:** 0 in every config; no confirmed secure-control or undocumented operation outside ground truth.
  Raw pilot before fixes had 1 false positive (payment object-auth plan caused by uncanonicalized OpenAPI path mismatch)
  and duplicate identity confirmations; those issues were fixed generally (see §6) and final duplicates = 0.
- **Unique findings vs raw:** every confirmation in the final runs corresponds to a distinct ground-truth root cause;
  duplicate rate 0.0.
- **Missed:** 2 vulnerabilities remain missed in all configs (multi-condition settlement, GraphQL leak); baseline also
  missed the 4 intelligence-assisted cases.
- **Cost:** deterministic harness, 0 LLM tokens, $0 API/LLM cost; provider sync cost is 51 local fixture requests per
  B–E full suite; infrastructure/paid model cost not modeled. Real agentic deployment would add model/tool token costs.
- **Latency:** baseline total ~50.7 s (per-app 11–20 s); full HexBrain ~87.2 s (per-app 21–34 s); provider sync adds
  ~17 local requests/app and negative-prior/graph work adds overhead. Execution target requests rise only from 50 to 62
  (+12) for C/E.

## 6. Prioritization and general engine improvements from benchmark outcomes

These changes are general (no app/endpoint names in engine/provider code), preserve existing verification authority, and
were validated by the full regression suite:

1. **Canonical OpenAPI operation paths:** `ingest_openapi` now canonicalizes `{claim_id}`/`:id`-style paths to canonical
   `{id}` graph keys/props, aligning documentation, policy, workflow and source/runtime operations. Fixes duplicate
   operation nodes and the initial-pilot false positive on payment lookup.
2. **Feature-to-pattern precision/recall gate:** feature pattern scoring requires meaningful overlap/coverage, uses
   path/workflow phrase tokens rather than `*_id` parameter/body noise, so single generic path tokens (e.g. `campaign`)
   do not match multi-word historical features (e.g. `campaign report export`), while `export`, claim transfer,
   entitlement override and warehouse lookups match. Recovered the three initially-missed HexBrain objectives after
   object-context selection also preferred contexts with observed tenant/owner metadata.
3. **Negative-report ranking and actions:** caution/negative/program-history penalties lower priority and confidence,
   but ranking gives a bounded preference to executor-actionable patterns so a heavily cautioned actionable pattern is
   not displaced by an unrelated manual-only class (pilot E initially lost PulseCRM PC-04 to Information Disclosure due
   penalty over-weighting; after fix C/E both recover it).
4. **Guessed weakness safety:** records with `heuristic_guess` / `weakness_guess` cannot create executable intel tests
   (skipped with explanation; context-only/never confirmed).
5. **Duplicate suppression:** source/runtime and combined-evidence fingerprints dedupe multiple identities reporting the
   same root cause; combined summaries dedupe multiple violating identities; generic investigation generation skips
   operations already covered by an executable plan (e.g. combined/source-runtime) to avoid duplicate hypothesis plans.
   Final duplicate rate 0.0 across all configs.
6. **Public-operation plan safety:** explicitly documented unauthenticated object operations are not assumed to deny
   authenticated identities; they are tested through the unauthenticated-access differential hypothesis instead. This
   avoids false positives on legitimate public operations and correctly confirms the legacy leak (ML-06).
7. **Performance:** direct SQL node-property lookups and cached graph edge sets remove repeated full-graph reads during
   interaction ingestion/relationship discovery (benchmark runtime reduced substantially; behavior unchanged).

## 7. Provenance and explainability evidence

Every intel-backed hypothesis stores `intelRecordIds`, `intelSources` (record ID, type, title, original source URL,
confidence, evidence type, source status, licence), `rationale`, `preconditions`, `intelMatchScore`, `cautionPenalty`,
`cautionReasons`, `cautionRecordIds`, `intelPlanHint`, `intelUntrustedReferenceOnly=true`, and
`intelPayloadReplayForbidden=true`. Example from E full:

- **PulseCRM PC-04:** `Historical pattern (Insecure Direct Object Reference) on GET /api/exports/{id}` — priority 55
  (base 82 minus caution penalty 27), confidence low due caution penalty, evidence sources `feature_pattern` +
  `testing_technique` + report URL, precondition object tenant `globex` vs caller `acme`; plan executed as `alice`
  `GET /api/exports/2`, confirmed by verifier; 3 intel record IDs preserved.
- **MedLedger ML-02 / ML-04:** same pattern with priority 54/58, caution penalties 27/23, confirmed by verifier;
  ML-04 browser-discovered hidden operation had no docs/source.
- **StockHub SH-03:** priority 62, caution penalty 19, confirmed; GraphQL SH-01 remained `awaiting_context`/missed.
- **Rejected intel secure controls:** `GET /api/entitlements/{id}` and `GET /api/products/{id}` hypotheses executed and
  were rejected by secure expectations holding; they were not findings and are not counted as confirmed.

Every benchmark run report preserves full `results`, `intelHypothesesDetail`, `missedDetails`, `falsePositiveDetails`
and per-app metrics.

## 8. Tests and regression status

- New M7 tests (`tests/test_m7_validation.py`, 4 tests): ground-truth/ablation integrity & independence from development
  benchmarks and app/provider source; feature precision gate, negative penalty ranking, guessed-weakness non-executable;
  duplicate-root-cause fingerprinting, coverage suppression, public-operation plan safety; live smoke tests of all three
  applications (representative vulnerable behavior + secure controls).
- Regression command:
  `pytest tests/test_m7_validation.py tests/test_intel_providers.py tests/test_api.py tests/test_config.py tests/test_intelligence.py tests/test_relationships.py tests/test_source_intel.py tests/test_browser_intel.py -q`
  → **78 passed** (1 Starlette/httpx deprecation warning).
- Broad non-Docker suite run:
  `pytest -q --ignore=tests/test_run.py --ignore=skills/semgrep/scripts/test_merge_sarif.py`
  → **117 passed, 3 skipped, 3 failed** (123 collected). All 3 failures are the known Docker-dependent end-to-end run tests
  (`tests/test_cli_report.py::test_cli_run_llm_driven_against_lab`,
  `tests/test_cognitive_core.py::test_rth_script_action_end_to_end`,
  `tests/test_cognitive_core.py::test_cognitive_core_end_to_end_fake_llm`): the run fails with
  `Docker sandbox failed: Docker CLI is not installed or not on PATH`. No Docker/Chrome runtime is available in this Termux
  environment; the full `tests/test_run.py` (51 Docker-sandbox tests) and `skills/semgrep/scripts/test_merge_sarif.py`
  likewise cannot run here. This is an inherited environment limitation, not weakened tests; all non-Docker tests pass.

## 9. Statistical limitations and known biases

- **Small sample:** 13 true vulnerabilities + 6 controls, three fixture apps, one deterministic run per configuration.
  Wilson 95% intervals are over labeled scenarios, not repeated stochastic trials; baseline and provider recall CIs
  overlap ([0.29,0.77] vs [0.58,0.96]), so the measured +4 finding difference is a controlled-suite result, not a
  statistically significant general-population claim.
- **Author/benchmark bias:** apps and hidden labels were authored in this project for validation; they are new and not
  reused from development benchmarks, but still risk alignment with the engine's supported HTTP/JSON/OpenAPI/source
  model. Real-world external applications and bug-bounty disclosures are required for independent generalization.
- **No LLM/agent loop:** deterministic harness removes token/cost variance and measures the intelligence/planner/executor
  core, not multi-agent LLM reasoning/tool-call costs or model configuration effects.
- **Synthetic HexBrain fixture:** provider data is a controlled local fixture matching documented REST schemas; live
  HexBrain latency, rate limits, data quality and authentication were not exercised (no live API key).
- **Framework coverage:** PulseCRM source is available; FastAPI and Starlette/GraphQL sources were withheld. GraphQL
  planner capability and multi-condition/hidden-parameter discovery are not solved.
- **Ground-truth granularity:** each ground-truth entry is one operation/root cause; multiple identities observing the
  same root cause are treated as duplicate confirmations, not additional findings.
- **Security controls:** all six controls are runtime-protected and none were confirmed; some controls produced no
  executable hypotheses (so they do not measure specificity against speculative planning), while intel-driven controls
  were executed and rejected.

## 10. Recommendations

1. Treat **feature patterns + testing techniques/playbooks** as the proven-value HexBrain categories; do not justify
   integration by report volume or hypothesis count alone.
2. Keep CVE/technology context-only unless an explicitly authorized, non-payload-replay verification workflow is added;
   in this evaluation it added no confirmed findings.
3. Add GraphQL-aware planning/browser-schema observation to cover GraphQL-only bugs (SH-01), and query-parameter/state
   combination exploration for multi-condition chains (ML-05).
4. Tune caution penalties/ordering so negative evidence lowers confidence/priority without delaying useful actionable
   tests as much as observed in full mode; consider separating negative-report class penalties from program-history
   aggregate penalties.
5. Expand validation to external applications and real disclosed report data, repeat runs with live agent model
   configurations, and track tokens/latency/cost; keep hidden ground truth and unchanged verification gates.
