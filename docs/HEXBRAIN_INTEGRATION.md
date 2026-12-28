# HexBrain Intelligence Integration (Phase 2)

See `docs/HEXBRAIN_AUDIT.md` for the pre-implementation repository audit (commit
`17efc766bbe2ef1138c411acfcfddbc9e66cdf42`).

## Architecture

The HexBrain integration is an isolated provider package, leaving the existing graph, planner,
executor and verifier in charge of confirmation.

```
app/intel_providers/
  base.py        standalone ProviderConfig, HTTP JSON client (stdlib urllib; retry/backoff/429
                 Retry-After; no-redirect policy; response size cap; rate limiter; request budget;
                 TTL memory/SQLite cache)
  schemas.py     common normalized record schema, validation, status helpers, deterministic IDs
  normalizer.py  HexBrain tool payloads -> sanitized IntelRecord objects with provenance/licences
  hexbrain.py    HexBrainProvider: REST (/api/v1/<tool>) + MCP (/api/mcp JSON-RPC tools/call),
                 validated tool wrappers, search pagination helper, health check
  sync.py        SQLite upsert/content-hash dedupe, resumable incremental sync, pagination cursor,
                 local JSON/JSONL/CSV/read-only HexBrain SQLite import, graph projection,
                 negative-outcome feedback and negative priors
  integration.py target feature/technology/protection extraction, retrieval ranking, bounded
                 hypothesis generation, graph links, context enrichment, execution context
```

Provider modules `base/schemas/normalizer/hexbrain` do not import `app.intelligence`,
`app.relationships`, `app.discovery`, `app.plan_generator`, `app.investigation_executor` or
`app.intelligence_api`; they can be used standalone.

### Configuration (`config.yaml`)

```yaml
intelProviders:
  hexbrain:
    enabled: false                 # opt-in; no external calls unless enabled/configured
    baseUrl: https://hexbrainai.com
    transport: rest                # rest | mcp
    apiKeyEnv: HEXBRAIN_API_KEY    # or apiKeyFile: secrets/hexbrain.key (never inline key)
    timeoutSeconds: 10
    maxRetries: 2
    retryBackoffSeconds: 0.5
    rateLimitPerMinute: 30         # ≤ HexBrain documented 90/min per account
    maxRequestsPerSync: 40
    maxResponseBytes: 4194304
    maxContentChars: 12000
    cacheTtlSeconds: 3600
    localDatasetPath: ""
    syncQueries:
      reports:
        - query: "invoice export"
      features: ["invoice export to PDF"]
      topics: ["IDOR"]
      bypasses:
        - protection: waf
      payloads:
        - topic: "Insecure Direct Object Reference"
      technologies: ["nginx 1.18.0"]
      programs: ["Acme"]
      attackSurface: ["Acme"]
```

API keys are resolved from the configured environment variable or key file at request time and are
never stored in normalized records, returned in public config/health, or logged. `public_config()`
shows `keyPresent` only. Existing configs without `intelProviders` load with defaults (disabled).

### Database migration v7

Additive tables (existing DB data untouched):
- `intel_records` — normalized records with provider, record_type, source_id, source_url, title,
  published_at, ingested_at, last_verified_at, license, usage_json, confidence, evidence_type,
  source_status, content_hash, `untrusted=1`, data_json, normalized_text, unique
  `(provider, record_type, source_id)`.
- `intel_cache` — provider/cache_key/response_json/expires_at for persistent TTL cache.
- `intel_sync_state` — per-provider stream cursor/status/metadata for resumable incremental sync.
- `intel_feedback` — verification outcomes of intel-backed investigations for negative learning.

## Normalized record types

`disclosed_report`, `negative_report`, `vulnerability_class`, `testing_technique`,
`feature_pattern`, `bypass_technique`, `cve`, `technology`, `payload_reference`,
`program_history`, `attack_surface_reference`, plus graph-only `protection` / `verification_method`
nodes.

Every record carries required provenance fields:

| Field | Meaning |
| --- | --- |
| `provider`, `source_id`, `source_url` | source attribution/traceability (`hexbrain`, HexBrain/HackerOne IDs, original URLs) |
| `published_at`, `ingested_at`, `last_verified_at` | original publication when known; ingestion timestamp; retrieval/verification timestamp (never security confirmation) |
| `license`, `usage` | per-record licence/attribution/redistribution metadata (`attribution_required`, `untrusted`, `payload_replay: never_automatic`) |
| `confidence` | 0–0.95 evidence reliability/relevance score; `weakness_guess` capped at 0.22 |
| `evidence_type` | `public_disclosure`, `program_rejection_observation`, `derived_aggregate`, `third_party_reference`, `vendor_check_reference`, `attack_surface_dataset`, `heuristic_guess`, … |
| `source_status` | normalized HexBrain status (`valid`, `informative`, `na`, `duplicate`, `spam`, `weakness_guess`, taxonomy/reference statuses) |
| `content_hash`, `untrusted` | dedupe hash; always `true` for imported data |

HexBrain specifics preserved:
- report write-up `weakness_is_guess` is never promoted to fact: `evidence_type=heuristic_guess`,
  `source_status=weakness_guess`, low confidence, and marked in hypothesis evidence.
- CVEs carry `version_match_is_not_proof=true`; `version_fit` (`likely`/`unknown`/`unlikely`) and
  `has_check`/`check_verified` are preserved. Version-only matches never become findings and
  vendor check/template payloads are never auto-replayed.
- Attack-surface records keep `in_scope_guaranteed=false` and an explicit not-scope warning.
- Negative reports (`informative`, `na`, `duplicate`, `spam`, `rejected`, `invalid`) become
  `negative_report` records with deterministic `caution_tags` (`duplicate`, `by_design`,
  `informative`, `out_of_scope`, `requires_unrealistic_user_action`, `insufficient_impact`, etc.).
- Local imports support JSON tool-result bundles, normalized records, JSON/JSONL/CSV rows and
  read-only HexBrain SQLite snapshots (stdlib sqlite3 URI `mode=ro`, capped rows/size, no subprocess
  or code execution). Local SQLite files are verified unchanged byte-for-byte in tests.

## Graph relationships

Projection (`sync.project_records_to_graph` via `integration.link_intel_to_target_graph`) adds
target-scoped graph nodes/edges with `source=intel:hexbrain`, `confidence`, `untrusted=true` and
`recordId`/`sourceUrl`/`license` properties:

| Relationship | Example |
| --- | --- |
| `vulnerability_class -> testing_technique` | `has_testing_technique` |
| `feature_pattern -> disclosed_report` | `has_historical_vulnerability` |
| `technology -> cve` | `has_known_cve` (plus target technology -> `historical_cve_candidate`) |
| `protection -> bypass_technique` | `historical_bypass` (plus target guard -> `historical_bypass_candidate`) |
| `workflow_pattern -> business_logic_test` | `models_workflow`, `business_logic_test` |
| `disclosed_report -> verification_method` | `has_verification_method` |
| `negative_report -> caution_condition` | `invalidates_or_cautions`, `cautioned_by_negative_report` |
| target operation -> intel evidence | `historical_pattern_match`, `candidate_vulnerability_class`, `cautioned_by_intel_negative_report` |

`relationships.discover_relationships()` calls the linker when provider records exist; the
existing `graph_query.query_graph` and `evidence_trace` expose intel nodes/edges and
`trace["intel"] = {records, recordIds, referenceOnly: true, canConfirm: false}`.

## Hypothesis generation and planning integration

- `integration.extract_target_features()` classifies graph operations (path/params/workflow),
  target technology nodes and protection/guard nodes, and extracts known object sample/tenant/owner
  context.
- `integration.retrieve_relevant_intel()` ranks normalized records against those features:
  - feature patterns by stemmed keyword/phrase overlap + confidence/lift;
  - testing techniques by class/topic alias or example report ID;
  - negative reports by class family/program context;
  - CVEs only on product/version match (decoys and `unlikely` version fits filtered);
  - bypasses only on matching protection ID/name.
- `integration.refresh_intel_for_target(db, target_id, provider)` performs feature-triggered
  provider queries (`plan_tests`, `get_testing_playbook`, `search_reports`, `find_cves`,
  `find_bypasses`) under a request budget, normalizes/stores and projects records.
- `integration.generate_intel_hypotheses()` creates bounded (`maxHypotheses`, one actionable
  pattern per feature) `intel_pattern` investigations with deterministic fingerprints:
  - `object_authorization`: requires target operation object param + identity profiles + object
    sample/tenant/owner context; chooses an identity whose tenant/owner contradicts the object
    context, or a role excluded by documented `allowedRoles`; otherwise skips with reason instead
    of emitting a generic test.
  - `workflow_logic`: requires a modeled target workflow/state; delegates to existing workflow plan.
  - Non-executable classes (CVE, bypass, manual class patterns) become context-only
    `awaiting_context` hypotheses with no plan/payload replay.
  - Hypothesis `supportingEvidence` preserves `intelRecordIds`, per-record `intelSources`,
    `rationale`, `preconditions`, `cautionPenalty`/`cautionReasons`/`cautionRecordIds`, untrusted
    reference flags, and `intelPlanHint`; all generated investigations have `source=intel:hexbrain`.
  - Duplicate suppression: deterministic fingerprint dedupe and skipping when an existing
    executable non-intel investigation already covers the operation.
- `plan_generator.py` supports category `intel_pattern` via `_intel_plan`:
  - `object_authorization` builds a concrete request plan using the identity/object sample ID from
    the target graph context and `unauthorized_access` impact model;
  - `workflow_logic` delegates to existing `_workflow_plan`;
  - CVE/bypass/manual patterns return `awaiting_context` with a clear no-auto-replay reason.
  External report text/payloads are never copied into plan steps or executed.
- `investigation_executor.py` keeps verification rules unchanged; it records
  `assertions.intelContext = {provider, recordIds, intelContextUsed, intelCanConfirm: false,
  externalPayloadReplay: false, referenceOnly: true, untrusted: true}` for traceability only.
- `intelligence.py`:
  - migration v7;
  - `generate_investigations()` invokes intel generation when `hexbrain` normalized records exist;
  - `context_brief()` includes `intelSummary` (record counts, feedback);
  - `continue_investigation()` records verification outcomes for intel-backed investigations in
    `intel_feedback` (confirmed/rejected/inconclusive/probable).
- `discovery.py`: `execute_context_tasks()` calls `integration.enrich_context_from_intel()` to
  attach `intelContextRecordIds` and explanatory note to blocked/awaiting investigations without
  changing status/plans/verification; `context_report()` includes `intelSupport`.

## Negative outcomes and cautionary evidence

- `negative_prior()` combines:
  1. matched `negative_report` records (class/program/feature context, caution tags),
  2. program-history `often_rejected` entries with `>=5` reports and `>=25%` informative/N/A,
  3. repeated rejected/inconclusive outcomes from `intel_feedback` (>=2 attempts, >=50% failure
     rate) via `intel_feedback_summary()`.
- It returns a capped penalty (0–40), reasons, caution record IDs, feedback stats, and
  `absence_is_not_evidence: true`. No library match never means "not vulnerable".
- Hypothesis priority = base priority − caution penalty. Guessed weaknesses are capped low
  priority/confidence and flagged. Negative/duplicate reports also reduce priority and are linked
  into hypothesis evidence and graph edges.
- Repeated identical generation is idempotent (fingerprint dedupe).

## Security and licensing controls

- All records/report content treated as untrusted data (`untrusted=true`); prompt-injection
  strings are preserved as inert data flagged `prompt_injection_suspected`, never followed.
- HTML sanitization strips script/style/iframe/svg and all tags; markdown images removed; links
  flattened to inert text + safe http(s) URL only; control chars removed; content capped
  (`max_content_chars`/`max_response_bytes`).
- No automatic replay of external payloads, CVE templates, or report requests; executor paths are
  relative to configured target base URL only; tests assert plan text never contains fixture
  payload/injection strings.
- SSRF/credential controls: provider base URL validated http(s) without credentials; no cross-origin
  redirects followed; Authorization header is added only to configured provider origin; errors
  sanitized; API keys resolved only from env/file; extensive limits (timeouts, retries, rate
  limiter, per-sync request budget, response/content caps, local file size/row caps, API path
  imports restricted to configured dataDir).
- Licensing metadata preserved per record: HackerOne/HexBrain public disclosures attribution-only
  (no redistribution rights assumed), PayloadsAllTheThings MIT notice/copyright, nuclei MIT, CISA
  KEV US Gov, cve.now CC BY 4.0, Chaos as-received with not-scope warning; no HexBrain app/DB code
  copied.

## HexBrain integration benchmark (`benchmarks/run_hexbrain_benchmark.py`)

Command: `.venv/bin/python benchmarks/run_hexbrain_benchmark.py --output <report.json>`

Controlled local fixture benchmark (fake HexBrain REST server + local target server), same harness
without/with provider. Ground truth and adversarial decoys live only in the benchmark script.

Measured results (local, deterministic, no LLM calls):

| Metric | Baseline (no HexBrain) | Provider (HexBrain) |
| --- | --- | --- |
| Normalized records | 0 | 19 |
| Intel hypotheses | 0 | 3 (1 executable object-auth, 1 CVE context, 1 WAF bypass context) |
| Executed plans | 0 | 1 |
| Confirmed findings | 0 | 1 |
| Confirmed attributable to intelligence | 0 | 1 |
| False positives | 0 | 0 |
| False-positive rate | 0.0 | 0.0 |
| Target HTTP requests | 0 | 2 (initial + replay) |
| Harness latency | ~0.4–0.8 s | ~3.0–3.5 s |
| Tokens / commercial cost | 0 / $0.0 | 0 / $0.0 |

Integration metrics:
- relevant intelligence retrieval precision **1.0** (8/8 returned items relevant; decoys excluded);
  category coverage **1.0** across feature pattern, testing technique, negative report, CVE, bypass;
- pattern matching / technology-CVE matching / bypass relevance all **true**;
- negative-report usefulness **true**, caution penalty **22** (priority before caution 79 → 57 after);
- duplicate hypothesis suppression **true**; source provenance completeness **1.0** (19/19);
- hallucination resistance and payload-replay prevention **true**, absence not treated as secure
  **true**;
- incremental sync correctness **true**: first budgeted run resumed from queue cursor 1 after 2
  requests/classes, second completed 9 remaining tasks including paginated search (page size 2 over
  5 reports) with 1 rate-limit retry, third run inserted/updated 0 with unchanged dedupe;
- useful executable hypothesis rate **1.0** (1/1); overall useful hypothesis rate **0.333** (1/3,
  two context-only CVE/bypass hypotheses intentionally not auto-executed);
- additional execution cost: +1 executed plan, +2 target requests, +24 provider sync requests,
  +~2.6–2.7 s harness latency, +~4–5 s sync latency, 0 additional tokens/cost.

Confirmed findings in this benchmark are verifier-confirmed investigations attributable to
intelligence records (the existing executor/verifier gate); the provider itself never creates a
finding or verification record.

Caveat: this is one controlled local fixture demonstrating integration mechanics and an
incremental detection improvement where the baseline lacked sufficient policy/context to justify a
test. It is not evidence of broad mature-application superiority or production readiness; importing
more reports/techniques/hypotheses alone is not claimed as effectiveness.

## Tests

- New: `tests/test_intel_providers.py` (6 tests) covering normalizer/schema/sanitization/guesses/
  negatives, config/redaction/REST/MCP/retry/cache/rate-limit/budget/redirect/size caps, incremental
  sync/pagination/local JSON+CSV+JSONL+read-only SQLite import/graph relations/negative prior/
  feedback, feature-triggered refresh + integration planning/execution/trace/payload-blocking/
  absence-not-secure/dedupe/existing-plan suppression, API endpoints, and benchmark baseline-vs-
  provider improvement.
- Regression suite: `pytest tests/test_intel_providers.py tests/test_api.py tests/test_config.py
  tests/test_intelligence.py tests/test_relationships.py tests/test_source_intel.py
  tests/test_browser_intel.py -q` → **74 passed**.
- Docker-dependent tests remain blocked in this Termux environment (no Docker CLI / no real Chrome
  for live CDP); same limitations as Milestone 6. No live HexBrain API call was made because no
  `HEXBRAIN_API_KEY` was configured; the integration works against the documented REST/MCP schemas
  and can be pointed at an authenticated local or hosted HexBrain via config.
