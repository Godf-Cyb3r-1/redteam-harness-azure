# Phase 2 M8.1 — Multi-Condition Reasoning

## Scope and guardrails

- Implemented M8.1 only; M8.2 GraphQL work has not started.
- No new intelligence provider; HexBrain remains optional (all M8.1 tests run with zero
  external intel records).
- No schema migration was necessary; schema stays at v7. Structured conditions/inputs are
  persisted through the existing graph tables (`app_nodes` kinds `condition`/`input` and
  `app_edges` `requires_condition`/`accepts_input`) and investigation/plan JSON.
- Existing verification authority is preserved. The independent verifier remains the only
  component allowed to confirm findings.
- Production deployment was not performed.

## Implementation

### 1. Structured condition/input model (`app/conditions.py`)

- Normalized condition schema: `kind` (`input|state|identity|relation`), `dimension`,
  `field`, optional `in`, `operator`, concrete `value`, `source`, `confidence`, `required`,
  and bounded evidence with provenance (`file`, `line`, `function`, `route`, `method`,
  `snippet`, `interactionId`, `sequenceId`, `policyKey`).
- Normalized input schema: `dimension`/`in` (`query|body|header|path|cookie`), `field`,
  required/type/enum/default/example/observedValues, source/confidence/evidence.
- Sensitive fields and values (passwords, tokens, cookies, API keys, card data, etc.) are
  rejected/redacted rather than persisted as testable conditions.
- Invalid dimensions/operators, missing values, and unprovenanced/inferred required
  conditions are rejected or remain `awaiting_context` during planning.
- Deterministic logical signatures (`condition_signature`, fingerprints) exclude evidence
  strings so repeated observations collapse while changed logic creates a distinct branch.
- Persistence helpers create graph nodes/edges and deduplicated merged operation models.

### 2. OpenAPI input extraction (`app/intelligence.py`)

`ingest_openapi` now records:

- query, body, header, path and cookie parameter metadata including required, type,
  enum, default, example and description;
- nested request-body schema inputs (bounded depth 2, ≤40 inputs) such as
  `payer.tenant_id`, while keeping legacy `bodyFields` as string names for API
  compatibility;
- normalized `inputs` lists with `documented` provenance and graph `input` nodes plus
  operation `accepts_input` edges.

### 3. Source-level condition extraction (`app/source_intel.py`)

- **Python AST first**: handler signature `Query`/`Header`/`Body`/`Path`/`Form`/`Cookie`
  parameters (defaults, enum, required, type), scalar query parameters, path params,
  request body/query/header access aliases, `and`/`in`/comparison condition extraction,
  state fields (`claim["status"]`, `claim.get("status")`), role/tenant/owner fields and
  input fields. `or` branches are only combined when they are equality alternatives on the
  same accessor; negated/OR branches are not guessed.
- **Bounded structural extraction** for JavaScript/TypeScript/Java/PHP: request
  query/body/header access, annotated Java parameters, aliases, literal comparisons and
  PHP request-helper comparisons. Structural parsers are explicitly bounded heuristics,
  not full ASTs.
- Extracted inputs/conditions are persisted on source function/operation properties and
  as condition/input graph nodes with file/line provenance.

### 4. Runtime/browser observation (`app/discovery.py`, `app/browser_intel.py`)

- Interactions record observed query and JSON body input fields (sensitive values
  redacted/skipped), with merge into existing documented inputs as `observedValues`.
- Responses record generic state observations (`status`, `state`, `stage`, `phase`,
  workflow fields, etc.) recursively, plus observed tenant/owner boundary metadata.
- Observed object contexts are stored as `observed_object` graph nodes with samples
  (`sampleId`, tenant, owner, state, path, identity, interaction). They are deliberately
  not stored as legacy `object` sampleIds so existing context-acquisition/compatibility
  behavior stays intact.
- Browser network observations flow through the same pipeline; browser object nodes also
  carry observed tenant/owner/state metadata.

### 5. Multi-condition planning (`app/multi_condition.py`, `app/plan_generator.py`)

- Combining evidenced identity/role constraints, documented/source allowed roles,
  tenant/ownership boundary policy, workflow state conditions, input query/body/header
  conditions and object sample contexts.
- Candidate selection deterministically chooses the best evidenced unauthorized context:
  prefers a clean boundary violation using an allowed role, then other boundary/role
  contexts, requiring matching observed state unless evidenced setup operations exist.
- Plans include `conditionModel` (`conditions`, `activeConditions`, `satisfiedBy` with
  identity/object/inputs/state/violations/boundary policy, signature) and structural
  provenance in supporting evidence.
- Missing evidence returns `awaiting_context` with an explicit reason:
  - no observed object identifier/boundary context;
  - object state does not satisfy a required state condition (and no setup operation);
  - inferred-only condition lacks evidenced provenance;
  - no profile satisfies an evidenced role condition;
  - state condition has no state probe/setup path;
  - conflicting inputs or unsupported operators.
- Existing simple workflow plan shape (`precondition`, `action`, `postcondition`) is
  preserved when no structured conditions exist.
- Setup/cleanup operations from workflow/operation models are supported in plans.

### 6. Safe execution and impact verification (`app/investigation_executor.py`)

- Added generic JSON-path assertions: `json_path_exists`, `json_path_absent`,
  `json_path_equals`, `json_path_not_equals` (dotted paths with `[index]`).
- State impacts use optional `stateField` against parsed precondition/postcondition JSON,
  requiring an actual state change plus a failed secure expectation; raw comparison
  remains fallback when no field is specified.
- M8 multi-condition plans use `strict` impact:
  - unauthorized_access/data exposure no longer falls back to “HTTP 200 + non-empty body”;
    explicit boundary mismatch, markers, evidence JSON paths or sensitive protected
    response fields are required;
  - tenant/ownership violations require foreign boundary values;
  - state transitions require observed pre/post state change.
- Replay verification for M8 plans (`multiCondition` or `fresh-object` replay policy)
  requires impact verification on the replay pass as well as assertion consistency.

### 7. Replay-safe stateful handling

- Executor supports per-step `replay` overrides (path/body/headers/identity) validated as
  relative/safe during plan validation.
- Multi-condition planner selects a second observed object sample with equivalent state
  and boundary relation for the replay pass; if unavailable, replay policy is
  `same-object`, and an irreversible state change on pass 1 that does not reproduce on
  pass 2 becomes `probable` rather than `confirmed`.
- Cleanup operations are also generated with replay overrides when present.

### 8. Condition-aware deduplication and prioritization

- Operation `covered_ops` suppression is bypassed only for structured condition-bearing
  operations, preserving legacy duplicate suppression while allowing deeper
  multi-condition plans.
- Hypothesis weaknesses include the condition signature; supporting evidence stores
  condition count/signature/violations; priorities receive bounded boosts.
- Plan generation deduplicates identical `dedupeKey`/condition signatures, marking
  duplicates blocked; condition model is attached to investigation supporting evidence.
- Profile-matrix generic hypotheses are skipped for operations already represented by
  structured conditions to avoid redundant noise.

## Changed files

- `app/conditions.py` (new)
- `app/multi_condition.py` (new)
- `app/intelligence.py`
- `app/intelligence.py::ingest_workflow` condition provenance/default handling
- `app/source_intel.py`
- `app/discovery.py`
- `app/browser_intel.py`
- `app/plan_generator.py`
- `app/investigation_executor.py`
- `app/relationships.py` (resource ownership policy metadata preserved)
- `tests/test_m8_conditions.py` (new, 9 tests)
- `docs/PHASE2_M8_1_MULTI_CONDITION.md`

## Test evidence

- New `tests/test_m8_conditions.py` covers:
  - structured condition/input normalization, sensitive rejection, evidence/provenance
    persistence, graph edges and logical signatures;
  - OpenAPI query/header/body/nested/enum/default extraction;
  - Python AST extraction and bounded JS/Java/PHP extraction with source line evidence;
  - runtime and browser query/body/state/object observation and redaction;
  - vulnerable multi-condition execution confirmed with fresh-object replay, state
    transition impact and both passes verified;
  - secure equivalent rejected;
  - 200-without-state-change false-positive resistance (`inconclusive`);
  - same-object replay on stateful operation becomes `probable` (never confirmed);
  - integrity tamper detection (`inconclusive`);
  - missing-context cases: no object IDs, wrong observed state, inferred-only condition,
    unsatisfied role condition, missing state probe;
  - JSON-path assertions and strict 200-only non-confirmation;
  - condition-aware priority/deduplication and legacy workflow plan shape;
  - ownership + setup-approval state combination planning with replay overrides.

### Targeted regression

Command:
```
.venv/bin/python -m pytest tests/test_m8_conditions.py tests/test_m7_validation.py \
  tests/test_intel_providers.py tests/test_api.py tests/test_config.py \
  tests/test_intelligence.py tests/test_relationships.py tests/test_source_intel.py \
  tests/test_browser_intel.py -q
```
Result: **87 passed, 1 warning** (Starlette/httpx deprecation warning).

### Broad non-Docker regression

Command:
```
.venv/bin/python -m pytest -q --ignore=tests/test_run.py \
  --ignore=skills/semgrep/scripts/test_merge_sarif.py
```
Final result: **125 passed, 3 skipped, 4 failed**.

Failures reported honestly:
- 3 known environment failures: `tests/test_cli_report.py::test_cli_run_llm_driven_against_lab`,
  `tests/test_cognitive_core.py::test_rth_script_action_end_to_end`,
  `tests/test_cognitive_core.py::test_cognitive_core_end_to_end_fake_llm` — all fail with
  `Docker sandbox failed: Docker CLI is not installed or not on PATH`.
- 1 transient host-load timeout: `tests/test_api.py::test_run_text_input_adds_target_and_uses_full_text_as_goal`
  did not finish within its 90s wait while running under high host load; the same test
  passed in isolation immediately afterward in **14.49s** (`1 passed`). This test is a
  local-sandbox end-to-end API test and was not modified.

An earlier broad run before the final two minor edits produced 125 passed, 3 skipped and
only the 3 Docker failures.

## Benchmark regression evidence

- M7 engine-only configuration (`A_engine_only`) rerun after M8.1:
  - unique confirmed findings: 7 (same as committed M7 baseline)
  - raw confirmed: 7, false positives: 0, duplicates: 0
  - rejected: 16, hypotheses: 87, executable hypotheses: 23, plans executed: 23
  - target requests: 258, provider requests: 0
  - total latency: 52.898s, time to first confirmed: 11.0731s
  - missed: PC-04, ML-02, ML-04, ML-05, SH-01, SH-03 (unchanged from M7 baseline)
- A full M7 5-config rerun was attempted but could not complete cleanly under high host
  load (uvicorn app startup exceeded the benchmark's 12s readiness timeout on medledger /
  stockhub). This is an environment/benchmark startup timeout, not an M8 assertion
  failure. The M8.1 test suite and the engine-only M7 rerun provide the validated evidence
  for this milestone; M8.2 and the M8 benchmark-expansion work remain pending.

## Remaining limitations

- Condition extraction is intentionally bounded/evidentiary: a hidden parameter with no
  documentation/source/browser/runtime trace is not guessed and stays out of executable
  plans (`awaiting_context`).
- Negated/OR guard logic is not inverted into required conditions (to avoid inventing
  conditions); only direct positive equality/in comparisons and combined alternatives on
  the same accessor are used.
- Python extraction is AST-based; JS/TS/Java/PHP extraction is bounded structural regex
  parsing, not full language ASTs.
- Setup/cleanup operations are planner-tested; execution testing in this milestone used
  the stateful fresh-instance workflow. Additional setup-execution tests belong with the
  M8 benchmark expansion.
- Legacy non-multi-condition `unauthorized_access` impact behavior is preserved for API/
  test compatibility; all new M8 multi-condition plans use strict impact evidence and
  never confirm from HTTP 200 alone. A future global hardening pass would need to update
  legacy expectations/tests explicitly.
- No Docker sandbox, live Chrome/CDP, live HexBrain API key, or production deployment was
  available/performed in this environment.
- M8.2 GraphQL intelligence, backtracking, cross-interface reasoning, context expansion
  and benchmark suite are not started; production remains unchanged.
