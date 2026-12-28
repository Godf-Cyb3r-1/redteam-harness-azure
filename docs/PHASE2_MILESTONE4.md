# Phase 2 Milestone 4 — Application Understanding & Autonomous Context Discovery

## Implemented
- `app/discovery.py`:
  - Interaction log (`app_interactions`): records observed method/path/identity/status/body excerpt/hash/action id; graph operation provenance.
  - Automatic workflow mining (`mine_workflows`): groups recorded state-probe GET interactions, detects state values/transitions around state-changing operations on subpaths, infers transitions/roles/preconditions with provenance `inferred`; registers inferred invariant; ingests workflow into graph without manual definition.
  - Missing-context tasks (`identify_context_gaps`, `execute_context_tasks`): creates bounded tasks for await/plan-required hypotheses (object_ids, workflow_mining, identity_policy), executes using recorded observations, updates graph, re-evaluates/generates plans, records resolved/unavailable reasons.
  - Behavior correlation (`correlate_behavior`): documented security vs anonymous 2xx discrepancy; cross-identity status-class differential → discrepancy/differential investigations.
  - Invariant validation (`validate_invariant`): requires executionId/actionId/interactions and artifact hash for validated; preserves source provenance, sets validated/refuted only with evidence.
  - Execution queue (`enqueue_execution`, `process_execution_queue`): bounded FIFO queue, dedupe active requests, max tasks, automatic execute + independent verify + continuation; failed requests not retried automatically.
  - `context_report`: task/queue metrics.
- `app/investigation_executor.py`: impact gate — confirmation requires failed secure expectation with successful (2xx) behavior impact on initial+replay with integrity-valid artifacts; assertion mismatch without impact is inconclusive; replay inconsistency probable.
- `app/intelligence.py`: migration v4 (interactions, context tasks, execution queue, invariant evidence); `request_execution` agent action enqueues execution_requests and dedupes active requests.
- `app/intelligence_api.py`: endpoints for interactions, workflow mining, context identify/execute, behavior correlate, execution queue process/enqueue, context report, invariant validate.
- `benchmarks/run_benchmark.py` v4: hidden workflow not present in OpenAPI/manual definitions (tickets open→closed), mined from recorded interactions, made executable by context acquisition, executed+confirmed automatically; 5 ground-truth vulnerabilities + secure controls; auto vs manual separated.

## Test results
- `pytest tests/test_intelligence.py -q`: 10 passed (includes migrations v1–v4, mining, context acquisition, queue process/retry suppression, invariant validation, impact gate, behavior correlation, API, benchmark).
- `pytest tests/test_api.py tests/test_config.py -q`: 47 passed.
- Benchmark v4: 28 hypotheses, 6 automatic plans + 1 manual control, 7 executions, 5 auto-confirmed, 1 auto-rejected control, 1 manual-rejected control, 1 hidden workflow mined & auto-confirmed; context tasks 6 executed/6 resolved; 20 awaiting_context; recall 1.0 (synthetic lab only).

## Honest limits
- Workflow mining recognizes state fields (status/state/stage/phase) in JSON GET probes; non-JSON/UI-driven workflows need browser observations/correlation.
- Role/tenant policy remains unavailable unless documented/observed; identity_policy tasks do not auto-claim allowed roles from successful responses.
- 20 awaiting_context hypotheses remain; no safe plan generated without context.
- Hidden benchmark cases limited to mined workflow + secure controls; mature-app/competitor evaluation pending.
- Production deploy not performed if SSH unreachable; see final report.
