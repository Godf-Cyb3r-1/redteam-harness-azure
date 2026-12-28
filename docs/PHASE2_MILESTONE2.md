# Phase 2 Milestone 2 — Autonomous Investigation & Trustworthy Evaluation

## Files changed
- `app/intelligence.py`: versioned idempotent schema migrations (`schema_migrations`, v1+v2, no process cache); structured `plan_json`; public `create_investigation`; auto auth execution plans; coverage gaps + bounded coverage-driven scheduling; agent intel action handler (provenance, target isolation, agents cannot set confirmed/probable/rejected); execution-only verification delegate.
- `app/investigation_executor.py` (new): generic plan executor (setup/action/postcondition steps, expect_secure assertions, identity profile headers/cookies, cleanup, two-pass replay), execution_runs evidence records with artifact manifest + integrity hash, `verify_execution` deterministic classification (confirmed requires integrity-valid execution + failed secure expectation on replay; probable if initial only; rejected if secure expectations held; inconclusive otherwise).
- `app/intelligence_api.py` / `app/api.py`: scoped profile/graph/investigation APIs; new execution endpoint restricted to configured target origin; verification API rejects caller assertions and requires executionId; coverage gaps/schedule endpoints.
- `app/engine.py`: agent step `intel[]` actions (add_node/add_edge/record_identity_observation/create_investigation/update_investigation/request_execution/record_discrepancy) processed through bounded handler with action/event records; cannot confirm.
- `benchmarks/run_benchmark.py`: paired benchmark v2; same app/scope/credentials/budget for baseline anonymous + authenticated legacy scanner and upgraded graph/executor/verifier; includes stateful workflow plan + secure negative control; machine-readable JSON `--output`.
- `tests/test_intelligence.py`: 6 tests covering migrations/recreation/v1 upgrade, profiles/isolation, graph+hypotheses+dedupe+coverage gaps/scheduling+agent actions, executor/verification anti-tamper & secure reject, API authorization/no caller assertions, paired benchmark.

## Test results
- `pytest tests/test_intelligence.py -q`: 6 passed
- `pytest tests/test_intelligence.py tests/test_config.py tests/test_api.py -q`: 53 passed

## Controlled paired benchmark (synthetic lab only)
- Baseline anonymous + authenticated scanner: 0 confirmed, 0 hypotheses.
- Upgraded: 19 structured hypotheses generated, 5 executable plans executed, 4 confirmed ground-truth bugs, 1 secure negative control rejected, recall 1.0, precision 0.8, false-positive rate 0.2, time-to-first-confirmed 1.49s, runtime 1.93s, investigation completion 26.3% (only plans with executable structured tests are executed; unscoped hypotheses remain open).
- Caveat: synthetic local app; not mature-app or competitor evidence.

## Known limits
- Generic executor supports HTTP request-sequence plans with expected-secure assertions; full browser/source/runtime state capture and agent-generated plans need further work.
- Automatic plan coverage currently focuses on object operations; workflow plans are explicit/structured.
- Coverage-driven scheduling covers operations/identities/workflows/plan gaps; unresolved object/relationships/workflow-state coverage still needs deeper modeling.
- No Azure full-suite run was performed for this milestone; local targeted tests passed.
