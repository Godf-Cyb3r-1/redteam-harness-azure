# Phase 2 Milestone 3 — Autonomous Discovery Completion & Application Reasoning

## Implemented
- Lifecycle statuses: awaiting_context, plan_generation_required, ready_to_execute, executing, verification_required, verified, completed, rejected, inconclusive, blocked, unsupported. Verification results remain confirmed/probable/inconclusive/rejected in verification_records and investigations.verification_status.
- `app/plan_generator.py`: automatic plan generation + validation against executor capabilities for authorization/object ownership, differential (multi-identity), chain, and workflow plans; missing object IDs -> awaiting_context; unsupported categories -> unsupported; plans require expect_secure assertions and known identity profiles; automatic plans marked plan_source=auto.
- Workflow intelligence: `ingest_workflow` stores states/operations/transition/role/precondition metadata in app graph; workflow investigations generate multi-step precondition -> action -> postcondition plans automatically.
- Invariant intelligence: `invariants` table + `generate_invariants` (object authorization, workflow precondition/role, cross-interface consistency); documented vs inferred source.
- Differential investigations: multi-identity compare plans with baseline-other-identity + test identity.
- Continuation: `continue_investigation` creates at most one revised child hypothesis on probable/inconclusive evidence; rejected/inconclusive outcomes recorded; no blind retries.
- Verification quality: execution-backed only, secure-invariant expectations, replay + artifact integrity, impact/context retained.
- Efficiency report: `discovery_efficiency_report` with hypothesis fate list and counts (plans, executions, confirmed/rejected/awaiting/unsupported, etc.); API `/discovery-efficiency`.
- API additions: workflows, invariants, plans generation, efficiency.
- Benchmark v3 paired: baseline anonymous + authenticated scanners vs upgraded; automatic vs manual plan separation; secure negative controls; stateful workflow; hidden secure endpoint; efficiency report; JSON --output.

## Tests
- `pytest tests/test_intelligence.py -q`: 7 passed
- `pytest tests/test_api.py tests/test_config.py -q`: 47 passed
- Benchmark v3: 21 hypotheses, 5 automatic plans + 1 manual control, 6 executed, 4 auto confirmed (4/4), 1 auto rejected (secure control), 1 manual rejected; 14 awaiting_context; recall 1.0.

## Limits
- 14 hypotheses remain awaiting_context because role/tenant policy or workflow/state context is absent; this is reported rather than turned into meaningless plans.
- Workflow discovery is explicit ingest/agent action; automatic workflow mining from traffic not yet implemented.
- Hidden/non-encoded cases are limited to secure controls; mature-app benchmark and competitor differential remain future work.
- No production deploy performed in this milestone (SSH unavailable at last check).
