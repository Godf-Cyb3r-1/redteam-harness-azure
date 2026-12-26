# Cognitive Core v2

The engine now carries a structured scientific-loop ledger alongside the existing leads/findings
boards. It is generic orchestration — no vulnerability checklists or fixed hunting rules.

## Data model (SQLite, additive tables)

| Table | Purpose |
| --- | --- |
| `cognitive_observations` | Facts/deltas noticed against a baseline: `surface`, `summary`, `detail`, `baseline`, `observed`, `deltaType`, `surprise` (low/medium/high), `evidenceActionIds`. |
| `cognitive_hypotheses` | Competing explanations: `observationId`, `title`, `explanation`, `impact`, `uncertainty`, `testPlan`, `killCriteria`, `status` (open/testing/supported/refuted/parked/merged), `confidence`, `evidence`. Several hypotheses may explain one observation. |
| `cognitive_experiments` | Discriminating tests: `hypothesisId`, `title`, `test`, `expectedIfTrue`, `expectedIfFalse` (recorded **before** testing), `technique`, `endpoint`, `parameters`, `status`, `result`, `observed`, `verdict` (supports/refutes/inconclusive), `evidenceActionIds`. A supports/refutes verdict updates the linked hypothesis automatically. |
| `cognitive_plan_reviews` | Periodic portfolio decisions: `summary`, ranked `nextTests`, `decisions` (`{hypothesisId, decision: deepen|verify|park|kill|merge, reason}`). Park/kill decisions update hypothesis status. |

## Agent step additions

`AGENT_STEP_SCHEMA` and `AGENT_FINAL_SCHEMA` accept optional arrays:
`observations[]`, `hypotheses[]`, `experiments[]`, and object `planReview`.
Every agent prompt includes:
- `COGNITIVE CORE` instructions (observe → 2–3 competing hypotheses → predicted-outcome
  experiment → verdict → plan review; no tunnel vision on one hypothesis).
- `cognitive` payload: counts, latest observations, active hypotheses, pending/recent experiments,
  last plan review.
- `planReviewDue` true on step 1 and every `engine.planEverySteps` steps (default 5); pending
  plan review repeats until provided.
- `budget` payload and roster `tokensUsed`/`tokenBudget`; warning at 80% of budget.

Each cognitive action is persisted as a `run_actions` row (`cognition.observe`,
`cognition.hypothesis`, `cognition.experiment`, `cognition.plan_review`) and an event
(`observation.recorded`, `hypothesis.created/updated`, `experiment.planned/completed`,
`plan.review`) so they appear in Activity Log/events and the run trace.

## Budgets

`engine.childTokenBudget` (default 2,500,000) and `engine.rootTokenBudget` (default 4,000,000)
are per-agent LLM token caps; `0` disables. At 80% the agent gets a budget warning notice and
prompt instruction; at 100% the engine parks the agent (`agent.budget_exhausted` event/action).
A parked subagent is closed by its parent as usual; a root hitting its cap finishes with a
partial summary instead of burning the whole run.

## Operator task lifecycle

- Delivery still sets status `delivered`.
- When the receiving agent returns its next successful response, the task is marked `completed`
  with `result = "Answered by <agent>: <response excerpt>"` and an
  `operator.task.completed` event/action.
- If the target ends/fails/stops first, remaining `delivered` tasks are finalized as
  `completed` (clean target finish) or `cancelled`/`failed` with a note, never left dangling.

## Empty LLM response retry

`LLMClient.chat_json` retries empty-content provider responses (`empty message content`,
`returned empty content`, `empty text content`) up to `max(2, maxRetries+1)` attempts with
backoff before surfacing the error, preventing a single transient empty response from failing
the orchestrator/target.

## API

- `GET /api/runs/{run_id}/cognitive?targetId=&limit=` returns `summary`, `observations`,
  `hypotheses`, `experiments`, `planReviews`.
- `GET /api/runs/{run_id}/trace` now also includes `cognitive` summary.
- Target and run summaries include a `cognitive` count block.

## Config fields (`engine`)

```yaml
planEverySteps: 5          # 0 disables plan review cadence
childTokenBudget: 2500000  # 0 disables per-subagent cap
rootTokenBudget: 4000000   # 0 disables per-orchestrator cap
```

## Tests

- `tests/test_cognitive_core.py`: validators, DB round-trip/summary, prompt payload, operator task
  lifecycle helpers, LLM empty-response retry, API endpoint, and an end-to-end fake-LLM run
  (`agent_mode="cognitive_probe"`) that records observations/hypotheses, plans & completes an
  experiment, applies a verdict, parks a competing hypothesis via plan review, and exposes state
  through the API.
