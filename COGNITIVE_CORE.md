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
| `technique_tests` | Payload/technique test ledger: `endpoint`, `parameter`, `technique`, `payload`, `outcome`, `evidence_action_id`, `source` (`auto` / `experiment`). Auto-recorded from executed sandbox commands whose payload matches a tracked generic class (`sql-tautology`, `sql-union`, `sql-time`, `sql-stacked`, `sqlmap`, `nosql-operator`, `command-injection`, `ssti`, `xss`, `path-traversal`, `ssrf-metadata`, `proxy-header`, `jwt-alg-none`, `race-parallel`; deduped) and from completed/inconclusive experiments that declare a `technique`. |

## Agent step additions

`AGENT_STEP_SCHEMA` and `AGENT_FINAL_SCHEMA` accept optional arrays:
`observations[]`, `hypotheses[]`, `experiments[]`, and object `planReview`.
Every agent prompt includes:
- `COGNITIVE CORE` instructions (observe → 2–3 competing hypotheses → predicted-outcome
  experiment → verdict → plan review; no tunnel vision on one hypothesis).
- `cognitive` payload: counts, latest observations, active hypotheses, pending/recent experiments,
  last plan review.
- `planReviewDue` true only when `engine.planEverySteps` > 0 (default 0 = off); pending
  plan review repeats until provided.
- `budget` payload and roster `tokensUsed`/`tokenBudget`; warning at 80% of budget.
- `coverageFrontier` (uncovered live/discovered non-dynamic coverage assets, most actionable first)
  and `techniqueSummary` (distinct endpoints + per-technique test counts) so agents can see what
  was never exercised or remains untested instead of repeating dead lines.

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

## Automatic coverage triage

When `engine.coverageTriage` is true (default), a background daemon thread in `_run_target`
deterministically triages discovered host-like coverage assets in batches of up to 8 (4 workers):
DNS resolution plus a short unverified HTTPS/HTTP GET with a bounded timeout.
- Live response → marked `in_progress` with status/server/title checks so candidates surface in
  `coverageFrontier`.
- TLS failure + edge 403 baseline (CloudFront-style decoy), 5xx, unresolved DNS, or unreachable →
  marked `gap` (parked) instead of cluttering live candidates.
- Records a `coverage.triage` action and normal `coverage.updated` events; stops when target
  finishes. Set `coverageTriage: false` to disable (tests do this by default).

## Post-run quality review and report cleanup

- Every target finish (`completed`, `stopped`, `failed`) records a deterministic
  `quality.postrun` action + `quality.review` event and stores `summary.qualityReview`:
  coverage percent/complete, uncovered live candidates, untriaged discovered hosts, gap count,
  lead status counts, findings, technique test count, untested tracked classes, and warnings.
  This requires no extra LLM call and works even when the orchestrator failed or the operator
  stopped the run.
- Reports include a **Post-run quality review** table (with uncovered live/untriaged assets and
  warnings) in Coverage & probes, and bound the agent-step / MCP / sandbox detail tables to the
  most recent rows with an explicit "showing N of M" note. Totals elsewhere remain exact.
  (The previous virohan report was ~1 MB, almost entirely the per-command row tables.)

## LLM reasoning budget and pace

OpenCode Go reasoning models (e.g. `deepseek-v4.1-flash`) default to a large hidden reasoning
budget that counts against `max_tokens`. In the 2026-12-26 masterclass run, 33 of 72 agent LLM
calls spent all 10,000 completion tokens on reasoning (`reasoning_tokens=10002`), returned
empty/truncated content and retried — producing 60–440s steps. `reasoningEffort: auto` now sends
`reasoning_effort: none` for the OpenCode Go endpoint (Gemini keeps `low`; other endpoints keep
omitting the field). Explicit settings (`omit`, `none`, `minimal`, `low`, `medium`, `high`) are
still honoured. The agent system prompts also ask agents to batch independent probes per step and
move from orientation to concrete hypothesis tests after the first 2–3 steps.

## Stop responsiveness

`POST /api/runs/{id}/stop` sets both the DB `stop_requested` flag and the in-memory
`stop_event` immediately.
- `LLMClient.chat_json(..., cancel=...)` runs the synchronous provider call on a daemon worker
  and polls cancellation every 150 ms; stop raises `LLMCancelled`, which the agent loop converts
  to an immediate stopped agent without executing any pending tool actions from the response.
- Strategy/quality review LLM calls are cancellable the same way.
- A stopped run skips the LLM report narrative so it reaches terminal `stopped` status immediately
  while still saving the full factual report (`meta.narrativeSkipped = true`, `reportError = null`).
  If stop is pressed while a report narrative is already generating, that call is cancelled and
  `meta.narrativeCancelled = true`.
- The console shows `Stopping…` and disables the Stop button once `stopRequested` is true.

## Research UI

The console now has a **Research** tab (`console/src/redteam/Research.tsx`, wired into
`console/src/RedTeam.tsx`): run selector, KPI cards for observations/hypotheses/experiments/plan
reviews/payload tests, plus tables for the hypothesis portfolio, experiments (predictions vs
verdict), observations, plan reviews, and the payload/technique ledger. It calls
`/api/runs/{id}/cognitive` and refetches every 5s.

## API

- `GET /api/runs/{run_id}/cognitive?targetId=&limit=` returns `summary`, `observations`,
  `hypotheses`, `experiments`, `planReviews`, `techniques` (summary), `techniqueTests` (rows).
- `GET /api/runs/{run_id}/trace` now also includes `cognitive` summary (with `techniqueTests`).
- Target and run summaries include a `cognitive` count block.

## Config fields (`engine`)

```yaml
planEverySteps: 0          # optional cadence; 0 default disables plan review tax
childTokenBudget: 2500000  # 0 disables per-subagent cap
rootTokenBudget: 4000000   # 0 disables per-orchestrator cap
coverageTriage: true       # auto-triage discovered host-like assets in the background
```

## Tests

- `tests/test_cognitive_core.py`: validators, DB round-trip/summary, prompt payload, operator task
  lifecycle helpers, LLM empty-response retry, API endpoint (incl. techniques), technique
  detection/ledger dedupe, coverage triage helper, post-run quality review and report detail caps,
  and an end-to-end fake-LLM run (`agent_mode="cognitive_probe"`) that records
  observations/hypotheses, plans & completes an experiment, applies a verdict, parks a competing
  hypothesis via plan review, records the technique ledger and post-run review, and exposes state
  through the API.
