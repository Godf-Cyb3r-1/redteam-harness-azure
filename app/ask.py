"""Run-grounded operator Q&A ("Ask the agent").

Answers are generated from the persisted run trace (agents, actions, findings, coverage,
events, stored report and earlier runs on the same target) — never from invented facts.
"""
from __future__ import annotations

import json
import time
from typing import Any

from .config import UNTRUSTED_DATA_POLICY, AppConfig
from .db import Database
from .llm import LLMClient, LLMError
from .runcontext import build_run_qa_context


class AskError(Exception):
    """The run answer could not be produced (LLM failure or unusable answer shape)."""


ASK_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "answer": {
            "type": "string",
            "description": (
                "Operator-facing Markdown answer grounded only in the supplied run context. "
                "Keep it clear and concise; use bullets or short sections when useful."
            ),
        },
        "citations": {
            "type": "array",
            "items": {"type": "string"},
            "description": (
                "Short evidence references used for the answer, e.g. 'finding RT-ABC123', "
                "'agent orchestrator', '2 sandbox commands failed', 'coverage review round 1', "
                "'report: Findings', or exact run/agent IDs."
            ),
        },
        "suggestedFollowUps": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Up to 4 short follow-up questions the operator may want to ask next.",
        },
    },
    "required": ["answer", "citations", "suggestedFollowUps"],
    "additionalProperties": False,
}


ASK_SYSTEM = (
    "You are the run analyst for the RedTeam Harness, an authorized multi-agent red-team "
    "reconnaissance runtime. The operator is asking about ONE specific run, which may still be "
    "queued/running or may already be completed, failed or stopped. You receive a JSON payload "
    "with the operator's question, recent conversation history for this run, and the complete "
    "bounded run context: run metadata and summary, live progress, targets, agents, findings, "
    "recorded agent steps, sandbox commands, MCP calls, messages, skills, knowledge-graph actions, "
    "coverage reviews, recent events, operator-assigned tasks (operatorTasks), the stored report "
    "when available, and previous runs on the same target.\n\n"
    "Grounding rules:\n"
    "1. Answer ONLY from facts present in the supplied run context and conversation history. "
    "Never invent a finding, endpoint, command, tool output, agent, coverage result or timestamp.\n"
    "2. If the run is still queued or running, describe the live progress from the recorded "
    "actions/events/agents and explicitly say what is still pending or not yet recorded. Do not "
    "claim completed work that is absent from the context.\n"
    "3. Cite concrete evidence (run ID, agent names/IDs, finding IDs, exact action/tool names, "
    "exit codes, coverage gaps, report sections) in the 'citations' array, and refer to key "
    "evidence inline in the answer when it helps the operator trust the answer.\n"
    "4. If the context does not contain the information needed, say so plainly, explain what IS "
    "recorded about that area, and suggest the exact next check or question instead of guessing.\n"
    "5. Preserve operator triage statuses: distinguish newly observed vs previously known findings "
    "and open/confirmed/fixed/false_positive statuses. If asked for next steps, prioritize "
    "unresolved coverage gaps, failed tool executions and open findings.\n"
    "6. Previous runs are context, not current-run evidence: attribute prior-run observations to "
    "the earlier run number/ID.\n"
    "7. Answer in the operator's language, in concise Markdown. Suggestions in "
    "'suggestedFollowUps' must be 2-4 useful, concrete next questions.\n\n"
    "Return ONLY one JSON object matching the supplied schema with fields answer, citations and "
    "suggestedFollowUps. " + UNTRUSTED_DATA_POLICY
)


def _validate_ask_result(data: Any) -> tuple[str, list[str], list[str]]:
    if not isinstance(data, dict):
        raise AskError("LLM Q&A response was not a JSON object.")
    answer_raw = data.get("answer")
    if not isinstance(answer_raw, str) or not answer_raw.strip():
        raise AskError("LLM Q&A response did not include a non-empty 'answer' string.")
    answer = answer_raw.strip()[:12000]
    citations: list[str] = []
    raw_citations = data.get("citations")
    if isinstance(raw_citations, list):
        for item in raw_citations[:16]:
            text = str(item or "").strip()[:300]
            if text and text not in citations:
                citations.append(text)
    suggestions: list[str] = []
    raw_suggestions = data.get("suggestedFollowUps")
    if isinstance(raw_suggestions, list):
        for item in raw_suggestions[:6]:
            text = str(item or "").strip()[:220]
            if text and text not in suggestions:
                suggestions.append(text)
    return answer, citations, suggestions


def answer_run_question(db: Database, config: AppConfig, run_id: str, question: str, *,
                        target_id: str | None = None,
                        agent_id: str | None = None) -> dict[str, Any]:
    """Answer an operator question about ``run_id`` and persist the Q&A record."""
    clean_question = str(question or "").strip()
    if not clean_question:
        raise ValueError("question is required")
    if len(clean_question) > 4000:
        raise ValueError("question must be at most 4000 characters")
    run = db.get_run(run_id)
    if run is None:
        raise LookupError(f"Run '{run_id}' not found.")
    if target_id and target_id not in (run.get("targetIds") or []):
        raise ValueError(f"Target '{target_id}' is not part of run '{run_id}'.")
    agents = db.list_agents(run_id=run_id)
    if agent_id:
        agent = next((a for a in agents if str(a.get("id")) == str(agent_id)), None)
        if agent is None:
            raise ValueError(f"Agent '{agent_id}' is not part of run '{run_id}'.")
        if target_id and str(agent.get("targetId")) != str(target_id):
            raise ValueError(f"Agent '{agent_id}' belongs to target '{agent.get('targetId')}', not '{target_id}'.")

    context = build_run_qa_context(
        db, run_id, config=config, target_id=target_id, agent_id=agent_id,
    )
    history = db.list_run_questions(run_id, limit=12)
    conversation = [
        {
            "question": str(item.get("question") or "")[:800],
            "answer": str(item.get("answer") or "")[:1800],
        }
        for item in history
        if item.get("ok") and item.get("answer")
    ][-6:]
    payload = {
        "question": clean_question,
        "focus": context.get("focus"),
        "conversationHistory": conversation,
        "runContext": context,
    }
    client = LLMClient(config)
    started = time.monotonic()
    try:
        result = client.chat_json(
            system=ASK_SYSTEM,
            user=json.dumps(payload, ensure_ascii=False),
            schema=ASK_SCHEMA,
            schema_name="run_answer",
            max_tokens=1800,
            temperature=0.15,
            usage_sink=lambda record: db.add_llm_usage(
                run_id=run_id, target_id=target_id, agent_id=agent_id,
                kind="ask", usage=record,
            ),
        )
    except LLMError as exc:
        raise AskError(client.safe_error(exc)) from None
    except Exception as exc:
        raise AskError(client.safe_error(f"{type(exc).__name__}: {exc}")) from None
    duration_ms = int((time.monotonic() - started) * 1000)
    answer, citations, suggestions = _validate_ask_result(result.data)
    return db.add_run_question(
        run_id,
        target_id=target_id,
        agent_id=agent_id,
        question=clean_question,
        answer=answer,
        citations=citations,
        suggested_follow_ups=suggestions,
        provider=result.provider,
        model=result.model,
        duration_ms=duration_ms,
        ok=True,
    )
