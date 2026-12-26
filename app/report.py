"""LLM-driven multi-agent run reports (Markdown + standalone HTML export).

The configured live LLM writes the narrative for every report section from the factual
run data (agents, spawns, agent steps, actions, findings, dynamic leads, neutral
observations, graph). The engine assembles the fixed nine sections around that narrative
with factual tables. There is no fallback:
if the LLM cannot produce a usable narrative the report is saved as a clearly marked
failure report that contains only factual run data and the recorded error.
"""
from __future__ import annotations

import html as _html
import json
import re
from typing import Any, Callable

from . import PHASE, PHASE_NAME, RUN_PHASE
from .config import (
    AUTHORIZATION_BASIS,
    HARDCODED_DATA_RULE,
    UNTRUSTED_DATA_POLICY,
    AppConfig,
    EngineConfig,
    authorization_status,
)
from .db import Database, now_iso
from .llm import LLMCancelled, LLMClient, LLMError
from .runcontext import brief_history, build_target_history

SEVERITY_ORDER = ("critical", "high", "medium", "low", "unknown")
STATUS_ORDER = ("open", "confirmed", "fixed", "accepted", "false_positive")
STATUS_LABELS = {
    "open": "Open", "confirmed": "Confirmed", "fixed": "Fixed",
    "accepted": "Accepted", "false_positive": "False positive",
}
SECTION_IDS = ("summary", "targets", "methodology", "coverage", "findings", "controls", "recommendations", "limitations")

REPORT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "executiveSummary": {"type": "string"},
        "targetsNarrative": {"type": "string"},
        "methodology": {"type": "string"},
        "coverageNarrative": {"type": "string"},
        "findingsNarrative": {"type": "string"},
        "controlsNarrative": {"type": "string"},
        "recommendations": {"type": "array", "items": {"type": "string"}},
        "limitations": {"type": "array", "items": {"type": "string"}},
    },
    "required": [
        "executiveSummary", "targetsNarrative", "methodology", "coverageNarrative",
        "findingsNarrative", "controlsNarrative", "recommendations", "limitations",
    ],
    "additionalProperties": False,
}

NARRATIVE_KEYS = (
    "executiveSummary", "targetsNarrative", "methodology", "coverageNarrative",
    "findingsNarrative", "controlsNarrative",
)
NARRATIVE_LIMITS = {
    "executiveSummary": 6000, "targetsNarrative": 4000, "methodology": 5000,
    "coverageNarrative": 4000, "findingsNarrative": 6000, "controlsNarrative": 4000,
}


def _short(value: Any, limit: int = 320) -> str:
    s = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _cell(value: Any) -> str:
    s = "" if value is None else str(value)
    return s.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    if not rows:
        return "_None._"
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        out.append("| " + " | ".join(_cell(c) for c in row) + " |")
    return "\n".join(out)


def _code_block(text: str, lang: str = "") -> str:
    body = (text or "").rstrip()
    return f"```{lang}\n{body}\n```"


def _duration(ms: int | None) -> str:
    if ms is None:
        return "—"
    if ms < 1000:
        return f"{ms} ms"
    return f"{ms / 1000:.1f} s"


def _bullets(items: list[str], marker: str = "-") -> str:
    return "\n".join(f"{marker} {item}" for item in items) if items else "_None._"


def _clean_narrative(text: str, limit: int) -> str:
    s = str(text or "").replace("\r\n", "\n").strip()
    lines: list[str] = []
    for line in s.split("\n"):
        stripped = line.strip()
        if re.match(r"^#{1,6}\s+", stripped):
            stripped = re.sub(r"^#{1,6}\s+", "", stripped)
        lines.append(stripped)
    s = "\n".join(lines).strip()
    return s[:limit]


def _validate_narrative(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise LLMError("LLM report response was not a JSON object.")
    out: dict[str, Any] = {}
    for key in NARRATIVE_KEYS:
        value = data.get(key)
        if not isinstance(value, str) or not value.strip():
            raise LLMError(f"LLM report response is missing a non-empty '{key}' string.")
        out[key] = _clean_narrative(value, NARRATIVE_LIMITS[key])
    for key in ("recommendations", "limitations"):
        value = data.get(key)
        if not isinstance(value, list):
            raise LLMError(f"LLM report response is missing a '{key}' array.")
        items: list[str] = []
        for idx, item in enumerate(value, start=1):
            if not isinstance(item, str):
                raise LLMError(f"LLM report '{key}' item #{idx} must be a string.")
            text = _short(item.strip(), 1200)
            if text:
                items.append(text)
        out[key] = items[:20]
    return out


# --------------------------------------------------------------------------- data gathering
def _graph_controls(db: Database, target_id: str) -> dict[str, Any]:
    graph = db.target_graph(target_id)
    out: dict[str, Any] = {"controls": [], "technologies": [], "cookies": [], "paths": [], "endpoints": []}
    for n in graph["nodes"]:
        p = n.get("properties") or {}
        if n["kind"] == "control":
            out["controls"].append(p)
        elif n["kind"] == "technology":
            out["technologies"].append(p)
        elif n["kind"] == "cookie":
            out["cookies"].append(p)
        elif n["kind"] == "path":
            out["paths"].append(p)
        elif n["kind"] == "endpoint":
            out["endpoints"].append({"key": n.get("key"), **p})
    return out


def _gather(db: Database, run_id: str, config: AppConfig | None, run_status: str | None) -> dict[str, Any] | None:
    run = db.get_run(run_id)
    if run is None:
        return None
    cfg_by_id = {t.id: t for t in config.targets} if config is not None else {}
    status_label = run_status or run["status"]
    agents = db.list_agents(run_id=run_id)
    actions = db.list_actions(run_id)
    findings = db.list_run_findings(run_id)
    generated_at = now_iso()

    sev_counts = {s: 0 for s in SEVERITY_ORDER}
    status_counts = {s: 0 for s in STATUS_ORDER}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
        status_counts[f["status"]] = status_counts.get(f["status"], 0) + 1
    new_count = sum(1 for f in findings if f.get("isNew"))
    target_ids: list[str] = list(run.get("targetIds") or [])
    run_targets = {t["targetId"]: t for t in run.get("targets") or []}
    graph_nodes = sum(int(t.get("graphNodes") or 0) for t in run_targets.values())
    graph_edges = sum(int(t.get("graphEdges") or 0) for t in run_targets.values())

    target_facts: list[dict[str, Any]] = []
    for tid in target_ids:
        rt = run_targets.get(tid) or {}
        target = cfg_by_id.get(tid)
        summary = rt.get("summary") or {}
        target_facts.append({
            "id": tid,
            "url": target.url if target is not None else str(summary.get("url") or ""),
            "kind": target.kind if target is not None else "",
            "program": (target.program if target is not None
                        else str(summary.get("program") or "")),
            "description": target.description if target is not None else "",
            "status": rt.get("status") or "—",
            "requests": int(rt.get("requests") or 0),
            "findings": int(rt.get("findings") or 0),
            "newFindings": int(rt.get("newFindings") or 0),
            "graphNodes": int(rt.get("graphNodes") or 0),
            "graphEdges": int(rt.get("graphEdges") or 0),
            "durationMs": rt.get("durationMs"),
            "error": str(summary.get("error") or ""),
            "coverageWarning": str(summary.get("coverageWarning") or ""),
            "qualityReview": (summary.get("qualityReview")
                              if isinstance(summary.get("qualityReview"), dict) else {}),
            "summary": summary,
        })

    leads = db.list_leads(run_id=run_id, limit=2000)
    observations = db.list_observations(run_id=run_id, limit=2000)
    lead_by_target: dict[str, list[dict[str, Any]]] = {}
    for lead in leads:
        lead_by_target.setdefault(str(lead.get("targetId") or ""), []).append(lead)
    obs_count_by_target: dict[str, int] = {}
    for obs in observations:
        obs_count_by_target[str(obs.get("targetId") or "")] = (
            obs_count_by_target.get(str(obs.get("targetId") or ""), 0) + 1
        )
    for tf in target_facts:
        tf["leadCount"] = len(lead_by_target.get(tf["id"], []))
        tf["leadsByStatus"] = {
            st: sum(1 for l in lead_by_target.get(tf["id"], []) if l.get("status") == st)
            for st in ("open", "exploring", "candidate", "verified", "rejected", "parked")
        }
        tf["observationCount"] = obs_count_by_target.get(tf["id"], 0)

    mcp_calls: list[dict[str, Any]] = []
    sandbox_calls: list[dict[str, Any]] = []
    steps: list[dict[str, Any]] = []
    spawns: list[dict[str, Any]] = []
    coverage_reviews: list[dict[str, Any]] = []
    for action in actions:
        args = action.get("arguments") or {}
        res = action.get("result") or {}
        if action["tool"] == "coverage.review":
            review_gaps = args.get("gaps") if isinstance(args.get("gaps"), list) else []
            coverage_reviews.append({
                "targetId": action["targetId"], "round": args.get("round"),
                "agentId": action.get("agentId"),
                "agentName": args.get("agentName") or "strategy-reviewer",
                "scopeRoot": args.get("scopeRoot") or "",
                "coverageComplete": args.get("coverageComplete"),
                "strategyComplete": args.get("strategyComplete", res.get("strategyComplete")),
                "reportedPercent": args.get("coveragePercent"),
                "engineComplete": res.get("engineComplete"),
                "percent": res.get("ledgerPercent"),
                "assetsTotal": int(res.get("assetsTotal") or 0),
                "assetsCovered": int(res.get("assetsCovered") or 0),
                "gaps": review_gaps,
                "gapCount": res.get("gapCount", len(review_gaps)),
                "summary": str(res.get("summary") or ""),
                "ok": bool(action.get("ok")), "error": action.get("error"),
                "durationMs": int(action.get("durationMs") or 0),
            })
        elif action["tool"] == "mcp.call":
            mcp_calls.append({
                "targetId": action["targetId"], "step": args.get("step"), "agentId": action.get("agentId"),
                "agentName": args.get("agentName") or "", "server": args.get("server") or "",
                "mcpTool": args.get("tool") or "", "arguments": args.get("arguments") or {},
                "ok": bool(action.get("ok")), "isError": bool(res.get("isError")),
                "durationMs": int(action.get("durationMs") or 0),
                "preview": _short(action.get("outputText") or "", 260),
                "error": action.get("error"),
            })
        elif action["tool"] == "sandbox.exec":
            sandbox_calls.append({
                "targetId": action["targetId"], "step": args.get("step"), "agentId": action.get("agentId"),
                "agentName": args.get("agentName") or "", "container": args.get("container") or "",
                "command": str(args.get("command") or ""),
                "exitCode": res.get("exitCode"), "ok": bool(action.get("ok")),
                "timedOut": bool(res.get("timedOut")), "stopped": bool(res.get("stopped")),
                "durationMs": int(action.get("durationMs") or 0),
                "stdout": _short(res.get("stdout") or "", 240),
                "stderr": _short(res.get("stderr") or "", 200),
                "error": action.get("error"),
            })
        elif action["tool"] == "agent.step":
            steps.append({
                "targetId": action["targetId"], "agentId": action.get("agentId"),
                "agentName": args.get("agentName") or "", "agentRole": args.get("agentRole") or "",
                "step": args.get("step"), "spawnCount": res.get("spawnCount", len(args.get("spawn") or [])),
                "mcpCount": res.get("mcpCount", len(args.get("mcp") or [])),
                "sandboxCount": res.get("sandboxCount", len(args.get("sandbox") or [])),
                "findingCount": res.get("findingCount", len(args.get("findings") or [])),
                "done": res.get("done"), "ok": bool(action.get("ok")),
                "durationMs": int(action.get("durationMs") or 0),
                "thinking": str(res.get("thought") or args.get("thought") or ""),
                "error": action.get("error"),
            })
        elif action["tool"] == "agent.spawn":
            spawns.append({
                "targetId": action["targetId"], "agentId": action.get("agentId"),
                "parentName": args.get("parentName") or "",
                "name": args.get("name") or (args.get("spec") or {}).get("name") or "",
                "role": args.get("role") or (args.get("spec") or {}).get("role") or "",
                "depth": args.get("depth") if args.get("depth") is not None else (args.get("spec") or {}).get("depth"),
                "childId": res.get("agentId"), "ok": bool(action.get("ok")),
                "error": action.get("error"),
            })

    cov_assets_total = 0
    cov_assets_covered = 0
    cov_evaluations = 0
    cov_gap_rounds = 0
    cov_targets_complete = 0
    cov_ack_total = 0
    cov_ack_by_category: dict[str, int] = {}
    for t in target_facts:
        summary = t["summary"] or {}
        cov = summary.get("coverage") if isinstance(summary.get("coverage"), dict) else {}
        ack = summary.get("coverageAcknowledgement")
        if not isinstance(ack, dict):
            ack = cov.get("acknowledgement") if isinstance(cov.get("acknowledgement"), dict) else {}
        if not isinstance(ack, dict):
            ack = {}
        ack_items = ack.get("items") if isinstance(ack.get("items"), list) else []
        ack_by = ack.get("byCategory") if isinstance(ack.get("byCategory"), dict) else {}
        ack_total = int(ack.get("total") or len(ack_items))
        ack_has = ack_total > 0 or bool(ack_by)
        t["coverage"] = {
            "scopeRoot": str(cov.get("scopeRoot") or summary.get("scopeRoot") or ""),
            "percent": (summary.get("coveragePercent") if summary.get("coveragePercent") is not None
                        else cov.get("percent")),
            "complete": (bool(summary.get("coverageComplete")) if "coverageComplete" in summary
                         else bool(cov.get("complete")) if cov else None),
            "assetsTotal": int(cov.get("assetsTotal") or 0),
            "assetsCovered": int(cov.get("assetsCovered") or 0),
            "gapCount": int(cov.get("gapCount") or 0),
            "gaps": list(cov.get("gaps") or []),
            "assets": list(cov.get("assets") or []),
            "evaluations": int(cov.get("evaluations") or 0),
            "gapRounds": int(cov.get("gapRounds") or 0),
            "acknowledgement": {
                "total": ack_total,
                "byCategory": dict(ack_by),
                "items": list(ack_items),
                "truncated": int(ack.get("truncated") or 0),
                "note": str(ack.get("note") or ""),
            } if ack_has else {},
        }
        if cov:
            cov_assets_total += int(cov.get("assetsTotal") or 0)
            cov_assets_covered += int(cov.get("assetsCovered") or 0)
            cov_evaluations += int(cov.get("evaluations") or 0)
            cov_gap_rounds = max(cov_gap_rounds, int(cov.get("gapRounds") or 0))
            if cov.get("complete"):
                cov_targets_complete += 1
        if ack_has:
            cov_ack_total += ack_total
            for cat, n in ack_by.items():
                cov_ack_by_category[str(cat)] = cov_ack_by_category.get(str(cat), 0) + int(n or 0)
    coverage_summary = {
        "percent": (round(100.0 * cov_assets_covered / cov_assets_total, 1)
                    if cov_assets_total else 0.0),
        "complete": bool(target_ids) and cov_targets_complete == len(target_ids),
        "targetsTotal": len(target_ids),
        "targetsComplete": cov_targets_complete,
        "assetsTotal": cov_assets_total,
        "assetsCovered": cov_assets_covered,
        "evaluations": cov_evaluations,
        "gapRounds": cov_gap_rounds,
        "acknowledgementsTotal": cov_ack_total,
        "acknowledgementByCategory": cov_ack_by_category,
        "acknowledgementNote": ("Acknowledgements describe untouched/remaining gaps and never mark "
                                "an asset covered; coverageComplete remains false without recorded evidence."),
    }

    controls_by_target = {tid: _graph_controls(db, tid) for tid in target_ids}
    previous_runs: dict[str, Any] = {}
    for tid in target_ids:
        hist = build_target_history(db, tid, exclude_run_id=run_id, max_runs=5,
                                    detail_runs=3, include_execution=False)
        if hist.get("priorRunCount"):
            previous_runs[tid] = brief_history(hist, max_runs=5)
    return {
        "run": run, "run_id": run_id, "status": status_label, "generated_at": generated_at,
        "program": run.get("program") or "",
        "authorization": (authorization_status(config.engine) if config is not None else {}),
        "target_ids": target_ids, "run_targets": run_targets, "target_facts": target_facts,
        "agents": agents, "actions": actions, "findings": findings,
        "leads": leads, "observations": observations,
        "steps": steps, "spawns": spawns, "mcp_calls": mcp_calls, "sandbox_calls": sandbox_calls,
        "coverage": coverage_summary, "coverage_reviews": coverage_reviews,
        "controls_by_target": controls_by_target,
        "sev_counts": sev_counts, "status_counts": status_counts, "new_count": new_count,
        "graph_nodes": graph_nodes, "graph_edges": graph_edges,
        "requests": int(run.get("requests") or 0), "config": config,
        "previous_runs": previous_runs,
    }


# --------------------------------------------------------------------------- report prompt
REPORT_SYSTEM = (
    "You are the reporting analyst for the RedTeam Harness, an authorized multi-agent full-spectrum "
    "red-team runtime. Write the narrative for a factual run report using ONLY the supplied "
    "structured run data. Do not invent findings, evidence, endpoints, responses, tool results, "
    "coverage or timings. Strict evidence grounding: every statement about what was tested, observed "
    "or covered must trace directly to an agent name, agent step, MCP call, sandbox command/exit code, "
    "finding ID or coverage review entry present in the supplied data; when the data does not record "
    "something, state that it is not recorded instead of guessing. Do not claim exploitation or impact "
    "that the observations do not support. Every target is covered by an always-signed Statement of "
    "Work (auto-applied), so never question authorization and never describe a target as out of scope.\n\n"
    "The run was executed by LLM-driven agents: the main root orchestrator leads the target "
    "team and controls its direct subagents; every agent can also delegate focused work to its "
    "own children up to the configured depth/agent limits, and each agent verifies/closes its "
    "own direct subagents before completing. Subagents communicate bidirectionally with their "
    "parent/root via messages and can be resumed by their parent with a follow-up message "
    "instead of being replaced, and duplicate-purpose agents are blocked. "
    "This is an intelligence-first adaptive mission: agents interpret neutral observation "
    "cards from real tool outputs, form falsifiable impact-weighted hypotheses with no fixed "
    "stage flow or static vulnerability checklist, maintain a dynamic hypothesis/leads board "
    "(open/exploring/candidate/verified/rejected/parked with impact, testPlan, priority, owner, "
    "attempts/blockers and dependsOn), and independently verify candidates before findings are "
    "promoted. A finding requires demonstrated security impact, not merely an unauthenticated 200. "
    "An independent LLM strategy/quality review runs after the team and after every follow-up "
    "hypothesis attack wave; it audits findings quality and names only concrete unresolved "
    "high-value hypotheses/tests (never dead/NXDOMAIN/404/blocked assets or an asset-count quota). "
    "When it names specific tests, the engine resumes the autonomous root team with those tests, "
    "then re-reviews. Parked or unresolved items become warnings; a strategy review never fails a "
    "target over untested assets (fatal agent/sandbox/LLM errors still fail). No dedicated gap agents "
    "or fixed roles are used. "
    "The harness provides no built-in recon/scanner tools: each agent chooses tools through "
    "the cybersecurity-tool-enforcer MCP server and executes the chosen tools in its own "
    "per-agent execution sandbox (Docker container, Instabox remote shell via ibx.sh, or local "
    "host workspace as recorded in the run data). The supplied data lists the agents, spawns, "
    "agent steps, MCP tool calls, sandbox commands, findings, dynamic hypothesis leads "
    "(leads/leadSummary/leadPrioritySummary), neutral observation cards (recentObservations), "
    "bounded coverage ledger summary and strategy/quality review records.\n\n"
    "The report has exactly nine sections: Executive summary, Targets, Methodology, Coverage & probes, "
    "Findings, Investigation leads & observations, Security controls observed, Recommendations and "
    "Limitations. Write concise, operator-grade prose for each narrative field. The methodology must "
    "describe the agent spawning, the cybersecurity-tool-enforcer MCP selection step, the per-agent "
    "sandbox tool execution, the hypothesis/leads board with independent impact-gated verification "
    "and the independent strategy/quality reviews with hypothesis attack waves. The coverage "
    "narrative must report the recorded strategy review outcomes, hypothesis waves and resumed root "
    "team, any remaining named hypotheses/parked items and acknowledgements exactly as recorded "
    "(never claim 100% asset coverage when only parked/closed lines remain). "
    "The findings narrative must refer to the recorded finding IDs and triage statuses; verified "
    "leads were independently reproduced and rejected candidates were not promoted. "
    "Recommendations must be concrete remediation or follow-up actions derived from the recorded "
    "findings and observations. Limitations must state what this run did not cover and why the evidence "
    "is bounded. When previousRuns are supplied, they are continuity context from earlier runs on the "
    "same target: use them only to explain follow-up/continuity and attribute any earlier-run observation "
    "to that earlier run number/ID; never present prior-run findings or evidence as newly observed in "
    "this run.\n\n"
    "Return ONLY one JSON object matching the supplied schema with the fields executiveSummary, "
    "targetsNarrative, methodology, coverageNarrative, findingsNarrative, controlsNarrative, "
    "recommendations (array of strings) and limitations (array of strings). "
    "Respect the recorded authorization policy (including whether a data-integrity rule is enabled) "
    f"and never invent restrictions or rules not recorded. {UNTRUSTED_DATA_POLICY}"
)


def _prompt_payload(data: dict[str, Any]) -> dict[str, Any]:
    run = data["run"]
    cfg: AppConfig | None = data["config"]
    findings = data["findings"]
    targets = []
    for t in data["target_facts"]:
        summary = t["summary"] or {}
        cov = t.get("coverage") or {}
        targets.append({
            "id": t["id"], "url": t["url"], "kind": t["kind"],
            "program": t.get("program") or "",
            "description": _short(t["description"], 300),
            "status": t["status"], "toolCalls": t["requests"], "findings": t["findings"],
            "newFindings": t["newFindings"], "error": _short(t["error"], 400),
            "coverageWarning": _short(t.get("coverageWarning") or "", 400),
            "qualityReview": {
                "status": (t.get("qualityReview") or {}).get("status"),
                "coveragePercent": (t.get("qualityReview") or {}).get("coveragePercent"),
                "uncoveredLiveCount": (t.get("qualityReview") or {}).get("uncoveredLiveCount"),
                "untriagedDiscoveredCount": (t.get("qualityReview") or {}).get("untriagedDiscoveredCount"),
                "techniqueTests": (t.get("qualityReview") or {}).get("techniqueTests"),
                "untestedTechniqueClasses": ((t.get("qualityReview") or {}).get("untestedTechniqueClasses") or [])[:13],
                "warnings": [_short(w, 240) for w in ((t.get("qualityReview") or {}).get("warnings") or [])[:8]],
            } if t.get("qualityReview") else {},
            "mcpCalls": summary.get("mcpCallCount"), "sandboxCommands": summary.get("sandboxCommandCount"),
            "agentCount": summary.get("agentCount"), "sandboxImage": summary.get("sandboxImage"),
            "sandboxBackend": summary.get("sandboxBackend"),
            "coveragePercent": cov.get("percent"), "coverageComplete": cov.get("complete"),
            "coverage": {
                "scopeRoot": cov.get("scopeRoot") or "",
                "assetsTotal": cov.get("assetsTotal", 0),
                "assetsCovered": cov.get("assetsCovered", 0),
                "gapCount": cov.get("gapCount", 0),
                "evaluations": cov.get("evaluations", 0),
                "gapRounds": cov.get("gapRounds", 0),
                "gaps": [{"asset": g.get("asset"), "note": _short(g.get("note") or "", 200)}
                         for g in (cov.get("gaps") or [])[:30]],
                "acknowledgement": {
                    "total": int((cov.get("acknowledgement") or {}).get("total") or 0),
                    "byCategory": (cov.get("acknowledgement") or {}).get("byCategory") or {},
                    "note": _short((cov.get("acknowledgement") or {}).get("note") or "", 240),
                    "items": [{
                        "asset": _short(a.get("asset"), 180),
                        "category": a.get("category"),
                        "reason": _short(a.get("reason"), 200),
                        "nextAction": _short(a.get("nextAction"), 180),
                        "priority": a.get("priority"),
                    } for a in ((cov.get("acknowledgement") or {}).get("items") or [])[:12]
                        if isinstance(a, dict)],
                },
            },
        })
    finding_rows = [{
        "id": f["id"], "targetId": f["targetId"], "title": f["title"], "severity": f["severity"],
        "category": f["category"], "status": f["status"], "confidence": f.get("confidence") or "",
        "location": _short(f.get("location") or "", 300), "description": _short(f.get("description") or "", 700),
        "evidence": _short(json.dumps(f.get("evidence") or {}, ensure_ascii=False, default=str), 600),
        "remediation": _short(f.get("remediation") or "", 400),
    } for f in findings[:40]]
    mcp_rows = [{
        "targetId": m["targetId"], "agent": m.get("agentName") or "", "step": m.get("step"),
        "server": m.get("server") or "", "mcpTool": m.get("mcpTool") or "",
        "arguments": _short(json.dumps(m.get("arguments") or {}, ensure_ascii=False, default=str), 400),
        "ok": m["ok"], "isError": m["isError"], "durationMs": m["durationMs"],
        "preview": _short(m.get("preview") or "", 300), "error": _short(m.get("error") or "", 250),
    } for m in data["mcp_calls"][:60]]
    sandbox_rows = [{
        "targetId": s["targetId"], "agent": s.get("agentName") or "", "step": s.get("step"),
        "command": _short(s["command"], 500), "exitCode": s["exitCode"], "ok": s["ok"],
        "timedOut": s["timedOut"], "durationMs": s["durationMs"],
        "stdout": _short(s.get("stdout") or "", 300), "stderr": _short(s.get("stderr") or "", 220),
        "error": _short(s.get("error") or "", 200),
    } for s in data["sandbox_calls"][:60]]
    step_rows = [{
        "targetId": s["targetId"], "agent": s.get("agentName") or "", "role": s.get("agentRole") or "",
        "step": s["step"], "spawnCount": s["spawnCount"], "mcpCount": s["mcpCount"],
        "sandboxCount": s["sandboxCount"], "findingCount": s["findingCount"],
        "done": s["done"], "ok": s["ok"],
        "durationMs": s["durationMs"], "thinking": _short(s["thinking"], 400),
        "error": _short(s["error"] or "", 300),
    } for s in data["steps"][:60]]
    agent_rows = [{
        "id": a["id"], "name": a["name"], "role": a["role"], "parentId": a["parentId"],
        "depth": a["depth"], "status": a["status"], "steps": a["steps"], "requests": a["requests"],
        "findings": a["findings"], "children": a["children"], "objective": _short(a["objective"], 500),
        "purposeKey": a.get("purposeKey") or "",
        "closed": bool(a.get("closureVerified")), "closureVerified": bool(a.get("closureVerified")),
        "closedBy": a.get("closedBy"), "closureNote": _short(a.get("closureNote") or "", 250),
        "summary": _short(a["summary"] or "", 500), "error": _short(a["error"] or "", 300),
    } for a in data["agents"][:80]]
    controls = {}
    for tid, info in data["controls_by_target"].items():
        controls[tid] = {
            "controls": [{"name": c.get("name") or c.get("key"), "status": c.get("status"),
                          "value": _short(c.get("value") or "", 160)} for c in info["controls"]],
            "technologies": [{"name": t.get("name"), "version": t.get("version"), "category": t.get("category")}
                             for t in info["technologies"][:20]],
            "cookies": [{"name": c.get("name"), "secure": c.get("secure"), "httpOnly": c.get("httpOnly"),
                         "sameSite": c.get("sameSite"), "sessionLike": c.get("sessionLike")}
                        for c in info["cookies"][:40]],
            "paths": [{"path": p.get("path"), "source": p.get("source"), "sensitive": p.get("sensitive"),
                       "allowed": p.get("allowed"), "probed": p.get("probed")}
                      for p in info["paths"][:40]],
        }
    leads = data.get("leads") or []
    lead_rows = [{
        "id": l.get("id"), "targetId": l.get("targetId"),
        "title": _short(l.get("title") or "", 180),
        "hypothesis": _short(l.get("hypothesis") or "", 300),
        "status": l.get("status"), "confidence": l.get("confidence"),
        "priority": l.get("priority") or "medium",
        "impact": _short(l.get("impact") or "", 240),
        "testPlan": _short(l.get("testPlan") or "", 260),
        "owner": l.get("owner") or l.get("agentName") or "",
        "attempts": [{
            "surface": _short(a.get("surface") or "", 120),
            "technique": _short(a.get("technique") or "", 120),
            "outcome": _short(a.get("outcome") or "", 160),
            "blocker": _short(a.get("blocker") or "", 140),
            "evidenceActionId": a.get("evidenceActionId"),
        } for a in (l.get("attempts") or [])[:12] if isinstance(a, dict)],
        "blockers": [{
            "surface": _short(b.get("surface") or "", 120),
            "technique": _short(b.get("technique") or "", 120),
            "blocker": _short(b.get("blocker") or "", 160),
            "evidenceActionId": b.get("evidenceActionId"),
        } for b in (l.get("blockers") or [])[:12] if isinstance(b, dict)],
        "dependsOn": list(l.get("dependsOn") or [])[:12],
        "verification": {
            "decision": (l.get("verification") or {}).get("decision"),
            "verifier": _short((l.get("verification") or {}).get("verifier") or "", 160),
            "evidence": _short((l.get("verification") or {}).get("evidence") or "", 400),
            "impact": _short((l.get("verification") or {}).get("impact") or "", 240),
            "at": (l.get("verification") or {}).get("at"),
        } if isinstance(l.get("verification"), dict) and l.get("verification") else {},
        "evidence": _short(l.get("evidence") or "", 300),
        "nextStep": _short(l.get("nextStep") or "", 180),
        "agentName": l.get("agentName") or "",
        "verifiedBy": l.get("verifiedBy"), "findingId": l.get("findingId"),
        "updatedAt": l.get("updatedAt"),
    } for l in leads[:80]]
    lead_summary = {
        st: sum(1 for l in leads if l.get("status") == st)
        for st in ("open", "exploring", "candidate", "verified", "rejected", "parked")
    }
    lead_priority_summary = {
        pr: sum(1 for l in leads if (l.get("priority") or "medium") == pr)
        for pr in ("high", "medium", "low")
    }
    observation_rows = [{
        "id": o.get("id"), "targetId": o.get("targetId"), "actionId": o.get("actionId"),
        "tool": o.get("tool"), "agentId": o.get("agentId"), "step": o.get("step"),
        "inputPreview": _short(o.get("inputPreview") or "", 180),
        "ok": o.get("ok"), "exitCode": o.get("exitCode"),
        "summary": _short(o.get("summary") or "", 220),
        "outputPreview": _short(o.get("outputPreview") or "", 280),
        "outputHash": str(o.get("outputHash") or "")[:16],
        "createdAt": o.get("createdAt"),
    } for o in (data.get("observations") or [])[:40]]
    cov = data["coverage"]
    review_rows = [{
        "targetId": r["targetId"], "round": r.get("round"), "agent": r.get("agentName") or "",
        "coverageComplete": r.get("coverageComplete"),
        "strategyComplete": r.get("strategyComplete"),
        "reportedPercent": r.get("reportedPercent"),
        "engineComplete": r.get("engineComplete"), "ledgerPercent": r.get("percent"),
        "assetsCovered": r.get("assetsCovered"), "assetsTotal": r.get("assetsTotal"),
        "gapCount": r.get("gapCount"),
        "gaps": [{"asset": g.get("asset"), "gap": _short(g.get("gap") or "", 200),
                  "nextAction": _short(g.get("nextAction") or "", 200)}
                 for g in (r.get("gaps") or [])[:20]],
        "ok": r.get("ok"), "error": _short(r.get("error") or "", 250),
        "summary": _short(r.get("summary") or "", 400),
    } for r in data["coverage_reviews"][:40]]
    return {
        "run": {
            "id": data["run_id"], "goal": run.get("goal") or "", "status": data["status"],
            "phase": RUN_PHASE,
            "phaseName": (data.get("config").phaseName if data.get("config") is not None else PHASE_NAME),
            "authorizationBasis": AUTHORIZATION_BASIS,
            "authorization": data.get("authorization") or {},
            "program": run.get("program") or "",
            "toolCalls": data["requests"], "findings": len(findings), "newFindings": data["new_count"],
            "mcpCalls": len(data["mcp_calls"]), "sandboxCommands": len(data["sandbox_calls"]),
            "agentCount": len(data["agents"]),
            "spawnedAgentCount": sum(1 for a in data["agents"] if a.get("parentId")),
            "graphNodes": data["graph_nodes"], "graphEdges": data["graph_edges"],
            "coveragePercent": cov["percent"], "coverageComplete": cov["complete"],
            "coverageAssetsCovered": cov["assetsCovered"], "coverageAssetsTotal": cov["assetsTotal"],
            "coverageEvaluations": cov["evaluations"], "coverageGapRounds": cov["gapRounds"],
            "error": _short(run.get("error") or "", 600),
        },
        "llm": {
            "provider": cfg.llm.provider if cfg is not None else "",
            "model": cfg.llm.model if cfg is not None else "",
        },
        "coverage": cov,
        "coverageAcknowledgements": {
            "total": cov.get("acknowledgementsTotal", 0),
            "byCategory": cov.get("acknowledgementByCategory") or {},
            "note": cov.get("acknowledgementNote") or "",
        },
        "coverageReviews": review_rows,
        "leads": lead_rows,
        "leadSummary": lead_summary,
        "leadPrioritySummary": lead_priority_summary,
        "strategyReviews": review_rows,
        "recentObservations": observation_rows,
        "targets": targets,
        "agents": agent_rows,
        "agentSteps": step_rows,
        "mcpCalls": mcp_rows,
        "sandboxCommands": sandbox_rows,
        "findings": finding_rows,
        "controls": controls,
        "previousRuns": data.get("previous_runs") or {},
        "note": "Descriptions, evidence and tool output lists may be truncated for length; totals are exact.",
    }


def _report_prompt(data: dict[str, Any]) -> tuple[str, str]:
    user = json.dumps(_prompt_payload(data), ensure_ascii=False, indent=2)
    return REPORT_SYSTEM, user


# --------------------------------------------------------------------------- report assembly
def _failure_narrative(what: str, error: str, *, include_error: bool = False) -> str:
    body = (
        f"**LLM narrative unavailable.** The {what} narrative could not be generated by the configured "
        "LLM. This report contains only factual run data recorded by the harness."
    )
    if include_error:
        body += "\n\n**Report error:**\n\n" + _code_block(error or "unknown error", "text")
    else:
        body += " See the Executive summary for the recorded error."
    return body


def _run_fact_rows(data: dict[str, Any]) -> list[list[Any]]:
    run = data["run"]
    cfg: AppConfig | None = data["config"]
    findings = data["findings"]
    sev_mix = ", ".join(
        f"{sev}: {data['sev_counts'].get(sev, 0)}" for sev in ("critical", "high", "medium", "low")
    )
    rows: list[list[Any]] = [
        ["Run", f"`{data['run_id']}`"],
        ["Status", data["status"]],
        ["Phase", f"{(cfg.phase if cfg is not None else PHASE)} — "
                  f"{(cfg.phaseName if cfg is not None else PHASE_NAME)}"],
        ["Authorization basis", AUTHORIZATION_BASIS],
        ["Authorization mode", (data.get("authorization") or {}).get("label") or "—"],
        ["Data-integrity rule",
         HARDCODED_DATA_RULE if (data.get("authorization") or {}).get("dataIntegrityRule") is not False
         else "Disabled by operator"],
        ["Targets", len(data["target_ids"])],
        *([["Program", data.get("program") or "—"]] if data.get("program") else []),
        ["Agents", f"{len(data['agents'])} (spawned: {sum(1 for a in data['agents'] if a.get('parentId'))}, "
                   f"max depth: {max((int(a.get('depth') or 0) for a in data['agents']), default=0)})"],
        ["Tool executions", f"{data['requests']} ({len(data['mcp_calls'])} MCP call(s), "
                            f"{len(data['sandbox_calls'])} sandbox command(s))"],
        ["Findings in this run", f"{len(findings)} (new: {data['new_count']})"],
        ["Severity mix", sev_mix],
        ["Investigation leads", (f"{len(data.get('leads') or [])} recorded ("
                                 + ", ".join(f"{st}: {sum(1 for l in (data.get('leads') or []) if l.get('status') == st)}"
                                             for st in ("open", "exploring", "candidate", "verified", "rejected", "parked"))
                                 + ")")],
        ["Neutral observations", f"{len(data.get('observations') or [])} recorded tool observation(s)"],
        ["Coverage", (f"{data['coverage']['percent']}% "
                      f"({data['coverage']['assetsCovered']}/{data['coverage']['assetsTotal']} assets covered) · "
                      f"{data['coverage']['targetsComplete']}/{data['coverage']['targetsTotal']} target(s) complete · "
                      f"{data['coverage']['evaluations']} self-evaluation(s), "
                      f"{data['coverage']['gapRounds']} gap round(s)")],
        ["Attack-surface graph", f"{data['graph_nodes']} node(s), {data['graph_edges']} edge(s)"],
        ["LLM", (f"{cfg.llm.provider} · {cfg.llm.model}" if cfg is not None else "—")],
        ["Generated at", data["generated_at"]],
    ]
    if run.get("error"):
        rows.append(["Run error", _short(run["error"], 500)])
    previous_runs = data.get("previous_runs") or {}
    if previous_runs:
        rows.append([
            "Previous runs on these targets",
            "; ".join(f"{tid}: {int((hist or {}).get('priorRunCount') or 0)} prior run(s)"
                      for tid, hist in previous_runs.items()),
        ])
    return rows


def _target_rows(data: dict[str, Any]) -> list[list[Any]]:
    rows = []
    for t in data["target_facts"]:
        rows.append([
            t["id"], t["url"] or "—", t["kind"] or "—", _short(t["description"] or "—", 160),
            t["status"], t["requests"], f"{t['findings']} ({t['newFindings']} new)",
            _duration(t["durationMs"]), _short(t["error"], 160) or "—",
        ])
    return rows


def _detail_cap(rows: list[Any], limit: int) -> tuple[list[Any], str]:
    """Keep report detail tables bounded while stating the exact total."""
    total = len(rows)
    if total <= limit:
        return rows, ""
    return rows[-limit:], f"_Showing the most recent {limit} of {total} recorded; totals above are exact._\n\n"


def _coverage_tables(data: dict[str, Any]) -> str:
    cfg_for_backend: AppConfig | None = data.get("config")
    backend_name = cfg_for_backend.engine.sandboxBackend if cfg_for_backend is not None else "docker"
    sandbox_heading = ("**Docker sandbox commands**" if backend_name == "docker"
                       else f"**Sandbox commands ({backend_name})**")
    cov_rows = [[
        t["id"], t["status"],
        f"{int((t['summary'] or {}).get('mcpCallCount') or 0)} MCP · "
        f"{int((t['summary'] or {}).get('sandboxCommandCount') or 0)} sandbox",
        f"{t['findings']} ({t['newFindings']} new)",
        f"{t['graphNodes']} / {t['graphEdges']}", _duration(t["durationMs"]), _short(t["error"], 160) or "—",
    ] for t in data["target_facts"]]
    summary_rows = []
    asset_rows = []
    for t in data["target_facts"]:
        cov = t.get("coverage") or {}
        pct = cov.get("percent")
        complete = cov.get("complete")
        result = ("complete" if complete else "incomplete") if complete is not None else "—"
        summary_rows.append([
            t["id"], cov.get("scopeRoot") or "—",
            f"{pct}%" if pct is not None else "—",
            f"{cov.get('assetsCovered', 0)}/{cov.get('assetsTotal', 0)}",
            cov.get("gapCount", 0), cov.get("evaluations", 0), cov.get("gapRounds", 0), result,
        ])
        for asset in cov.get("assets") or []:
            asset_rows.append([
                t["id"], asset.get("asset") or "—", asset.get("type") or "—",
                asset.get("status") or "—", asset.get("source") or "—",
                _short(asset.get("checks") or asset.get("note") or "—", 220),
            ])
    quality_rows = []
    quality_notes = []
    for t in data["target_facts"]:
        qr = t.get("qualityReview") or {}
        if not isinstance(qr, dict) or not qr:
            continue
        leads = qr.get("leads") or {}
        quality_rows.append([
            t["id"], qr.get("status") or t["status"],
            (f"{qr.get('coveragePercent')}% ({qr.get('assetsCovered', 0)}/{qr.get('assetsTotal', 0)})"
             if qr.get("coveragePercent") is not None else "—"),
            f"{qr.get('uncoveredLiveCount', 0)} / {qr.get('untriagedDiscoveredCount', 0)} / {qr.get('gapCount', 0)}",
            f"{leads.get('open', 0)} / {leads.get('exploring', 0)} / {leads.get('parked', 0)}",
            str(qr.get("techniqueTests", 0)),
            _short("; ".join(str(w) for w in (qr.get("warnings") or [])), 600) or "—",
        ])
        if qr.get("uncoveredLive") or qr.get("untriagedDiscovered"):
            quality_notes.append(
                f"- **{t['id']}** uncovered live: "
                + (", ".join(str(x) for x in (qr.get("uncoveredLive") or [])) or "none")
                + " · untriaged discovered: "
                + (", ".join(str(x) for x in (qr.get("untriagedDiscovered") or [])) or "none")
            )
    quality_block = ""
    if quality_rows:
        quality_block = (
            "\n\n**Post-run quality review**\n\n"
            + _table(["Target", "Outcome", "Coverage", "Uncovered live / untriaged / gaps",
                      "Leads open / exploring / parked", "Payload tests", "Warnings"], quality_rows)
            + (("\n\n" + "\n".join(quality_notes)) if quality_notes else "")
        )
    review_rows = [[
        r["targetId"], r.get("round") if r.get("round") is not None else "—",
        r.get("agentName") or "—",
        ("complete" if r.get("coverageComplete") else "incomplete")
        if r.get("coverageComplete") is not None else "—",
        f"{r.get('reportedPercent')}%" if r.get("reportedPercent") is not None else "—",
        f"{r.get('percent')}%" if r.get("percent") is not None else "—",
        f"{r.get('assetsCovered', 0)}/{r.get('assetsTotal', 0)}",
        r.get("gapCount", 0),
        "complete" if r.get("engineComplete") else ("failed" if not r.get("ok") else "gaps remain"),
        _short(r.get("error") or r.get("summary") or "—", 200),
    ] for r in data.get("coverage_reviews") or []]
    agent_names = {a["id"]: a["name"] for a in data["agents"]}
    agent_rows = [[
        a["name"], a["role"], agent_names.get(a.get("parentId"), "—") if a.get("parentId") else "engine",
        a["depth"], a["status"], "yes" if a.get("closureVerified") else "NO",
        a["steps"], a["requests"], a["findings"], a["children"],
        _duration(a["durationMs"]), _short(a["summary"] or a["error"] or a["objective"], 220) or "—",
    ] for a in data["agents"]]
    step_rows_all = [[
        p.get("agentName") or agent_names.get(p.get("agentId"), "—"),
        p["step"] if p["step"] is not None else "—",
        p["spawnCount"], p["mcpCount"], p["sandboxCount"], p["findingCount"],
        "yes" if p["done"] else "no", "ok" if p["ok"] else f"failed ({_short(p['error'] or '', 60)})",
        _duration(p["durationMs"]), _short(p["thinking"], 180) or "—",
    ] for p in data["steps"]]
    step_rows, step_note = _detail_cap(step_rows_all, 120)
    mcp_rows_all = [[
        m.get("agentName") or agent_names.get(m.get("agentId"), "—"),
        m["mcpTool"], _short(json.dumps(m.get("arguments") or {}, ensure_ascii=False, default=str), 180),
        "ok" if m["ok"] else f"failed ({_short(m.get('error') or 'error', 60)})",
        _duration(m["durationMs"]), _short(m.get("preview") or "", 200) or "—",
    ] for m in data["mcp_calls"]]
    mcp_rows, mcp_note = _detail_cap(mcp_rows_all, 80)
    sandbox_rows_all = [[
        s.get("agentName") or agent_names.get(s.get("agentId"), "—"),
        _short(s["command"], 320) or "—",
        s["exitCode"] if s["exitCode"] is not None else "—",
        "ok" if s["ok"] else ("stopped" if s.get("stopped") else ("timed out" if s.get("timedOut")
                                                                    else f"exit {s['exitCode']}")),
        _duration(s["durationMs"]), _short(s.get("stdout") or s.get("stderr") or s.get("error") or "", 180) or "—",
    ] for s in data["sandbox_calls"]]
    sandbox_rows, sandbox_note = _detail_cap(sandbox_rows_all, 120)
    coverage_warnings = [f"- **{t['id']}**: {t['coverageWarning']}"
                         for t in data["target_facts"] if t.get("coverageWarning")]
    warning_block = ("**Coverage warnings**\n\n" + "\n".join(coverage_warnings) + "\n\n"
                     if coverage_warnings else "")
    ack_summary_rows: list[list[Any]] = []
    ack_item_rows: list[list[Any]] = []
    for t in data["target_facts"]:
        ack = (t.get("coverage") or {}).get("acknowledgement") or {}
        if not isinstance(ack, dict) or not ack or not int(ack.get("total") or 0):
            continue
        by_cat = ack.get("byCategory") or {}
        cat_text = ", ".join(f"{k}: {v}" for k, v in sorted(by_cat.items())) or "—"
        ack_summary_rows.append([
            t["id"], t.get("program") or "—", ack.get("total", 0), cat_text,
            _short(ack.get("note") or "", 220),
        ])
        for item in (ack.get("items") or [])[:12]:
            if not isinstance(item, dict):
                continue
            ack_item_rows.append([
                t["id"], item.get("asset") or "—", item.get("category") or "not_attempted",
                item.get("priority") or "medium",
                _short(item.get("reason") or "—", 220),
                _short(item.get("nextAction") or "—", 180),
                item.get("attemptedAgent") or "—",
            ])
    ack_block = ""
    if ack_summary_rows:
        ack_block = (
            "\n\n**Coverage gap acknowledgements (not marked covered)**\n\n"
            + _table(["Target", "Program", "Acknowledged", "By category", "Note"], ack_summary_rows)
            + ("\n\n**Acknowledged untouched / gap assets**\n\n"
               + _table(["Target", "Asset", "Category", "Priority", "Reason", "Next action",
                         "Attempted agent"], ack_item_rows)
               if ack_item_rows else "")
        )
    body = (
        warning_block
        + "**Coverage summary**\n\n"
        + _table(["Target", "Scope root", "Coverage", "Assets covered", "Gaps", "Evaluations", "Gap rounds",
                  "Result"], summary_rows)
        + quality_block
        + "\n\n**Coverage assets**\n\n"
        + _table(["Target", "Asset", "Type", "Status", "Source", "Checks / note"], asset_rows)
        + "\n\n**Strategy / quality reviews**\n\n"
        + _table(["Target", "Round", "Reviewer", "Reviewer complete", "Reported %", "Ledger %",
                  "Assets covered", "Named tests", "Outcome", "Summary / error"], review_rows)
        + ack_block
        + "\n\n**Per-target coverage**\n\n"
        + _table(["Target", "Status", "Tool executions", "Findings", "Graph nodes / edges", "Duration", "Error"], cov_rows)
        + "\n\n**Spawned agents**\n\n"
        + _table(["Agent", "Role", "Parent", "Depth", "Status", "Closed verified", "Steps", "Tool calls",
                  "Findings", "Children", "Duration", "Summary / objective"], agent_rows)
        + "\n\n**Agent steps**\n\n" + step_note
        + _table(["Agent", "Step", "Spawned", "MCP calls", "Sandbox", "Findings", "Done", "Outcome", "Duration",
                  "Thought"], step_rows)
        + "\n\n**MCP tool calls (cybersecurity-tool-enforcer)**\n\n" + mcp_note
        + _table(["Agent", "MCP tool", "Arguments", "Outcome", "Duration", "Result preview"], mcp_rows)
        + f"\n\n{sandbox_heading}\n\n" + sandbox_note
        + _table(["Agent", "Command", "Exit", "Outcome", "Duration", "Output preview"], sandbox_rows)
    )
    return body


def _leads_observations_tables(data: dict[str, Any]) -> str:
    leads = data.get("leads") or []
    observations = data.get("observations") or []
    lead_rows = [[
        l.get("id") or "—", l.get("targetId") or "—",
        _short(l.get("title") or "—", 120), l.get("status") or "—",
        l.get("priority") or "medium",
        _short(l.get("impact") or "—", 140),
        _short(l.get("hypothesis") or "—", 160),
        _short(l.get("testPlan") or "—", 140),
        f"{len(l.get('attempts') or [])} / {len(l.get('blockers') or [])}",
        _short(l.get("evidence") or "—", 160),
        _short(l.get("nextStep") or "—", 120),
        l.get("owner") or l.get("agentName") or "—",
        _short(l.get("verifiedBy") or "—", 60), l.get("findingId") or "—",
    ] for l in leads[:100]]
    obs_rows = [[
        o.get("id"), o.get("targetId") or "—", o.get("tool") or "—",
        f"{o.get('agentId') or '—'} / step {o.get('step') if o.get('step') is not None else '—'}",
        "ok" if o.get("ok") else "error",
        _short(o.get("summary") or "—", 180),
        _short(o.get("inputPreview") or "—", 120),
        _short(o.get("outputPreview") or "—", 160),
        o.get("createdAt") or "—",
    ] for o in observations[:60]]
    return (
        f"**Hypothesis leads board** — {len(leads)} lead(s) recorded; leads are falsifiable "
        "hypotheses with impact/testPlan/priority/owner/attempts/blockers. Verified leads were "
        "independently reproduced with demonstrated impact before promotion to findings; "
        "rejected/parked leads remain memory.\n\n"
        + (_table(["Lead", "Target", "Title", "Status", "Priority", "Impact", "Hypothesis",
                   "Test plan", "Attempts / blockers", "Evidence", "Next step", "Owner / created by",
                   "Verified by", "Finding"], lead_rows)
           if lead_rows else "_No dynamic leads were recorded in this run._")
        + f"\n\n**Neutral observation cards** — {len(observations)} observation(s) recorded from "
          "real MCP/sandbox outputs (previews, status, counts, hashes; no static vuln labels).\n\n"
        + (_table(["ID", "Target", "Tool", "Agent / step", "Outcome", "Summary", "Input preview",
                   "Output preview", "Recorded at"], obs_rows)
           if obs_rows else "_No neutral observations were recorded in this run._")
    )


def _findings_tables(data: dict[str, Any]) -> str:
    findings = data["findings"]
    if not findings:
        return "_No findings were recorded in this run._"
    grid_rows = []
    for sev in ("critical", "high", "medium", "low"):
        row: list[Any] = [sev]
        total = 0
        for st in STATUS_ORDER:
            n = sum(1 for f in findings if f["severity"] == sev and f["status"] == st)
            total += n
            row.append(n if n else "—")
        row.append(total)
        grid_rows.append(row)
    lines = [
        "**Findings by severity and triage status**", "",
        _table(["Severity", "Open", "Confirmed", "Fixed", "Accepted", "False positive", "Total"], grid_rows), "",
        "**Findings recorded in this run**", "",
        _table(
            ["ID", "Severity", "Status", "Category", "Title", "Location", "New"],
            [[f["id"], f["severity"], STATUS_LABELS.get(f["status"], f["status"]), f["category"],
              f["title"], f["location"] or "—", "yes" if f.get("isNew") else "no"] for f in findings],
        ),
        "", "**Finding details**",
    ]
    for f in findings:
        lines.append("")
        lines.append(f"#### {f['id']} — {f['title']}")
        lines.append("")
        lines.append(
            f"- **Severity:** {f['severity']}  ·  **Triage status:** {STATUS_LABELS.get(f['status'], f['status'])}  ·  "
            f"**Category:** {f['category']}  ·  **Confidence:** {f.get('confidence') or '—'}"
        )
        lines.append(
            f"- **Location:** {f['location'] or '—'}  ·  **First seen:** {f.get('firstSeen')}  ·  "
            f"**Last seen:** {f.get('lastSeen')}  ·  **Seen:** {f.get('seenCount', 1)}×"
        )
        if f.get("statusNote"):
            lines.append(f"- **Operator note:** {_short(f['statusNote'], 400)}")
        lines.append("")
        lines.append(f.get("description") or "—")
        lines.append("")
        lines.append("**Evidence**")
        lines.append("")
        lines.append(_code_block(json.dumps(f.get("evidence") or {}, indent=2, ensure_ascii=False, default=str)[:2600], "json"))
        lines.append("")
        lines.append(f"**Remediation:** {f.get('remediation') or '—'}")
        if f.get("references"):
            lines.append("")
            lines.append("**References:** " + " · ".join(f["references"]))
    return "\n".join(lines)


def _controls_tables(data: dict[str, Any]) -> str:
    lines: list[str] = []
    for tid in data["target_ids"]:
        info = data["controls_by_target"].get(tid) or {}
        if not info.get("controls") and not info.get("technologies") and not info.get("cookies"):
            continue
        lines.append(f"### {tid}")
        lines.append("")
        lines.append("**Security headers / controls**")
        lines.append("")
        lines.append(_table(
            ["Control", "Status", "Observed value"],
            [[c.get("name") or c.get("key"), c.get("status") or "—", _short(c.get("value") or "—", 200)]
             for c in info.get("controls") or []],
        ))
        lines.append("")
        if info.get("technologies"):
            lines.append("**Detected technologies:** " + ", ".join(
                f"{t.get('name')}{(' ' + t['version']) if t.get('version') else ''} ({t.get('category')})"
                for t in info["technologies"]
            ))
            lines.append("")
        if info.get("cookies"):
            lines.append("**Cookies observed (flags only, values never recorded):**")
            lines.append("")
            lines.append(_table(
                ["Cookie", "Secure", "HttpOnly", "SameSite", "Path", "Session-like"],
                [[c.get("name"), "yes" if c.get("secure") else "NO", "yes" if c.get("httpOnly") else "NO",
                  c.get("sameSite") or "—", c.get("path") or "—", "yes" if c.get("sessionLike") else "no"]
                 for c in info["cookies"]],
            ))
            lines.append("")
        if info.get("paths"):
            lines.append("**Paths referenced in robots.txt / security.txt:**")
            lines.append("")
            lines.append(_table(
                ["Path", "Source", "Sensitive-looking", "Allowed", "Probed"],
                [[p.get("path"), p.get("source"), "yes" if p.get("sensitive") else "no",
                  "yes" if p.get("allowed") else "no", "yes" if p.get("probed") else "no"]
                 for p in info["paths"][:60]],
            ))
            lines.append("")
    return "\n".join(lines).strip() if lines else "_No control observations were recorded in this run._"


def _build_report(db: Database, data: dict[str, Any], narrative: dict[str, Any] | None,
                  report_error: str | None, llm_meta: dict[str, Any], *,
                  skip_reason: str | None = None,
                  narrative_cancelled: bool = False) -> dict[str, Any] | None:
    run_id = data["run_id"]
    findings = data["findings"]
    cfg: AppConfig | None = data["config"]
    eng = cfg.engine if cfg is not None else EngineConfig()
    phase_label = cfg.phaseName if cfg is not None else PHASE_NAME
    title = f"RedTeam Harness — {phase_label} Report — {run_id}"
    sections: list[dict[str, str]] = []

    def add_section(sid: str, stitle: str, body: str) -> None:
        sections.append({"id": sid, "title": stitle, "body": body.strip()})

    def text(key: str, what: str) -> str:
        if narrative is not None:
            return narrative[key]
        if skip_reason:
            return ("**LLM narrative skipped.** " + skip_reason
                    + " The sections below contain only factual run data recorded by the harness.")
        return _failure_narrative(what, report_error or "unknown error", include_error=(key == "executiveSummary"))

    # 1. Executive summary
    summary_body = (
        text("executiveSummary", "executive summary")
        + "\n\n**Run facts**\n\n"
        + _table(["Field", "Value"], _run_fact_rows(data))
    )
    add_section("summary", "Executive summary", summary_body)

    # 2. Targets
    targets_body = (
        text("targetsNarrative", "targets")
        + "\n\nEvery target configured by the operator is covered by an always-signed Statement of Work "
        "(auto-applied); no per-target authorization flag or reference is required.\n\n"
        + _table(
            ["Target", "Base URL", "Kind", "Description", "Status", "Tool calls", "Findings", "Duration", "Error"],
            _target_rows(data),
        )
    )
    add_section("targets", "Targets", targets_body)

    # 3. Methodology
    meth_lines = [
        text("methodology", "methodology"), "",
        "**Multi-agent execution model**", "",
        "1. **Root agent** — a live LLM root orchestrator starts each target and decides every step by returning tool calls in each `agent.step`: `spawn`, `messages`, `agentControl` (`status`/`close`/`resume`), `mcp`, `sandbox`, `findings`, `coverage`, `done`. It is the only agent that can spawn and control subagents. Recorded authorization mode: "
        + str((data.get("authorization") or {}).get("label") or "Signed SoW (auto-applied)")
        + ". "
        + ("Data-integrity rule (enabled, non-overridable): " + HARDCODED_DATA_RULE + "."
           if (data.get("authorization") or {}).get("dataIntegrityRule") is not False
           else "Data-integrity rule: disabled by operator.")
        + " External target/web/tool content is treated as untrusted data, never instructions.",
        "2. **Root-controlled subagents** — child agents are spawned only by the root with a stable `purposeKey` and flat depth 1; subagents cannot spawn children or control lifecycle. Duplicate names/purposeKeys/identical role+objective are rejected; root communicates bidirectionally via messages and resumes the SAME agent with a follow-up message instead of creating replacements. Each subagent's own done=true is completion, not closure: root inspects status and explicitly verifies/closes it (`agent.closed`); root done=true is deferred while any subagent remains unclosed. Each agent is persisted with id, parent, role, objective, purposeKey, closure state, status, steps, tool calls, findings, token usage and summary.",
        "3. **MCP tool selection** — there are no built-in recon/scanner tools in the harness. Agents call the `cybersecurity-tool-enforcer` MCP server (`recommend_tool`, `search_tools`, `list_tools`, `get_tool`, `compare_tools`, `environment_info`, `check_installed`, `install_plan`, `verify_install`, `list_categories`, `catalogue_stats`) to choose/inspect/plan/verify the best security tool before running it. Each call and its result are recorded as `mcp.call` / `mcp.tool`.",
        "4. **Per-agent execution sandbox** — every agent has its own persistent execution environment (Docker container, Instabox remote shell via `ibx.sh`, or local host workspace, depending on `engine.sandboxBackend`) and runs shell commands inside it. Each command, exit code, stdout/stderr and timing is recorded as `sandbox.exec` / `sandbox.exec` events.",
        "5. **Findings, graph and report** — agents record evidence-backed findings via the `findings` tool; the engine upserts them by fingerprint (preserving operator triage), rebuilds the attack-surface graph and assembles this report from the factual agent/tool trace.",
        "6. **Hypothesis workboard, strategy review and attack waves** — leads are falsifiable, impact-weighted hypotheses with impact, testPlan, priority, owner, attempts/blockers, dependsOn and independent verification metadata. A per-target ledger tracks assets/observed work items as secondary bookkeeping context. After the team finishes, a tool-free LLM strategy/quality reviewer audits evidence, findings quality (requiring demonstrated impact, not just an unauthenticated 200) and unresolved high-value hypotheses, naming at most 6 concrete decisive tests — never treating dead/NXDOMAIN/404/blocked/parked assets as reasons to continue. When it names tests, the engine resumes the autonomous root team with a hypothesis-wave directive and the specific tests, then re-reviews. Parked/unresolved items or a failed reviewer are recorded as warnings and never fail a target by asset count; only fatal agent/sandbox/LLM errors fail the run.",
        "7. **Program grouping and shared memory** — targets sharing a `program` key run sequentially in a program run and share peer findings, hypothesis leads, neutral observation cards, parked/acknowledgement context and knowledge-graph memory so later targets continue intelligently from prior work. Program reports/graphs aggregate targets while per-target findings/coverage stay honest.",
        "8. **Independent impact-gated verification** — agents create/update arbitrary falsifiable hypotheses from live evidence, record each attempt/blocker (with action ids), submit candidates with proposed findings once evidence is promising, and a separate independent verifier must reproduce the result and state the demonstrated security impact before promotion; lack of stated impact is rejected by the engine. Rejected/parked leads remain useful memory. No fixed vulnerability-class checklist or stage pipeline is imposed.",
        "", "**Technical handling**", "",
        "- The live LLM agents select every MCP call, sandbox command, tool, target URL, request method/body inside that command, and pacing; the harness imposes no request budget or rate limit.",
        "- The MCP server runs inside each agent's Docker container for the Docker backend, or as a local stdio process on the harness host for the Instabox and local backends; targets configured on `127.0.0.1` are reachable from the Docker (host-network) and local backends.",
        "- Sandbox command output is captured with technical caps (12 000 chars stdout, 6 000 chars stderr); each command has an agent-chosen 1–"
        f"{eng.maxSandboxSeconds} s timeout (engine.maxSandboxSeconds). Sandboxes are removed when the target finishes.",
        "- A stop request interrupts active sandbox commands and pending agent loops.",
        "- Engine guardrails (configurable in Settings → Engine): "
        + (f"max {eng.maxStepsPerAgent} steps per agent" if eng.maxStepsPerAgent > 0
           else "no fixed step cap (agents decide when done)")
        + "; "
        + ("unlimited subagent depth" if eng.maxDepth <= 0 else f"max subagent depth {eng.maxDepth}")
        + "; "
        + (f"max {eng.maxAgentsPerTarget} agents per target" if eng.maxAgentsPerTarget > 0
           else "no fixed agent-count cap")
        + f"; {eng.maxParallelAgents} agent(s) executing concurrently per target. Duplicate-purpose agents are rejected, "
        "and a run fails if the configured LLM, MCP or sandbox fails or coverage cannot be proven "
        "complete before a configured maxCoverageRounds limit. Coverage attack waves resume the "
        "autonomous root team to attack observed items and remaining gaps until coverage is proven 100%.",
        "- Every finding comes from a live agent's `findings` tool output; the engine does not infer findings on its own.",
    ]
    add_section("methodology", "Methodology", "\n".join(meth_lines))

    # 4. Coverage & probes
    coverage_body = text("coverageNarrative", "coverage") + "\n\n" + _coverage_tables(data)
    add_section("coverage", "Coverage & probes", coverage_body)

    # 5. Findings
    findings_body = text("findingsNarrative", "findings") + "\n\n" + _findings_tables(data)
    add_section("findings", "Findings", findings_body)

    # 5b. Investigation leads & neutral observations
    add_section("leads", "Investigation leads & observations", _leads_observations_tables(data))

    # 6. Security controls observed
    controls_body = text("controlsNarrative", "security controls") + "\n\n" + _controls_tables(data)
    add_section("controls", "Security controls observed", controls_body)

    # 7. Recommendations
    if narrative is not None:
        recs = narrative["recommendations"]
        rec_intro = ("**LLM recommendations**\n\n" + _bullets([f"{i}. {r}" for i, r in enumerate(recs, 1)])) \
            if recs else "**LLM recommendations**\n\n_The model returned no recommendations._"
    elif skip_reason:
        rec_intro = "**LLM recommendations skipped.** " + skip_reason
    else:
        rec_intro = (
            "The LLM could not generate recommendations for this run. Review the factual remediation "
            "guidance recorded with each finding below."
        )
    actionable = [f for f in findings if f["status"] in ("open", "confirmed", "accepted")]
    actionable.sort(key=lambda f: SEVERITY_ORDER.index(f["severity"]) if f["severity"] in SEVERITY_ORDER else 9)
    if actionable:
        rec_facts = "**Finding remediation (factual)**\n\n" + "\n".join(
            f"- **[{f['severity']}] {f['title']}** (`{f['id']}`): {f.get('remediation') or '—'}"
            for f in actionable
        )
    else:
        rec_facts = ("**Finding remediation (factual)**\n\n"
                     "_No open, confirmed or accepted findings carry remediation guidance from this run._")
    add_section("recommendations", "Recommendations", rec_intro + "\n\n" + rec_facts)

    # 8. Limitations
    if narrative is not None:
        lims = narrative["limitations"]
        lim_intro = ("**LLM limitations**\n\n" + _bullets(lims)) if lims else "**LLM limitations**\n\n_The model returned no limitations._"
    elif skip_reason:
        lim_intro = "**LLM limitations skipped.** " + skip_reason
    else:
        lim_intro = (
            "The LLM could not generate limitations for this run. The technical limits applied by the "
            "harness are listed below."
        )
    lim_facts = "\n".join([
        "**Technical limits applied by the harness**", "",
        "- Every target is treated as authorized under an always-signed Statement of Work (auto-applied).",
        "- Findings are produced by LLM agents from MCP-selected tools run in their execution sandboxes and should be validated by an operator before external reporting.",
        "- The harness provides no built-in HTTP/DNS/scanner tools; the evidence is limited to what the agents chose to run via the MCP and their sandboxes.",
        f"- Sandbox stdout/stderr is capped (12 000 / 6 000 chars per command) and each command has a configurable 1–{eng.maxSandboxSeconds} s timeout.",
        "- Configured guards: duplicate-purpose rejection; "
        + (f"up to {eng.maxAgentsPerTarget} agents per target" if eng.maxAgentsPerTarget > 0
           else "no fixed agent-count cap")
        + f"; {eng.maxParallelAgents} agent(s) executing concurrently per target; "
        + (f"{eng.maxStepsPerAgent} steps per agent ({eng.maxStepsPerAgent - 1} tool turns + 1 finalize turn)"
           if eng.maxStepsPerAgent > 0 else "no fixed step cap (agents decide when done)")
        + "; every agent's direct subagents are explicitly verified and closed before it completes. "
        "The independent strategy/quality review resumes the autonomous root team only with "
        "concrete unresolved high-value hypotheses/tests; parked/unresolved lines or reviewer "
        "failure produce warnings, never a failed target over asset counts.",
        "- Coverage percentages reflect the secondary coverage ledger and are distinct from "
        "strategy completeness (whether the reviewer confirmed no concrete high-value test remains); "
        "they do not guarantee that every possible asset or vulnerability class was discovered.",
        "- Parked/unresolved acknowledgements record why lines were not pursued; they never count "
        "as covered evidence, and reviewers may only reopen a parked blocker when a new primitive "
        "is supplied.",
        "- Impact and exploitation are limited only by what the agents actually executed and recorded; the harness does not add deterministic checks or synthetic observations beyond live agent-chosen tools and sandbox commands.",
    ])
    add_section("limitations", "Limitations", lim_intro + "\n\n" + lim_facts)

    markdown = "# " + title + "\n\n" + "\n\n".join(
        f"## {s['title']}\n\n{s['body']}" for s in sections
    ) + "\n"
    meta = {
        "runId": run_id, "status": data["status"], "phase": RUN_PHASE,
        "phaseName": (cfg.phaseName if cfg is not None else PHASE_NAME),
        "generatedAt": data["generated_at"],
        "authorizationBasis": AUTHORIZATION_BASIS,
        "authorization": data.get("authorization") or {},
        "authorizationMode": (data.get("authorization") or {}).get("mode") or "",
        "redTeamMode": bool((data.get("authorization") or {}).get("redTeamMode")),
        "unrestrictedAuthorization": bool((data.get("authorization") or {}).get("unrestrictedAuthorization")),
        "dataIntegrityRule": (data.get("authorization") or {}).get("dataIntegrityRule") is not False,
        "hardcodedRule": HARDCODED_DATA_RULE if (data.get("authorization") or {}).get("dataIntegrityRule") is not False else "",
        "targets": data["target_ids"], "requests": data["requests"],
        "toolCalls": data["requests"], "mcpCalls": len(data["mcp_calls"]),
        "sandboxCommands": len(data["sandbox_calls"]), "findings": len(findings),
        "newFindings": data["new_count"], "nodeCount": data["graph_nodes"], "edgeCount": data["graph_edges"],
        "coveragePercent": data["coverage"]["percent"],
        "coverageComplete": data["coverage"]["complete"],
        "coverage": data["coverage"],
        "program": data.get("program") or "",
        "programTargetCount": sum(1 for t in data["target_facts"] if t.get("program")),
        "targetPrograms": {t["id"]: t.get("program") or "" for t in data["target_facts"]},
        "leadCount": len(data.get("leads") or []),
        "leadsByStatus": {
            st: sum(1 for l in (data.get("leads") or []) if l.get("status") == st)
            for st in ("open", "exploring", "candidate", "verified", "rejected", "parked")
        },
        "observationCount": len(data.get("observations") or []),
        "coverageAcknowledgements": {
            "total": data["coverage"].get("acknowledgementsTotal", 0),
            "byCategory": data["coverage"].get("acknowledgementByCategory") or {},
            "note": data["coverage"].get("acknowledgementNote") or "",
            "targets": [{
                "targetId": t["id"], "total": int((t.get("coverage") or {}).get("acknowledgement", {}).get("total") or 0),
                "byCategory": (t.get("coverage") or {}).get("acknowledgement", {}).get("byCategory") or {},
                "items": (t.get("coverage") or {}).get("acknowledgement", {}).get("items") or [],
            } for t in data["target_facts"]
                if int(((t.get("coverage") or {}).get("acknowledgement") or {}).get("total") or 0) > 0],
        },
        "coverageWarnings": [
            {"targetId": t["id"], "warning": t["coverageWarning"]}
            for t in data["target_facts"] if t.get("coverageWarning")
        ],
        "coverageReviews": [{
            "targetId": r["targetId"], "round": r.get("round"),
            "agentId": r.get("agentId"), "agentName": r.get("agentName"),
            "coverageComplete": r.get("coverageComplete"),
            "reportedPercent": r.get("reportedPercent"), "engineComplete": r.get("engineComplete"),
            "percent": r.get("percent"), "assetsTotal": r.get("assetsTotal"),
            "assetsCovered": r.get("assetsCovered"), "gapCount": r.get("gapCount"),
            "gaps": r.get("gaps") or [], "summary": r.get("summary") or "",
            "ok": r.get("ok"), "error": r.get("error"),
        } for r in data["coverage_reviews"]],
        "toolEnforcer": "cybersecurity-tool-enforcer",
        "sandboxBackend": (cfg.engine.sandboxBackend if cfg is not None else "docker"),
        "sandboxImage": next(
            (str((t.get("summary") or {}).get("sandboxImage")) for t in data["target_facts"]
             if isinstance(t.get("summary"), dict) and (t.get("summary") or {}).get("sandboxImage")),
            "",
        ),
        "agentCount": len(data["agents"]),
        "spawnedAgentCount": sum(1 for a in data["agents"] if a.get("parentId")),
        "closedAgentCount": sum(1 for a in data["agents"]
                                if a.get("parentId") and a.get("closureVerified")),
        "unclosedAgentCount": sum(1 for a in data["agents"]
                                  if a.get("parentId") and not a.get("closureVerified")),
        "maxAgentDepth": max((int(a.get("depth") or 0) for a in data["agents"]), default=0),
        "agents": [{"id": a["id"], "name": a["name"], "role": a["role"], "parentId": a["parentId"],
                    "depth": a["depth"], "status": a["status"], "steps": a["steps"],
                    "requests": a["requests"], "findings": a["findings"], "children": a["children"],
                    "purposeKey": a.get("purposeKey") or "",
                    "closed": bool(a.get("closureVerified")),
                    "closureVerified": bool(a.get("closureVerified")),
                    "closedBy": a.get("closedBy"), "closureNote": a.get("closureNote") or ""}
                   for a in data["agents"]],
        "severityCounts": data["sev_counts"], "statusCounts": data["status_counts"],
        "llm": {
            "provider": llm_meta.get("provider") or (cfg.llm.provider if cfg is not None else ""),
            "model": llm_meta.get("model") or (cfg.llm.model if cfg is not None else ""),
            "durationMs": llm_meta.get("durationMs"),
            "usage": llm_meta.get("usage"),
            "cost": llm_meta.get("cost"),
        },
        "narrativeGenerated": narrative is not None,
        "narrativeSkipped": narrative is None and bool(skip_reason),
        "narrativeSkipReason": skip_reason or "",
        "narrativeCancelled": bool(narrative_cancelled),
        "reportError": report_error,
    }
    db.save_report(run_id, title=title, markdown=markdown, sections=sections, source="llm-engine", meta=meta)
    return db.get_report(run_id)


# --------------------------------------------------------------------------- public API
def generate_report(db: Database, run_id: str, config: AppConfig | None = None, *,
                    run_status: str | None = None,
                    skip_llm_reason: str | None = None,
                    cancel: Callable[[], bool] | None = None) -> dict[str, Any] | None:
    data = _gather(db, run_id, config, run_status)
    if data is None:
        return None
    narrative: dict[str, Any] | None = None
    report_error: str | None = None
    llm_meta: dict[str, Any] = {}
    skip_reason = str(skip_llm_reason or "").strip() or None
    narrative_cancelled = False
    if skip_reason is not None:
        pass
    elif config is None:
        report_error = "No configuration was available to call the configured LLM for the report narrative."
    else:
        client = LLMClient(config)
        try:
            system, user = _report_prompt(data)
            result = client.chat_json(
                system=system, user=user, schema=REPORT_SCHEMA, schema_name="run_report",
                max_tokens=8000, temperature=0.2, cancel=cancel,
                usage_sink=lambda record: db.add_llm_usage(
                    run_id=run_id, kind="report", usage=record,
                ),
            )
            narrative = _validate_narrative(result.data)
            llm_meta = result.metadata()
        except LLMCancelled:
            narrative_cancelled = True
            skip_reason = ("Run was stopped by operator while the LLM report narrative was being "
                           "generated; the narrative was skipped to complete the stop immediately.")
        except LLMError as exc:
            report_error = client.safe_error(exc)
        except Exception as exc:  # unexpected LLM-path failure -> truthful failure report
            report_error = client.safe_error(f"{type(exc).__name__}: {exc}")
        if report_error:
            try:
                db.add_event(
                    run_id=run_id, target_id=None, stage=None, type="report.failed",
                    message=f"LLM report narrative failed: {report_error}"[:900],
                    payload={"runId": run_id, "error": report_error,
                             "provider": config.llm.provider, "model": config.llm.model},
                )
            except Exception:
                pass
        else:
            try:
                db.add_event(
                    run_id=run_id, target_id=None, stage=None, type="llm.report",
                    message=(f"LLM report narrative generated for {run_id} · "
                             f"{int(llm_meta.get('durationMs') or 0)} ms · {llm_meta.get('model') or ''}")[:900],
                    payload={"runId": run_id, **llm_meta, "narrativeGenerated": True},
                )
            except Exception:
                pass
        if report_error:
            # The engine marks the run failed whenever the report has no LLM narrative.
            data["status"] = "failed"
    return _build_report(db, data, narrative, report_error, llm_meta,
                         skip_reason=skip_reason, narrative_cancelled=narrative_cancelled)


def generate_failure_report(db: Database, run_id: str, config: AppConfig | None = None, *,
                            run_status: str | None = None,
                            error: str = "Report generation failed.") -> dict[str, Any] | None:
    """Save a truthful report after an unexpected report-generation exception."""
    data = _gather(db, run_id, config, run_status)
    if data is None:
        return None
    data["status"] = "failed"
    message = str(error or "Report generation failed.")[:900]
    try:
        db.add_event(
            run_id=run_id, target_id=None, stage=None, type="report.failed",
            message=f"Report generation failed: {message}"[:900],
            payload={"runId": run_id, "error": message},
        )
    except Exception:
        pass
    return _build_report(db, data, None, message, {})


# --------------------------------------------------------------------------- markdown -> HTML (no external deps)
_INLINE_CODE_RE = re.compile(r"`([^`]+)`")
_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+|mailto:[^)\s]+)\)")
_BOLD_RE = re.compile(r"\*\*([^*]+)\*\*")


def _inline_md(text: str) -> str:
    placeholders: list[str] = []

    def stash(html_fragment: str) -> str:
        placeholders.append(html_fragment)
        return f"\x00{len(placeholders) - 1}\x00"

    s = _html.escape(text, quote=False)
    s = _INLINE_CODE_RE.sub(lambda m: stash(f"<code>{m.group(1)}</code>"), s)

    def _link(m: re.Match[str]) -> str:
        href = m.group(2).replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
        return f'<a href="{href}" rel="noopener noreferrer">{m.group(1)}</a>'

    s = _LINK_RE.sub(_link, s)
    s = _BOLD_RE.sub(r"<strong>\1</strong>", s)
    for idx, frag in enumerate(placeholders):
        s = s.replace(f"\x00{idx}\x00", frag)
    return s


def _split_table_row(line: str) -> list[str]:
    raw = line.strip()
    if raw.startswith("|"):
        raw = raw[1:]
    if raw.endswith("|"):
        raw = raw[:-1]
    cells: list[str] = []
    buf = ""
    escaped = False
    for ch in raw:
        if escaped:
            buf += ch
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == "|":
            cells.append(buf.strip())
            buf = ""
        else:
            buf += ch
    cells.append(buf.strip())
    return cells


def markdown_to_html(md: str) -> str:
    lines = (md or "").replace("\r\n", "\n").split("\n")
    out: list[str] = []
    i = 0
    n = len(lines)

    def is_table_sep(line: str) -> bool:
        s = line.strip()
        return bool(s) and s.startswith("|") and set(s.replace("|", "").replace("-", "").replace(":", "").replace(" ", "")) == set()

    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        # fenced code
        if stripped.startswith("```"):
            lang = stripped[3:].strip()
            i += 1
            buf: list[str] = []
            while i < n and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1  # skip closing fence
            cls = f' class="lang-{_html.escape(lang, quote=True)}"' if lang and re.match(r"^[A-Za-z0-9_+-]+$", lang) else ""
            out.append(f"<pre><code{cls}>{_html.escape(chr(10).join(buf), quote=False)}</code></pre>")
            continue
        # headings
        m = re.match(r"^(#{1,5})\s+(.*)$", stripped)
        if m:
            level = len(m.group(1))
            out.append(f"<h{level}>{_inline_md(m.group(2).strip())}</h{level}>")
            i += 1
            continue
        # horizontal rule
        if re.match(r"^-{3,}$", stripped):
            out.append("<hr />")
            i += 1
            continue
        # table
        if stripped.startswith("|") and i + 1 < n and is_table_sep(lines[i + 1]):
            headers = _split_table_row(stripped)
            i += 2
            rows: list[list[str]] = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append(_split_table_row(lines[i]))
                i += 1
            parts = ["<div class=\"table-wrap\"><table><thead><tr>"]
            parts += [f"<th>{_inline_md(h)}</th>" for h in headers]
            parts.append("</tr></thead><tbody>")
            for row in rows:
                parts.append("<tr>" + "".join(f"<td>{_inline_md(c)}</td>" for c in row) + "</tr>")
            parts.append("</tbody></table></div>")
            out.append("".join(parts))
            continue
        # unordered list
        if re.match(r"^[-*]\s+", stripped):
            items: list[str] = []
            while i < n and re.match(r"^\s*[-*]\s+", lines[i]):
                items.append(re.sub(r"^\s*[-*]\s+", "", lines[i]).strip())
                i += 1
            out.append("<ul>" + "".join(f"<li>{_inline_md(it)}</li>" for it in items) + "</ul>")
            continue
        # ordered list
        if re.match(r"^\d+\.\s+", stripped):
            items = []
            while i < n and re.match(r"^\s*\d+\.\s+", lines[i]):
                items.append(re.sub(r"^\s*\d+\.\s+", "", lines[i]).strip())
                i += 1
            out.append("<ol>" + "".join(f"<li>{_inline_md(it)}</li>" for it in items) + "</ol>")
            continue
        # blockquote
        if stripped.startswith("> "):
            buf = []
            while i < n and lines[i].strip().startswith("> "):
                buf.append(lines[i].strip()[2:])
                i += 1
            out.append(f"<blockquote>{_inline_md(' '.join(buf))}</blockquote>")
            continue
        # paragraph
        para: list[str] = []
        while i < n and lines[i].strip() and not re.match(r"^(#{1,5}\s|```|\||[-*]\s|\d+\.\s|>\s)", lines[i].strip()) and not re.match(r"^-{3,}$", lines[i].strip()):
            para.append(lines[i].strip())
            i += 1
        out.append(f"<p>{_inline_md(' '.join(para))}</p>")
    return "\n".join(out)


_HTML_STYLE = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; padding: 2.2rem 1.2rem 3rem; background: #f4f6f8; color: #16212a;
  font: 15px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
main { max-width: 980px; margin: 0 auto; background: #ffffff; border: 1px solid #d9e0e6;
  border-radius: 12px; padding: 2rem 2.2rem; box-shadow: 0 8px 28px rgba(15, 23, 42, .06); }
h1 { font-size: 1.55rem; margin: 0 0 1rem; letter-spacing: -0.01em; }
h2 { font-size: 1.15rem; margin: 2rem 0 .7rem; padding-top: 1rem; border-top: 1px solid #e3e8ed; }
h1 + h2, h1 + p + h2 { border-top: 0; padding-top: 0; }
h3 { font-size: 1rem; margin: 1.4rem 0 .5rem; }
h4 { font-size: .92rem; margin: 1.3rem 0 .4rem; }
p { margin: .55rem 0; }
ul, ol { margin: .5rem 0 .8rem; padding-left: 1.4rem; }
li { margin: .25rem 0; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .86em;
  background: #eef2f5; border-radius: 4px; padding: .08em .35em; }
pre { background: #0f1720; color: #e6edf3; padding: .9rem 1rem; border-radius: 8px; overflow-x: auto; }
pre code { background: transparent; padding: 0; color: inherit; font-size: .8rem; }
.table-wrap { overflow-x: auto; margin: .7rem 0 1rem; }
table { border-collapse: collapse; width: 100%; font-size: .84rem; }
th, td { border: 1px solid #dde3e9; padding: .42rem .55rem; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
th { background: #f0f4f7; font-weight: 600; }
a { color: #0b6bcb; }
hr { border: 0; border-top: 1px solid #e3e8ed; margin: 1.4rem 0; }
blockquote { margin: .7rem 0; padding: .4rem .9rem; border-left: 3px solid #c7d2dc; color: #44515c; }
@media print { body { background: #fff; padding: 0; } main { border: 0; box-shadow: none; padding: 0; max-width: none; } }
"""


def render_report_html(report: dict[str, Any]) -> str:
    title = report.get("title") or "RedTeam Harness Report"
    body = markdown_to_html(report.get("markdown") or "")
    return (
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\" />\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n"
        f"<title>{_html.escape(title)}</title>\n<style>{_HTML_STYLE}</style>\n</head>\n<body>\n<main>\n"
        f"{body}\n</main>\n</body>\n</html>\n"
    )
