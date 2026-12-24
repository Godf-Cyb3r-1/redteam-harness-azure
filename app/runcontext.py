"""Cross-run context and run-grounded Q&A context builders.

These helpers turn the persisted run/agent/action/finding/report rows into compact,
bounded JSON payloads that can be injected into LLM prompts:

* :func:`build_target_history` gives a new run the execution memory of every earlier
  run on the same target (newest runs keep detailed sandbox/MCP/step context, older
  runs keep their summaries, agents, findings and coverage gaps).
* :func:`build_run_qa_context` powers the operator "Ask the agent" panel with the
  live or finished run's exact trace, findings, coverage and stored report.
"""
from __future__ import annotations

import json
from typing import Any

from .db import Database, _unjson

PRIOR_RUN_LIMIT = 10
PRIOR_RUN_DETAIL_LIMIT = 3
OLDER_RUN_SUMMARY_LIMIT = 50
MAX_HISTORY_CHARS = 26000

HISTORY_NOTE = (
    "Execution memory from earlier runs on this same target, ordered oldest to newest. "
    "Use it to continue from what was already discovered, tested, failed or left as a gap; "
    "avoid repeating dead ends, re-verify stale observations with fresh evidence, and treat "
    "prior findings as already recorded unless fresh evidence changes them. Do not assume "
    "the target is unchanged since those runs."
)


def _clip(value: Any, limit: int) -> Any:
    if value is None:
        return ""
    if not isinstance(value, str):
        try:
            value = json.dumps(value, ensure_ascii=False, default=str)
        except Exception:
            value = str(value)
    value = value.replace("\r\n", "\n").strip()
    if len(value) <= limit:
        return value
    return value[: max(0, limit - 1)] + "…"


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value) if value is not None else default
    except Exception:
        return default


def _agent_brief(agent: dict[str, Any], *, compact: bool) -> dict[str, Any]:
    return {
        "id": agent.get("id"),
        "name": agent.get("name"),
        "role": agent.get("role"),
        "parentName": agent.get("parentName"),
        "parentId": agent.get("parentId"),
        "depth": agent.get("depth", 0),
        "status": agent.get("status"),
        "steps": _as_int(agent.get("steps")),
        "requests": _as_int(agent.get("requests")),
        "findings": _as_int(agent.get("findings")),
        "children": _as_int(agent.get("children")),
        "objective": _clip(agent.get("objective"), 180 if compact else 320),
        "summary": _clip(agent.get("summary"), 260 if compact else 900),
        "error": _clip(agent.get("error"), 180 if compact else 280),
    }


def _finding_brief(finding: dict[str, Any], *, compact: bool) -> dict[str, Any]:
    out = {
        "id": finding.get("id"),
        "fingerprint": finding.get("fingerprint"),
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "category": finding.get("category"),
        "status": finding.get("status"),
        "confidence": finding.get("confidence"),
        "location": _clip(finding.get("location"), 220),
        "description": _clip(finding.get("description"), 160 if compact else 420),
        "isNew": bool(finding.get("isNew")),
    }
    if not compact:
        out["remediation"] = _clip(finding.get("remediation"), 240)
    return out


def _coverage_brief(summary: dict[str, Any], *, compact: bool) -> dict[str, Any]:
    cov = summary.get("coverage") if isinstance(summary.get("coverage"), dict) else {}
    gaps: list[dict[str, Any]] = []
    raw_gaps = cov.get("gaps") if isinstance(cov.get("gaps"), list) else summary.get("gaps")
    for gap in (raw_gaps or [])[: (4 if compact else 10)]:
        if isinstance(gap, dict):
            gaps.append({
                "asset": _clip(gap.get("asset"), 180),
                "note": _clip(gap.get("gap") or gap.get("note") or "", 180 if compact else 260),
            })
    out = {
        "percent": (summary.get("coveragePercent") if summary.get("coveragePercent") is not None
                    else cov.get("percent")),
        "complete": (bool(summary.get("coverageComplete")) if "coverageComplete" in summary
                     else bool(cov.get("complete")) if cov else None),
        "assetsTotal": _as_int(cov.get("assetsTotal")),
        "assetsCovered": _as_int(cov.get("assetsCovered")),
        "gapCount": _as_int(cov.get("gapCount"), len(gaps)),
        "gaps": gaps,
    }
    ack = summary.get("coverageAcknowledgement")
    if not isinstance(ack, dict):
        ack = cov.get("acknowledgement") if isinstance(cov.get("acknowledgement"), dict) else None
    if isinstance(ack, dict) and ack.get("items"):
        out["acknowledgement"] = {
            "total": _as_int(ack.get("total"), len(ack.get("items") or [])),
            "byCategory": ack.get("byCategory") or {},
            "note": _clip(ack.get("note") or "", 240),
            "items": [{
                "asset": _clip(a.get("asset"), 180),
                "category": a.get("category") or "not_attempted",
                "reason": _clip(a.get("reason"), 180 if compact else 260),
                "nextAction": _clip(a.get("nextAction"), 160 if compact else 240),
                "attemptedAgent": a.get("attemptedAgent") or "",
            } for a in (ack.get("items") or [])[: (6 if compact else 12)] if isinstance(a, dict)],
        }
    return out


def build_program_context(db: Database, target: Any, program_targets: list[Any], *,
                          max_targets: int = 40, max_nodes: int = 60,
                          max_edges: int = 30, max_findings: int = 60,
                          max_ack_items: int = 30) -> dict[str, Any]:
    """Shared memory and continuation context for targets grouped in the same program.

    Program targets keep their own coverage/report records, but later targets (and later
    runs) receive peer findings, peer coverage/acknowledgements, and peer knowledge-graph
    observations so testing continues from prior work instead of starting over.
    """
    pid = str(getattr(target, "program", "") or "").strip()
    if not pid:
        return {}
    pts = [t for t in program_targets if str(getattr(t, "program", "") or "") == pid]
    if not pts:
        pts = [target]
    if not any(t.id == target.id for t in pts):
        pts = [target, *pts]
    peer_targets = [t for t in pts if t.id != target.id]
    peer_ids = [t.id for t in peer_targets]

    targets_digest: list[dict[str, Any]] = []
    peer_coverage: list[dict[str, Any]] = []
    peer_ack_items: list[dict[str, Any]] = []
    for t in pts[:max_targets]:
        latest_rows = db.list_runs(limit=1, target_id=t.id)
        latest = (db.get_run(str(latest_rows[0].get("id"))) if latest_rows else None)
        entry: dict[str, Any] = {
            "id": t.id, "kind": t.kind, "url": t.url, "host": t.host,
            "description": _clip(t.description, 220), "tags": list(t.tags or []),
            "isCurrent": t.id == target.id,
        }
        if latest:
            rt = next((x for x in (latest.get("targets") or [])
                       if x.get("targetId") == t.id), {})
            summ = rt.get("summary") if isinstance(rt.get("summary"), dict) else {}
            cov = summ.get("coverage") if isinstance(summ.get("coverage"), dict) else {}
            ack = summ.get("coverageAcknowledgement")
            if not isinstance(ack, dict):
                ack = cov.get("acknowledgement") if isinstance(cov.get("acknowledgement"), dict) else {}
            progress = {
                "runId": latest.get("id"), "status": rt.get("status") or latest.get("status"),
                "findings": _as_int(rt.get("findings", latest.get("findings"))),
                "coveragePercent": summ.get("coveragePercent", cov.get("percent")),
                "coverageComplete": summ.get("coverageComplete", cov.get("complete")),
                "gapCount": _as_int(cov.get("gapCount"), len(cov.get("gaps") or [])),
                "acknowledgement": {
                    "total": _as_int(ack.get("total"), 0),
                    "byCategory": ack.get("byCategory") or {},
                    "note": _clip(ack.get("note") or "", 200),
                } if ack else {},
            }
            entry["latestRun"] = progress
            if t.id != target.id:
                peer_coverage.append({"targetId": t.id, **progress})
                if ack:
                    for item in ack.get("items") or []:
                        if len(peer_ack_items) >= max_ack_items or not isinstance(item, dict):
                            break
                        peer_ack_items.append({
                            "targetId": t.id,
                            "asset": _clip(item.get("asset"), 180),
                            "category": item.get("category") or "not_attempted",
                            "reason": _clip(item.get("reason"), 180),
                            "nextAction": _clip(item.get("nextAction"), 180),
                        })
        targets_digest.append(entry)

    shared_nodes: list[dict[str, Any]] = []
    shared_edges: list[dict[str, Any]] = []
    if peer_ids:
        placeholders = ",".join("?" for _ in peer_ids)
        with db.session() as c:
            rows = c.execute(
                f"""SELECT target_id, graph, kind, key, name, updated_at, properties_json
                    FROM kg_nodes WHERE target_id IN ({placeholders})
                    ORDER BY updated_at DESC, rowid DESC LIMIT ?""",
                (*peer_ids, max_nodes),
            ).fetchall()
            edge_rows = c.execute(
                f"""SELECT sn.target_id AS target_id, e.graph, e.relation, e.properties_json,
                           sn.name AS src_name, dn.name AS dst_name
                    FROM kg_edges e
                    JOIN kg_nodes sn ON sn.id=e.src_id
                    JOIN kg_nodes dn ON dn.id=e.dst_id
                    WHERE sn.target_id IN ({placeholders}) AND dn.target_id IN ({placeholders})
                    ORDER BY e.id DESC LIMIT ?""",
                (*peer_ids, *peer_ids, max_edges),
            ).fetchall()
        for r in rows:
            props = _unjson(r["properties_json"], {})
            if not isinstance(props, dict):
                props = {}
            note = props.get("note") or props.get("description") or props.get("evidence") or ""
            shared_nodes.append({
                "targetId": r["target_id"], "graph": r["graph"], "kind": r["kind"],
                "key": r["key"], "name": r["name"],
                "note": _clip(note, 200), "source": _clip(props.get("source"), 120),
                "updatedAt": r["updated_at"],
            })
        for r in edge_rows:
            props = _unjson(r["properties_json"], {})
            note = (props.get("note") or props.get("evidence") or "") if isinstance(props, dict) else ""
            shared_edges.append({
                "targetId": r["target_id"], "graph": r["graph"],
                "from": r["src_name"], "relation": r["relation"], "to": r["dst_name"],
                "note": _clip(note, 160),
            })

    peer_findings: list[dict[str, Any]] = []
    if peer_ids:
        severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
        for tid in peer_ids[:20]:
            for f in db.list_findings(target_id=tid, limit=30):
                if f.get("status") == "false_positive":
                    continue
                peer_findings.append({
                    "id": f.get("id"), "targetId": f.get("targetId"),
                    "title": _clip(f.get("title"), 180),
                    "severity": f.get("severity"), "status": f.get("status"),
                    "category": f.get("category"), "location": _clip(f.get("location"), 180),
                })
        peer_findings.sort(key=lambda f: (severity_rank.get(str(f.get("severity")), 4),
                                          str(f.get("targetId") or ""), str(f.get("id") or "")))
        peer_findings = peer_findings[:max_findings]

    peer_leads: list[dict[str, Any]] = []
    peer_observations: list[dict[str, Any]] = []
    if peer_ids:
        for lead in db.list_leads(program=pid, limit=80):
            if str(lead.get("targetId") or "") not in peer_ids:
                continue
            if len(peer_leads) >= 30:
                break
            peer_leads.append({
                "id": lead.get("id"), "targetId": lead.get("targetId"),
                "title": _clip(lead.get("title"), 180),
                "hypothesis": _clip(lead.get("hypothesis"), 260),
                "status": lead.get("status"), "confidence": lead.get("confidence"),
                "evidence": _clip(lead.get("evidence"), 200),
                "nextStep": _clip(lead.get("nextStep"), 160),
                "agentName": lead.get("agentName") or "",
                "verifiedBy": lead.get("verifiedBy"),
                "findingId": lead.get("findingId"),
                "updatedAt": lead.get("updatedAt"),
            })
        peer_obs_all: list[dict[str, Any]] = []
        for tid in peer_ids[:20]:
            for obs in db.list_observations(target_id=tid, limit=4):
                peer_obs_all.append(obs)
        peer_obs_all.sort(key=lambda o: int(o.get("id") or 0), reverse=True)
        for obs in peer_obs_all[:14]:
            props = {
                "id": obs.get("id"), "targetId": obs.get("targetId"),
                "tool": obs.get("tool"), "actionId": obs.get("actionId"),
                "inputPreview": _clip(obs.get("inputPreview"), 160),
                "ok": bool(obs.get("ok")), "exitCode": obs.get("exitCode"),
                "outputBytes": int(obs.get("outputBytes") or 0),
                "outputLines": int(obs.get("outputLines") or 0),
                "outputHash": str(obs.get("outputHash") or "")[:16],
                "summary": _clip(obs.get("summary"), 220),
                "outputPreview": _clip(obs.get("outputPreview"), 300),
                "createdAt": obs.get("createdAt"),
            }
            peer_observations.append(props)

    return {
        "program": pid,
        "targetCount": len(pts),
        "targetIds": [t.id for t in pts[:max_targets]],
        "targets": targets_digest,
        "sharedKnowledge": {
            "nodes": shared_nodes,
            "edges": shared_edges,
            "nodeCount": len(shared_nodes),
            "edgeCount": len(shared_edges),
            "note": ("Knowledge-graph observations recorded by peer targets in the same program. "
                     "Reuse verified facts, discovered assets and tested paths instead of starting over; "
                     "record new program facts with concise notes/evidence and source provenance."),
        },
        "peerFindings": peer_findings,
        "peerLeads": peer_leads,
        "peerObservations": peer_observations,
        "peerCoverage": peer_coverage[:max_targets],
        "peerAcknowledgements": peer_ack_items,
        "continuation": (
            f"Target '{target.id}' is part of program '{pid}' with {len(pts)} target(s). "
            "Targets of the same program execute sequentially in a program run; this payload "
            "carries peer findings, peer leads (dynamic hypotheses/candidates), peer neutral "
            "observations, peer coverage/acknowledgements and shared knowledge. Continue from "
            "that memory, avoid repeating already-verified work or closed gaps, follow up on "
            "open/parked peer leads when relevant, form your own hypotheses from live evidence, "
            "and keep findings and coverage honest (acknowledged gaps are not covered without new "
            "recorded evidence)."
        ),
        "note": (
            "Program memory is shared context across targets in the same program; findings, "
            "leads and coverage remain target-specific and are never marked covered by "
            "acknowledgement alone."
        ),
    }


def _summary_brief(run_summary: dict[str, Any], target_entry: dict[str, Any],
                   target_summary: dict[str, Any], *, agent_count: int) -> dict[str, Any]:
    cov = _coverage_brief(target_summary, compact=True)
    return {
        "findings": _as_int(target_entry.get("findings", target_summary.get("findingCount"))),
        "newFindings": _as_int(target_entry.get("newFindings", target_summary.get("newFindings"))),
        "toolCalls": _as_int(target_entry.get("requests", target_summary.get("toolCallCount"))),
        "mcpCalls": _as_int(target_summary.get("mcpCallCount")),
        "sandboxCommands": _as_int(target_summary.get("sandboxCommandCount")),
        "agents": _as_int(target_summary.get("agentCount"), agent_count),
        "agentSteps": _as_int(target_summary.get("agentSteps")),
        "coveragePercent": cov.get("percent"),
        "coverageComplete": cov.get("complete"),
        "graphNodes": _as_int(target_entry.get("graphNodes", target_summary.get("graphNodes"))),
        "graphEdges": _as_int(target_entry.get("graphEdges", target_summary.get("graphEdges"))),
    }


def _action_agent(action: dict[str, Any], agents_by_id: dict[str, dict[str, Any]]) -> str:
    args = action.get("arguments") or {}
    name = args.get("agentName") if isinstance(args, dict) else None
    if not name:
        agent = agents_by_id.get(str(action.get("agentId") or ""))
        name = (agent or {}).get("name") or ""
    return str(name or "")


def _execution_digest(actions: list[dict[str, Any]], agents_by_id: dict[str, dict[str, Any]],
                      *, compact: bool) -> dict[str, Any]:
    tool_counts: dict[str, int] = {}
    for action in actions:
        tool = str(action.get("tool") or "unknown")
        tool_counts[tool] = tool_counts.get(tool, 0) + 1

    def agent_name(action: dict[str, Any]) -> str:
        return _action_agent(action, agents_by_id)

    sandbox = [a for a in actions if a.get("tool") == "sandbox.exec"]
    mcp = [a for a in actions if a.get("tool") == "mcp.call"]
    steps = [a for a in actions if a.get("tool") == "agent.step"]
    knowledge = [a for a in actions if a.get("tool") == "graph.knowledge"]
    links = [a for a in actions if a.get("tool") == "graph.link"]
    failed = [a for a in actions if not a.get("ok")]

    mcp_tool_counts: dict[str, int] = {}
    for action in mcp:
        args = action.get("arguments") or {}
        name = str(args.get("tool") or "unknown") if isinstance(args, dict) else "unknown"
        mcp_tool_counts[name] = mcp_tool_counts.get(name, 0) + 1

    sandbox_rows: list[dict[str, Any]] = []
    for action in sandbox[-(3 if compact else 10):]:
        args = action.get("arguments") or {}
        res = action.get("result") or {}
        sandbox_rows.append({
            "agent": agent_name(action),
            "step": args.get("step") if isinstance(args, dict) else None,
            "command": _clip(args.get("command") if isinstance(args, dict) else "", 140 if compact else 280),
            "exitCode": res.get("exitCode") if isinstance(res, dict) else None,
            "ok": bool(action.get("ok")),
            "timedOut": bool(res.get("timedOut")) if isinstance(res, dict) else False,
            "output": _clip(
                (res.get("stdout") or res.get("stderr") or action.get("error") or "")
                if isinstance(res, dict) else (action.get("error") or ""),
                110 if compact else 200,
            ),
        })

    mcp_rows: list[dict[str, Any]] = []
    for action in mcp[-(2 if compact else 7):]:
        args = action.get("arguments") or {}
        mcp_rows.append({
            "agent": agent_name(action),
            "step": args.get("step") if isinstance(args, dict) else None,
            "tool": args.get("tool") if isinstance(args, dict) else None,
            "arguments": _clip(args.get("arguments") if isinstance(args, dict) else {}, 120 if compact else 200),
            "ok": bool(action.get("ok")),
            "preview": _clip(action.get("outputText") or action.get("error") or "",
                             110 if compact else 190),
        })

    step_rows: list[dict[str, Any]] = []
    for action in steps[-(3 if compact else 10):]:
        args = action.get("arguments") or {}
        res = action.get("result") or {}
        step_rows.append({
            "agent": agent_name(action),
            "step": args.get("step") if isinstance(args, dict) else None,
            "thought": _clip(
                (args.get("thought") if isinstance(args, dict) else "")
                or (res.get("thought") if isinstance(res, dict) else ""),
                150 if compact else 300,
            ),
            "done": bool(res.get("done")) if isinstance(res, dict) else False,
            "ok": bool(action.get("ok")),
        })

    knowledge_rows: list[dict[str, Any]] = []
    for action in knowledge[-(4 if compact else 12):]:
        args = action.get("arguments") or {}
        props = args.get("properties") if isinstance(args, dict) else {}
        note = ""
        if isinstance(props, dict):
            note = props.get("note") or props.get("description") or ""
        knowledge_rows.append({
            "graph": args.get("graph") if isinstance(args, dict) else None,
            "kind": args.get("kind") if isinstance(args, dict) else None,
            "name": args.get("name") if isinstance(args, dict) else None,
            "note": _clip(note, 150 if compact else 240),
        })
    link_rows = [{
        "graph": (a.get("arguments") or {}).get("graph"),
        "from": (a.get("arguments") or {}).get("from"),
        "relation": (a.get("arguments") or {}).get("relation"),
        "to": (a.get("arguments") or {}).get("to"),
    } for a in links[-(3 if compact else 8):]]

    failure_rows = [{
        "tool": action.get("tool"),
        "label": _clip(action.get("label"), 160),
        "agent": agent_name(action),
        "error": _clip(action.get("error") or "failed", 180),
    } for action in failed[-(3 if compact else 8):]]

    return {
        "toolCounts": tool_counts,
        "mcpToolCounts": mcp_tool_counts,
        "sandboxCommands": sandbox_rows,
        "mcpCalls": mcp_rows,
        "agentSteps": step_rows,
        "knowledge": knowledge_rows,
        "links": link_rows,
        "failures": failure_rows,
    }


def _select_agents(agents: list[dict[str, Any]], limit: int) -> tuple[list[dict[str, Any]], int]:
    if len(agents) <= limit:
        return agents, 0
    root = [a for a in agents if not a.get("parentId")][:1]
    others = [a for a in agents if a.get("parentId")]
    chosen = root + others[-(limit - len(root)):] if limit > len(root) else root[:limit]
    chosen_ids = {id(a) for a in chosen}
    ordered = [a for a in agents if id(a) in chosen_ids][:limit]
    return ordered, len(agents) - len(ordered)


def build_target_history(db: Database, target_id: str, *, exclude_run_id: str | None = None,
                         max_runs: int = PRIOR_RUN_LIMIT,
                         detail_runs: int = PRIOR_RUN_DETAIL_LIMIT,
                         include_execution: bool = True) -> dict[str, Any]:
    """Return bounded context from runs on ``target_id`` before the excluded run."""
    runs_desc = db.list_runs(limit=500, target_id=target_id)
    runs_asc = list(reversed(runs_desc))
    seq_by_id = {str(r["id"]): i + 1 for i, r in enumerate(runs_asc)}
    current_seq = seq_by_id.get(str(exclude_run_id)) if exclude_run_id else None
    if exclude_run_id and current_seq is not None:
        prior = runs_asc[: current_seq - 1]
    else:
        prior = [r for r in runs_asc if str(r.get("id")) != str(exclude_run_id)]
    total_prior = len(prior)
    if not prior:
        return {
            "targetId": target_id,
            "runNumber": current_seq or (len(runs_asc) + 1 if exclude_run_id else total_prior + 1),
            "priorRunCount": 0,
            "includedRunCount": 0,
            "detailRunCount": 0,
            "note": "No earlier runs exist for this target; this is its first recorded run.",
            "runs": [],
            "olderRuns": [],
        }

    included = prior[-max_runs:] if len(prior) > max_runs else prior
    older = prior[:-max_runs] if len(prior) > max_runs else []
    detail_start = max(0, len(included) - max(0, detail_runs))
    detail_ids = {str(r["id"]) for r in included[detail_start:]}

    older_entries = []
    for run in older[-OLDER_RUN_SUMMARY_LIMIT:]:
        full = db.get_run(str(run["id"])) or run
        rt = next((t for t in (full.get("targets") or []) if t.get("targetId") == target_id), {})
        summary = rt.get("summary") or {}
        cov = _coverage_brief(summary, compact=True)
        older_entries.append({
            "runNumber": seq_by_id.get(str(run["id"])),
            "runId": run["id"],
            "status": run.get("status"),
            "goal": _clip(run.get("goal"), 140),
            "startedAt": run.get("startedAt"),
            "findings": _as_int(rt.get("findings", run.get("findings"))),
            "newFindings": _as_int(rt.get("newFindings", run.get("newFindings"))),
            "toolCalls": _as_int(rt.get("requests", run.get("requests"))),
            "coveragePercent": cov.get("percent"),
            "coverageComplete": cov.get("complete"),
            "error": _clip(rt.get("summary", {}).get("error") or run.get("error"), 180),
        })

    entries: list[dict[str, Any]] = []
    for run in included:
        rid = str(run["id"])
        full = db.get_run(rid) or run
        rt = next((t for t in (full.get("targets") or []) if t.get("targetId") == target_id), {})
        summary = rt.get("summary") or {}
        compact = rid not in detail_ids
        agents = db.list_agents(run_id=rid, target_id=target_id)
        agents_by_id = {str(a["id"]): a for a in agents}
        for brief in agents:
            parent = agents_by_id.get(str(brief.get("parentId") or ""))
            brief["parentName"] = parent.get("name") if parent else None
        selected_agents, omitted_agents = _select_agents(agents, 6 if compact else 12)
        agent_rows = [_agent_brief(a, compact=compact) for a in selected_agents]

        findings = [f for f in db.list_run_findings(rid) if f.get("targetId") == target_id]
        finding_rows = [_finding_brief(f, compact=compact)
                        for f in findings[: (8 if compact else 15)]]

        entry: dict[str, Any] = {
            "runNumber": seq_by_id.get(rid),
            "runId": rid,
            "status": run.get("status"),
            "goal": _clip(run.get("goal"), 180 if compact else 260),
            "startedAt": run.get("startedAt"),
            "finishedAt": run.get("finishedAt"),
            "durationMs": run.get("durationMs"),
            "error": _clip(summary.get("error") or run.get("error"), 200 if compact else 320),
            "summary": _summary_brief(full.get("summary") or {}, rt, summary, agent_count=len(agents)),
            "coverage": _coverage_brief(summary, compact=compact),
            "agents": agent_rows,
            "findings": finding_rows,
        }
        if omitted_agents:
            entry["omittedAgents"] = omitted_agents
        if include_execution:
            actions = [a for a in db.list_actions(rid) if a.get("targetId") == target_id]
            entry["execution"] = _execution_digest(actions, agents_by_id, compact=compact)
        if not compact:
            report = db.get_report(rid)
            if report:
                sections = report.get("sections") or []
                exec_summary = next((s.get("body") for s in sections if s.get("id") == "summary"), "")
                if not exec_summary:
                    exec_summary = str(report.get("markdown") or "")[:1200]
                entry["reportExecutiveSummary"] = _clip(exec_summary, 1200)
        entries.append(entry)

    result = {
        "targetId": target_id,
        "runNumber": current_seq or (total_prior + 1),
        "priorRunCount": total_prior,
        "includedRunCount": len(entries),
        "detailRunCount": len(detail_ids),
        "note": HISTORY_NOTE,
        "runs": entries,
        "olderRuns": older_entries,
    }
    _fit_history_budget(result)
    return result


def _history_size(history: dict[str, Any]) -> int:
    try:
        return len(json.dumps(history, ensure_ascii=False, default=str))
    except Exception:
        return MAX_HISTORY_CHARS + 1


def _compact_older_entry(run: dict[str, Any], history: dict[str, Any]) -> dict[str, Any]:
    cov = run.get("coverage") or {}
    summary = run.get("summary") or {}
    return {
        "runNumber": run.get("runNumber"),
        "runId": run.get("runId"),
        "status": run.get("status"),
        "goal": _clip(run.get("goal"), 140),
        "startedAt": run.get("startedAt"),
        "findings": _as_int(summary.get("findings")),
        "newFindings": _as_int(summary.get("newFindings")),
        "toolCalls": _as_int(summary.get("toolCalls")),
        "coveragePercent": cov.get("percent"),
        "coverageComplete": cov.get("complete"),
        "error": _clip(run.get("error"), 160),
    }


def _shrink_run(run: dict[str, Any]) -> bool:
    """Drop lower-value detail from one prior run; return True when something changed."""
    changed = False
    ex = run.get("execution")
    if isinstance(ex, dict) and any(ex.get(k) for k in
                                    ("sandboxCommands", "mcpCalls", "agentSteps", "knowledge", "links", "failures")):
        run["execution"] = {
            "toolCounts": ex.get("toolCounts") or {},
            "mcpToolCounts": ex.get("mcpToolCounts") or {},
            "note": ("Detailed command/MCP/step lists for this earlier run were compacted; open the run's "
                     "detail view for the full execution trace."),
        }
        changed = True
    if run.get("reportExecutiveSummary"):
        run.pop("reportExecutiveSummary", None)
        changed = True
    agents = run.get("agents")
    if isinstance(agents, list) and len(agents) > 4:
        run["agents"] = agents[:1] + agents[-3:]
        changed = True
    if isinstance(agents, list):
        for a in run.get("agents") or []:
            if isinstance(a, dict):
                for key, limit in (("summary", 220), ("objective", 120), ("error", 120)):
                    if isinstance(a.get(key), str) and len(a[key]) > limit:
                        a[key] = _clip(a[key], limit)
                        changed = True
    findings = run.get("findings")
    if isinstance(findings, list) and len(findings) > 6:
        run["findings"] = findings[:6]
        changed = True
    for f in run.get("findings") or []:
        if isinstance(f, dict):
            if "remediation" in f:
                f.pop("remediation", None)
                changed = True
            if isinstance(f.get("description"), str) and len(f["description"]) > 140:
                f["description"] = _clip(f["description"], 140)
                changed = True
    cov = run.get("coverage")
    if isinstance(cov, dict) and isinstance(cov.get("gaps"), list) and len(cov["gaps"]) > 4:
        cov["gaps"] = cov["gaps"][:4]
        changed = True
    return changed


def _fit_history_budget(history: dict[str, Any], max_chars: int = MAX_HISTORY_CHARS) -> None:
    """Keep accumulated run history bounded while preserving every prior run compactly."""
    if _history_size(history) <= max_chars:
        return
    # Shrink oldest runs first so the newest execution detail survives longest.
    guard = 0
    while _history_size(history) > max_chars and guard < 100:
        guard += 1
        changed = False
        for run in history.get("runs") or []:
            if _shrink_run(run):
                changed = True
                break
        if changed:
            continue
        if len(history.get("runs") or []) > 1:
            moved = history["runs"].pop(0)
            entry = _compact_older_entry(moved, history)
            older = list(history.get("olderRuns") or [])
            older.append(entry)
            older.sort(key=lambda x: (x.get("runNumber") is None, x.get("runNumber") or 0))
            history["olderRuns"] = older[-OLDER_RUN_SUMMARY_LIMIT:]
            changed = True
        if not changed:
            # One huge run remains: keep its summary/agents/findings but drop remaining prose detail.
            for run in history.get("runs") or []:
                if isinstance(run.get("execution"), dict):
                    run["execution"] = {"toolCounts": run["execution"].get("toolCounts") or {}}
                    changed = True
                    break
                for key in ("findings", "coverage", "agents"):
                    if key in run:
                        if key == "findings":
                            run[key] = [{k: f.get(k) for k in ("id", "title", "severity", "status")}
                                        for f in run[key][:4]]
                        elif key == "coverage":
                            run[key] = {k: run[key].get(k) for k in ("percent", "complete", "gapCount")}
                        else:
                            run[key] = [{k: a.get(k) for k in ("name", "role", "status", "summary")}
                                        for a in run[key][:3]]
                        changed = True
                        break
                if changed:
                    break
        if not changed:
            break
    history["includedRunCount"] = len(history.get("runs") or [])


def brief_history(history: dict[str, Any] | None, *, max_runs: int = 5) -> dict[str, Any]:
    """Strip large execution details for coverage/report prompts."""
    if not history:
        return {"priorRunCount": 0, "runs": [], "olderRuns": []}
    runs = []
    for run in (history.get("runs") or [])[-max_runs:]:
        runs.append({
            "runNumber": run.get("runNumber"),
            "runId": run.get("runId"),
            "status": run.get("status"),
            "goal": run.get("goal"),
            "startedAt": run.get("startedAt"),
            "error": run.get("error"),
            "summary": run.get("summary"),
            "coverage": run.get("coverage"),
            "agents": [{k: a.get(k) for k in ("name", "role", "status", "steps", "requests", "findings",
                                              "summary", "error")}
                       for a in (run.get("agents") or [])[:6]],
            "findings": [{k: f.get(k) for k in ("id", "title", "severity", "status", "location")}
                         for f in (run.get("findings") or [])[:8]],
        })
    return {
        "targetId": history.get("targetId"),
        "runNumber": history.get("runNumber"),
        "priorRunCount": history.get("priorRunCount", len(runs)),
        "includedRunCount": len(runs),
        "note": history.get("note"),
        "runs": runs,
        "olderRuns": (history.get("olderRuns") or [])[-10:],
    }


# --------------------------------------------------------------------------- run Q&A context
def _action_digest(action: dict[str, Any], agents_by_id: dict[str, dict[str, Any]],
                   *, long: bool = False) -> dict[str, Any]:
    args = action.get("arguments") or {}
    res = action.get("result") or {}
    tool = str(action.get("tool") or "")
    out: dict[str, Any] = {
        "idx": action.get("idx"),
        "category": action.get("category"),
        "tool": tool,
        "agent": _action_agent(action, agents_by_id),
        "agentId": action.get("agentId"),
        "label": _clip(action.get("label"), 220 if long else 160),
        "ok": bool(action.get("ok")),
        "error": _clip(action.get("error"), 280 if long else 180) or None,
        "durationMs": _as_int(action.get("durationMs")),
        "createdAt": action.get("createdAt"),
    }
    if isinstance(args, dict):
        if tool == "sandbox.exec":
            out["command"] = _clip(args.get("command"), 520 if long else 300)
            out["step"] = args.get("step")
            if isinstance(res, dict):
                out["exitCode"] = res.get("exitCode")
                out["timedOut"] = bool(res.get("timedOut"))
                out["stopped"] = bool(res.get("stopped"))
                out["stdout"] = _clip(res.get("stdout"), 500 if long else 240)
                out["stderr"] = _clip(res.get("stderr"), 300 if long else 160)
        elif tool == "mcp.call":
            out["mcpTool"] = args.get("tool")
            out["server"] = args.get("server")
            out["step"] = args.get("step")
            out["arguments"] = _clip(args.get("arguments"), 360 if long else 240)
            if isinstance(res, dict):
                preview = action.get("outputText") or res.get("textPreview") or ""
            else:
                preview = action.get("outputText") or ""
            out["preview"] = _clip(preview, 360 if long else 220)
            out["isError"] = bool(res.get("isError")) if isinstance(res, dict) else False
        elif tool == "agent.step":
            out["step"] = args.get("step")
            out["thought"] = _clip(args.get("thought") or (res.get("thought") if isinstance(res, dict) else ""),
                                   620 if long else 360)
            out["done"] = bool(res.get("done")) if isinstance(res, dict) else False
            for key, alt in (("spawnCount", "spawn"), ("mcpCount", "mcp"),
                             ("sandboxCount", "sandbox"), ("findingCount", "findings")):
                value = res.get(key) if isinstance(res, dict) and res.get(key) is not None else len(args.get(alt) or [])
                out[key] = _as_int(value)
        elif tool == "agent.spawn":
            out["spawnName"] = args.get("name") or (args.get("spec") or {}).get("name")
            out["spawnRole"] = args.get("role") or (args.get("spec") or {}).get("role")
            out["spawnDepth"] = args.get("depth") if args.get("depth") is not None else (args.get("spec") or {}).get("depth")
            out["spawnObjective"] = _clip(args.get("objective") or (args.get("spec") or {}).get("objective"), 260)
        elif tool == "agent.message":
            out["to"] = args.get("to")
            out["message"] = _clip(args.get("message"), 520 if long else 320)
        elif tool == "finding.record":
            out["severity"] = res.get("severity") if isinstance(res, dict) else None
            out["findingId"] = res.get("findingId") if isinstance(res, dict) else None
            out["isNew"] = bool(res.get("isNew")) if isinstance(res, dict) else False
        elif tool == "skill.call":
            out["action"] = args.get("action")
            out["input"] = _clip(args.get("input"), 200)
            out["preview"] = _clip(action.get("outputText"), 220)
        elif tool in ("graph.knowledge", "graph.link"):
            out["graph"] = args.get("graph")
            out["kind"] = args.get("kind")
            out["name"] = args.get("name")
            out["from"] = args.get("from")
            out["relation"] = args.get("relation")
            out["to"] = args.get("to")
            props = args.get("properties") if isinstance(args.get("properties"), dict) else {}
            out["note"] = _clip(props.get("note") or props.get("description") or "", 240)
        elif tool == "coverage.review":
            out["round"] = args.get("round")
            out["coverageComplete"] = args.get("coverageComplete")
            out["gaps"] = _clip(args.get("gaps"), 360 if long else 240)
            out["summary"] = _clip(res.get("summary") if isinstance(res, dict) else "", 420 if long else 260)
            out["engineComplete"] = bool(res.get("engineComplete")) if isinstance(res, dict) else False
        else:
            out["arguments"] = _clip(args, 260 if long else 180)
    return out


def _focus_agent_detail(db: Database, run_id: str, agent_id: str,
                        agents_by_id: dict[str, dict[str, Any]],
                        actions: list[dict[str, Any]]) -> dict[str, Any]:
    agent = agents_by_id.get(agent_id) or {}
    own = [a for a in actions if str(a.get("agentId") or "") == agent_id]
    return {
        "agent": {
            "id": agent.get("id"), "name": agent.get("name"), "role": agent.get("role"),
            "parentId": agent.get("parentId"), "depth": agent.get("depth"),
            "status": agent.get("status"), "steps": agent.get("steps"),
            "requests": agent.get("requests"), "findings": agent.get("findings"),
            "children": agent.get("children"), "durationMs": agent.get("durationMs"),
            "objective": _clip(agent.get("objective"), 1200),
            "summary": _clip(agent.get("summary"), 2000),
            "error": _clip(agent.get("error"), 500),
        },
        "actionCount": len(own),
        "actions": [_action_digest(a, agents_by_id, long=True) for a in own[-90:]],
    }


def build_run_qa_context(db: Database, run_id: str, *, config: Any = None,
                         target_id: str | None = None,
                         agent_id: str | None = None) -> dict[str, Any]:
    """Build the grounded evidence payload used by the "Ask the agent" feature."""
    run = db.get_run(run_id)
    if run is None:
        raise KeyError(run_id)
    agents = db.list_agents(run_id=run_id)
    actions_all = db.list_actions(run_id)
    findings_all = db.list_run_findings(run_id)
    agents_by_id = {str(a["id"]): a for a in agents}
    for agent in agents:
        parent = agents_by_id.get(str(agent.get("parentId") or ""))
        agent["parentName"] = parent.get("name") if parent else None
    cfg_by_id = {t.id: t for t in config.targets} if config is not None else {}

    scoped_agents = [a for a in agents if not target_id or a.get("targetId") == target_id]
    scoped_actions = [a for a in actions_all if not target_id or a.get("targetId") == target_id]
    scoped_findings = [f for f in findings_all if not target_id or f.get("targetId") == target_id]

    focus_agent = next((a for a in agents if str(a.get("id")) == str(agent_id)), None) if agent_id else None
    detail_actions = ([a for a in scoped_actions if str(a.get("agentId") or "") == str(agent_id)]
                      if agent_id else scoped_actions)

    by_status: dict[str, int] = {}
    for a in scoped_agents:
        key = str(a.get("status") or "unknown")
        by_status[key] = by_status.get(key, 0) + 1
    by_tool: dict[str, int] = {}
    for a in scoped_actions:
        key = str(a.get("tool") or "unknown")
        by_tool[key] = by_tool.get(key, 0) + 1
    failed_actions = [a for a in scoped_actions if not a.get("ok")]

    def target_info(rt: dict[str, Any]) -> dict[str, Any]:
        tid = str(rt.get("targetId"))
        t = cfg_by_id.get(tid)
        summary = rt.get("summary") or {}
        cov = summary.get("coverage") if isinstance(summary.get("coverage"), dict) else {}
        raw_gaps = cov.get("gaps") if isinstance(cov.get("gaps"), list) else summary.get("gaps") or []
        gaps = [{
            "asset": _clip(g.get("asset"), 220) if isinstance(g, dict) else _clip(g, 220),
            "gap": _clip(g.get("gap") or g.get("note") if isinstance(g, dict) else "", 260),
        } for g in raw_gaps[:20]]
        return {
            "targetId": tid,
            "status": rt.get("status"),
            "url": t.url if t else None,
            "host": t.host if t else summary.get("host"),
            "kind": t.kind if t else None,
            "description": t.description if t else None,
            "durationMs": rt.get("durationMs"),
            "requests": rt.get("requests"),
            "findings": rt.get("findings"),
            "newFindings": rt.get("newFindings"),
            "graphNodes": rt.get("graphNodes"),
            "graphEdges": rt.get("graphEdges"),
            "error": _clip(summary.get("error"), 400) or None,
            "coverage": {
                "percent": summary.get("coveragePercent", cov.get("percent")),
                "complete": summary.get("coverageComplete", cov.get("complete")),
                "assetsTotal": _as_int(cov.get("assetsTotal")),
                "assetsCovered": _as_int(cov.get("assetsCovered")),
                "gapCount": _as_int(cov.get("gapCount"), len(gaps)),
                "gaps": gaps,
            },
        }

    targets = [target_info(rt) for rt in (run.get("targets") or [])
               if not target_id or str(rt.get("targetId")) == str(target_id)]

    run_summary = run.get("summary") or {}
    summary_digest = {
        "phaseName": run_summary.get("phaseName"),
        "targetCount": run_summary.get("targetCount"),
        "completedTargets": run_summary.get("completedTargets"),
        "failedTargets": run_summary.get("failedTargets"),
        "stoppedTargets": run_summary.get("stoppedTargets"),
        "requests": run_summary.get("requests"),
        "toolCalls": run_summary.get("toolCalls"),
        "mcpCalls": run_summary.get("mcpCalls"),
        "sandboxCommands": run_summary.get("sandboxCommands"),
        "findings": run_summary.get("findings"),
        "newFindings": run_summary.get("newFindings"),
        "agentCount": run_summary.get("agentCount"),
        "spawnedAgentCount": run_summary.get("spawnedAgentCount"),
        "maxAgentDepth": run_summary.get("maxAgentDepth"),
        "graphNodes": run_summary.get("graphNodes"),
        "graphEdges": run_summary.get("graphEdges"),
        "coveragePercent": run_summary.get("coveragePercent"),
        "coverageComplete": run_summary.get("coverageComplete"),
        "reportAvailable": run_summary.get("reportAvailable"),
        "llm": run_summary.get("llm"),
    }

    events_desc = db.list_events(limit=60, order="desc", run_id=run_id,
                                 target_id=target_id)
    recent_events = [{
        "createdAt": e.get("createdAt"),
        "type": e.get("type"),
        "targetId": e.get("targetId"),
        "message": _clip(e.get("message"), 420),
    } for e in reversed(events_desc)]

    report = db.get_report(run_id)
    report_digest = None
    if report:
        report_digest = {
            "title": report.get("title"),
            "generatedAt": report.get("generatedAt"),
            "source": report.get("source"),
            "meta": {
                k: v for k, v in (report.get("meta") or {}).items()
                if k in ("status", "runId", "findings", "newFindings", "toolCalls", "mcpCalls",
                         "sandboxCommands", "agentCount", "coveragePercent", "coverageComplete",
                         "narrativeGenerated", "reportError")
            },
            "sections": [{
                "id": s.get("id"), "title": s.get("title"),
                "body": _clip(s.get("body"), 2600),
            } for s in (report.get("sections") or [])],
        }

    previous_runs: dict[str, Any] = {}
    for tid in {str(t.get("targetId")) for t in targets}:
        hist = build_target_history(db, tid, exclude_run_id=run_id, max_runs=5,
                                    detail_runs=1, include_execution=True)
        if hist.get("priorRunCount"):
            previous_runs[tid] = hist

    recent_actions = [_action_digest(a, agents_by_id, long=False)
                      for a in scoped_actions[-30:]]

    context: dict[str, Any] = {
        "run": {
            "id": run.get("id"),
            "goal": run.get("goal"),
            "status": run.get("status"),
            "phase": run.get("phase"),
            "createdAt": run.get("createdAt"),
            "startedAt": run.get("startedAt"),
            "finishedAt": run.get("finishedAt"),
            "durationMs": run.get("durationMs"),
            "error": _clip(run.get("error"), 600) or None,
            "stopRequested": bool(run.get("stopRequested")),
            "targetIds": run.get("targetIds") or [],
            "requests": run.get("requests"),
            "findings": run.get("findings"),
            "newFindings": run.get("newFindings"),
            "summary": summary_digest,
        },
        "progress": {
            "inProgress": run.get("status") in ("queued", "running"),
            "status": run.get("status"),
            "agentsByStatus": by_status,
            "actionsByTool": by_tool,
            "failedActionCount": len(failed_actions),
            "lastActionAt": scoped_actions[-1].get("createdAt") if scoped_actions else None,
            "lastEventAt": recent_events[-1].get("createdAt") if recent_events else None,
            "liveNote": (
                "This run is still queued or running. The context is a live snapshot of what has been "
                "recorded so far; unrecorded work may still be in progress."
                if run.get("status") in ("queued", "running") else
                "This run has reached a terminal status; the context contains its final recorded trace."
            ),
        },
        "focus": {"targetId": target_id, "agentId": agent_id,
                  "agentName": focus_agent.get("name") if focus_agent else None},
        "targets": targets,
        "agentCountTotal": len(scoped_agents),
        "findingsTotal": len(scoped_findings),
        "agents": [{**_agent_brief(a, compact=False), "startedAt": a.get("startedAt"),
                    "finishedAt": a.get("finishedAt"), "durationMs": a.get("durationMs"),
                    "tokenUsage": a.get("tokenUsage")} for a in scoped_agents[:120]],
        "findings": [{
            **_finding_brief(f, compact=False),
            "targetId": f.get("targetId"), "statusNote": f.get("statusNote"),
            "evidence": _clip(f.get("evidence"), 750),
            "references": f.get("references") or [],
            "firstSeen": f.get("firstSeen"), "lastSeen": f.get("lastSeen"),
            "lastRunId": f.get("lastRunId"), "seenCount": f.get("seenCount"),
            "isNew": bool(f.get("isNew")),
        } for f in scoped_findings[:40]],
        "recentEvents": recent_events,
        "actionCounts": {"byTool": by_tool, "total": len(scoped_actions),
                         "failed": len(failed_actions)},
        "recentActions": recent_actions,
        "agentSteps": [_action_digest(a, agents_by_id, long=True)
                       for a in detail_actions if a.get("tool") == "agent.step"][-40:],
        "sandboxCommands": [_action_digest(a, agents_by_id, long=True)
                            for a in detail_actions if a.get("tool") == "sandbox.exec"][-30:],
        "mcpCalls": [_action_digest(a, agents_by_id, long=True)
                     for a in detail_actions if a.get("tool") == "mcp.call"][-25:],
        "messages": [_action_digest(a, agents_by_id, long=False)
                     for a in detail_actions if a.get("tool") == "agent.message"][-20:],
        "operatorTasks": db.list_run_tasks(run_id, limit=50),
        "skills": [_action_digest(a, agents_by_id, long=False)
                   for a in detail_actions if a.get("tool") == "skill.call"][-15:],
        "knowledge": [_action_digest(a, agents_by_id, long=False)
                      for a in detail_actions if a.get("tool") in ("graph.knowledge", "graph.link")][-25:],
        "coverageReviews": [_action_digest(a, agents_by_id, long=True)
                            for a in detail_actions if a.get("tool") == "coverage.review"][-20:],
        "failures": [_action_digest(a, agents_by_id, long=False) for a in failed_actions[-25:]],
        "report": report_digest,
        "previousRuns": previous_runs,
        "note": (
            "All facts come from the recorded RedTeam Harness run above. Findings are evidence-backed "
            "LLM observations and keep any operator triage statuses shown. If the run is live, treat "
            "the snapshot as partial and say what has not been recorded yet."
        ),
    }
    if agent_id:
        context["focusAgent"] = _focus_agent_detail(db, run_id, str(agent_id), agents_by_id, actions_all)
    return context
