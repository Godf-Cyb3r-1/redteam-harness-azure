"""Evidence-backed Application Intelligence Graph traversal and investigation traces."""
from __future__ import annotations

import json
from typing import Any

from . import discovery, intelligence
from .db import Database


def _j(raw: Any, default: Any) -> Any:
    try:
        return json.loads(raw) if raw else default
    except Exception:
        return default


def _node(n: dict[str, Any]) -> dict[str, Any]:
    props = n.get("properties") or {}
    return {"key": n["key"], "kind": n["kind"], "name": n["name"], "properties": props,
            "provenance": {"source": n.get("source"), "confidence": n.get("confidence"),
                           "evidenceActionId": n.get("evidenceActionId"),
                           "updatedAt": n.get("updatedAt")}}


def _edge(e: dict[str, Any]) -> dict[str, Any]:
    return {"from": e["from"], "to": e["to"], "relation": e["relation"],
            "properties": e.get("properties") or {},
            "provenance": {"source": e.get("source"), "confidence": e.get("confidence"),
                           "evidenceActionId": e.get("evidenceActionId")}}


def _resolve_start(nodes: list[dict[str, Any]], start: str) -> list[dict[str, Any]]:
    if not start:
        return []
    exact = [n for n in nodes if n["key"] == start]
    if exact:
        return exact
    low = start.lower()
    matches = [n for n in nodes if n["name"].lower() == low]
    if matches:
        return matches
    return [n for n in nodes if low in n["key"].lower() or low in n["name"].lower()][:5]


def query_graph(db: Database, target_id: str, *, start: str = "", kind: str = "",
                relation: str = "", direction: str = "both", depth: int = 2,
                text: str = "", limit: int = 200) -> dict[str, Any]:
    """Traverse the application graph returning nodes/edges with provenance and linked evidence."""
    intelligence.ensure_schema(db)
    graph = intelligence.graph_payload(db, target_id)
    nodes_by_key = {n["key"]: n for n in graph["nodes"]}
    all_edges = graph["edges"]
    max_depth = max(1, min(int(depth or 1), 6))
    limit = max(1, min(int(limit or 200), 1000))
    selected_nodes: dict[str, dict[str, Any]] = {}
    selected_edges: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add_edge(e: dict[str, Any]) -> None:
        selected_edges[(e["from"], e["to"], e["relation"])] = e
        for k in (e["from"], e["to"]):
            if k in nodes_by_key and len(selected_nodes) < limit:
                selected_nodes.setdefault(k, nodes_by_key[k])

    starts = _resolve_start(graph["nodes"], start) if start else []
    if starts:
        frontier = [n["key"] for n in starts]
        for k in frontier:
            selected_nodes[k] = nodes_by_key[k]
        visited = set(frontier)
        for _ in range(max_depth):
            nxt: list[str] = []
            for key in frontier:
                for e in all_edges:
                    if relation and e["relation"] != relation:
                        continue
                    ok = ((direction in ("out", "both") and e["from"] == key) or
                          (direction in ("in", "both") and e["to"] == key))
                    if not ok:
                        continue
                    other = e["to"] if e["from"] == key else e["from"]
                    if other not in nodes_by_key:
                        continue
                    add_edge(e)
                    if other not in visited and len(visited) < limit:
                        visited.add(other); nxt.append(other)
            frontier = nxt
            if not frontier:
                break
    else:
        low = text.lower()
        for n in graph["nodes"]:
            if kind and n["kind"] != kind:
                continue
            if low and low not in n["name"].lower() and low not in json.dumps(n.get("properties") or {}, default=str).lower():
                continue
            if len(selected_nodes) < limit:
                selected_nodes[n["key"]] = n
        for e in all_edges:
            if relation and e["relation"] != relation:
                continue
            if e["from"] in selected_nodes or e["to"] in selected_nodes:
                add_edge(e)

    nodes = [_node(n) for n in selected_nodes.values()]
    edges = [_edge(e) for e in selected_edges.values()]
    # linked evidence records
    action_ids: set[int] = set()
    interaction_ids: set[int] = set()
    for n in nodes:
        aid = n["provenance"].get("evidenceActionId")
        if aid is not None:
            action_ids.add(int(aid))
        for k in ("interactionId", "lastInteractionId"):
            if isinstance(n["properties"].get(k), int):
                interaction_ids.add(int(n["properties"][k]))
    for e in edges:
        aid = e["provenance"].get("evidenceActionId")
        if aid is not None:
            action_ids.add(int(aid))
        for k in ("interactionId", "evidenceActionId"):
            if isinstance(e["properties"].get(k), int):
                if k == "interactionId":
                    interaction_ids.add(int(e["properties"][k]))
                else:
                    action_ids.add(int(e["properties"][k]))
    evidence_interactions = []
    evidence_browser = []
    if action_ids or interaction_ids:
        with db.session() as c:
            rows = c.execute("SELECT id,target_id,identity,method,path,status,source,sequence_id,step_index,ui_action,ui_state,evidence_action_id,created_at FROM app_interactions WHERE target_id=? ORDER BY id", (target_id,)).fetchall()
            for r in rows:
                if r["id"] in interaction_ids or (r["evidence_action_id"] is not None and int(r["evidence_action_id"]) in action_ids):
                    evidence_interactions.append(dict(r))
                    if len(evidence_interactions) >= 50:
                        break
            brows = c.execute("SELECT id,sequence_id,step_index,event_type,request_id,method,path,status,interaction_id,evidence_action_id,created_at FROM browser_events WHERE target_id=? ORDER BY id", (target_id,)).fetchall()
            for r in brows:
                if (r["evidence_action_id"] is not None and int(r["evidence_action_id"]) in action_ids) or \
                   (r["interaction_id"] is not None and int(r["interaction_id"]) in interaction_ids):
                    evidence_browser.append(dict(r))
                    if len(evidence_browser) >= 50:
                        break
    return {"targetId": target_id, "start": start, "depth": max_depth,
            "counts": {"nodes": len(nodes), "edges": len(edges),
                       "interactions": len(evidence_interactions), "browserEvents": len(evidence_browser)},
            "nodes": nodes, "edges": edges,
            "evidence": {"interactions": evidence_interactions, "browserEvents": evidence_browser}}


def evidence_trace(db: Database, target_id: str, investigation_id: str) -> dict[str, Any] | None:
    """Complete source -> graph -> runtime/browser -> execution -> verification trace."""
    intelligence.ensure_schema(db)
    with db.session() as c:
        inv_row = c.execute("SELECT * FROM investigations WHERE id=? AND target_id=?",
                            (investigation_id, target_id)).fetchone()
        if inv_row is None:
            return None
        exec_rows = c.execute("SELECT * FROM execution_runs WHERE investigation_id=? ORDER BY id", (investigation_id,)).fetchall()
        try:
            ver_rows = c.execute("SELECT * FROM verification_records WHERE investigation_id=? ORDER BY id", (investigation_id,)).fetchall()
        except Exception:
            ver_rows = []
    inv = intelligence._inv_row(inv_row)
    supporting = _j(inv.get("supportingEvidence"), None)
    if not isinstance(supporting, dict):
        supporting = {"summary": inv.get("supportingEvidence") or ""}
    executions = []
    for r in exec_rows:
        executions.append({
            "id": r["id"], "status": r["status"], "integrityHash": r["integrity_hash"],
            "executedAt": r["executed_at"],
            "plan": _j(r["plan_json"], {}),
            "assertions": _j(r["assertions_json"], {}),
            "steps": _j(r["steps_json"], []),
            "replay": _j(r["replay_json"], {}),
            "artifactManifest": _j(r["artifact_manifest_json"], []),
        })
    verifications = []
    for r in ver_rows:
        d = dict(r)
        verifications.append(d)

    # locate related graph evidence by operation label/path
    graph = intelligence.graph_payload(db, target_id)
    title_low = (inv.get("title") or "").lower()
    obj = str(inv.get("objectRef") or "")
    norm_obj = discovery.normalize_path(obj) if obj.startswith("/") else ""
    related_nodes: list[str] = []
    related_edges: list[dict[str, Any]] = []
    op_keys = set()
    for n in graph["nodes"]:
        props = n.get("properties") or {}
        if n["kind"] == "operation":
            label = f"{str(props.get('method') or '').lower()} {str(props.get('path') or '').lower()}"
            path = str(props.get("path") or "")
            if (norm_obj and discovery.normalize_path(path) == norm_obj) or (label and label in title_low) or \
               (path and path.lower() in title_low):
                op_keys.add(n["key"])
                related_nodes.append(n["key"])
        elif n["kind"] in ("source", "source_function", "guard", "sink", "condition", "sensitive_data", "controller", "validator", "data_model"):
            pass
    # BFS two hops around matched operations + direct source matches
    frontier = set(op_keys)
    seen_nodes = set(op_keys)
    for _ in range(2):
        nxt = set()
        for e in graph["edges"]:
            if e["from"] in frontier or e["to"] in frontier:
                if not any(x["from"] == e["from"] and x["to"] == e["to"] and x["relation"] == e["relation"] for x in related_edges):
                    related_edges.append(e)
                for k in (e["from"], e["to"]):
                    if k not in seen_nodes:
                        seen_nodes.add(k); nxt.add(k)
        frontier = nxt
    nodes_by_key = {n["key"]: n for n in graph["nodes"]}
    graph_nodes = [{"key": k, "kind": (nodes_by_key[k].get("kind") if k in nodes_by_key else ""),
                    "name": (nodes_by_key[k].get("name") if k in nodes_by_key else ""),
                    "properties": (nodes_by_key[k].get("properties") if k in nodes_by_key else {}),
                    "provenance": {"source": nodes_by_key[k].get("source"), "confidence": nodes_by_key[k].get("confidence")}
                    if k in nodes_by_key else {}}
                   for k in sorted(seen_nodes) if k in nodes_by_key]

    # interactions/browser events referenced or matching operation
    interactions = discovery.list_interactions(db, target_id)
    matched_interactions = []
    for it in interactions:
        if norm_obj and discovery.normalize_path(it["path"]) == norm_obj:
            matched_interactions.append(it)
        elif f"{it['method']} {discovery.normalize_path(it['path'])}".lower() in title_low:
            matched_interactions.append(it)
    seq_ids = {str(it.get("sequence_id")) for it in matched_interactions if it.get("sequence_id")}
    for b in supporting.get("combinedEvidence", {}).get("browser", []) if isinstance(supporting.get("combinedEvidence"), dict) else []:
        if isinstance(b, dict) and b.get("sequenceId"):
            seq_ids.add(str(b["sequenceId"]))
    with db.session() as c:
        events = []
        if seq_ids:
            placeholders = ",".join("?" for _ in seq_ids)
            rows = c.execute(f"SELECT * FROM browser_events WHERE target_id=? AND sequence_id IN ({placeholders}) ORDER BY id",
                             (target_id, *sorted(seq_ids))).fetchall()
            events = [dict(r) for r in rows]
        if not events:
            rows = c.execute("SELECT * FROM browser_events WHERE target_id=? ORDER BY id DESC LIMIT 30", (target_id,)).fetchall()
            events = [dict(r) for r in rows]
    invariants = intelligence.list_invariants(db, target_id)
    related_invariants = [i for i in invariants if (obj and (obj in json.dumps(i.get("scope") or {}) or obj in i["statement"]))
                          or (inv.get("invariantId") and i["id"] == inv.get("invariantId"))]
    intel_records = []
    try:
        from .intel_providers import sync as _intel_sync
        ids = supporting.get("intelRecordIds") or supporting.get("intelContextRecordIds") or []
        if isinstance(ids, list) and ids:
            intel_records = _intel_sync.get_records_by_ids(db, ids)
    except Exception:
        intel_records = []
    return {
        "investigation": inv, "supportingEvidence": supporting,
        "evidenceSources": supporting.get("evidenceSources") or [],
        "intel": {"records": intel_records, "recordIds": supporting.get("intelRecordIds") or [],
                  "referenceOnly": True, "canConfirm": False},
        "graph": {"nodes": graph_nodes, "edges": related_edges[:80]},
        "runtime": {"interactions": matched_interactions[:30]},
        "browser": {"events": events[:60], "sequenceIds": sorted(seq_ids)},
        "invariants": related_invariants[:20],
        "executions": executions, "verifications": verifications,
    }
