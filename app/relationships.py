"""Milestone 5: deep application relationships, browser/runtime workflow correlation,
authorization model, advanced differentials, source-to-runtime reasoning and context-gap analysis."""
from __future__ import annotations

import json
import re
from typing import Any

from . import discovery, intelligence
from .db import Database, now_iso

TENANT_FIELDS = ("tenant", "tenantId", "tenant_id", "org", "orgId", "organization", "organizationId", "owner", "ownerId")


def record_browser_step(db: Database, target_id: str, *, sequence_id: str, step_index: int,
                        ui_action: str, ui_state: str, route_url: str, method: str, path: str,
                        status: int | None, identity: str = "", response_excerpt: str = "",
                        evidence_action_id: int | None = None) -> dict[str, Any]:
    return discovery.record_interaction(
        db, target_id, method=method, path=path, status=status, identity=identity,
        response_excerpt=response_excerpt, evidence_action_id=evidence_action_id,
        source="browser", sequence_id=sequence_id, step_index=step_index,
        ui_action=ui_action, ui_state=ui_state, route_url=route_url)


def _json_values(obj: Any, path: str = "") -> list[tuple[str, str, Any]]:
    out: list[tuple[str, str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}" if path else k
            if isinstance(v, (str, int, float)) and k in TENANT_FIELDS:
                out.append((k, p, v))
            out.extend(_json_values(v, p))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(_json_values(v, f"{path}[{i}]"))
    return out


def mine_browser_workflows(db: Database, target_id: str) -> dict[str, Any]:
    """Reconstruct candidate workflows from recorded browser+network interaction sequences."""
    intelligence.ensure_schema(db)
    interactions = discovery.list_interactions(db, target_id)
    seqs: dict[str, list[dict[str, Any]]] = {}
    for it in interactions:
        if it.get("sequence_id"):
            seqs.setdefault(str(it["sequence_id"]), []).append(it)
    mined: list[dict[str, Any]] = []
    for seq_id, steps in seqs.items():
        steps.sort(key=lambda x: (int(x.get("step_index") or 0), int(x["id"])))
        ui_states = [str(s.get("ui_state") or "") for s in steps if str(s.get("ui_state") or "").strip()]
        ordered_states: list[str] = []
        for st in ui_states:
            if not ordered_states or ordered_states[-1] != st:
                ordered_states.append(st)
        writes = [s for s in steps if s["method"] != "GET" and s["status"] and 200 <= int(s["status"]) < 300]
        if len(ordered_states) < 2 or not writes:
            continue
        # Map UI state position to each write step using surrounding UI state.
        states: list[str] = []
        ops: list[dict[str, Any]] = []
        for idx, s in enumerate(steps):
            st = str(s.get("ui_state") or "").strip()
            if st and (not states or states[-1] != st):
                states.append(st)
            if s in writes:
                prev_state = ""
                next_state = ""
                for back in range(idx, -1, -1):
                    if str(steps[back].get("ui_state") or "").strip():
                        prev_state = str(steps[back]["ui_state"]).strip(); break
                for fwd in range(idx, len(steps)):
                    if str(steps[fwd].get("ui_state") or "").strip():
                        nst = str(steps[fwd]["ui_state"]).strip()
                        if nst != prev_state:
                            next_state = nst; break
                if not next_state:
                    next_state = ordered_states[-1]
                path_norm = discovery.normalize_path(s["path"])
                # concrete probe path from GET steps or write path base (drop final action segment)
                probe_candidates = [discovery.normalize_path(x["path"]) for x in steps
                                    if x["method"] == "GET" and x["path"].rsplit("/", 1)[0] == s["path"].rsplit("/", 1)[0]]
                probe_path = probe_candidates[0] if probe_candidates else discovery.normalize_path(s["path"].rsplit("/", 1)[0])
                op = {"method": s["method"], "path": path_norm, "fromState": prev_state, "toState": next_state,
                      "allowedRoles": [], "expectedSecureStatusIn": [401, 403, 409],
                      "preconditions": [f"UI/network sequence reached state '{prev_state}'"],
                      "postconditions": [f"UI/network sequence transitions to state '{next_state}'"],
                      "evidence": [{"sequenceId": seq_id, "actionInteraction": s["id"],
                                    "uiAction": s.get("ui_action") or "", "uiState": st,
                                    "routeUrl": s.get("route_url") or ""}],
                      "frontendAction": s.get("ui_action") or "", "routeUrl": s.get("route_url") or ""}
                if not any(o["method"] == op["method"] and o["path"] == op["path"] for o in ops):
                    ops.append(op)
        if not ops:
            continue
        wf = {"name": f"browser_{re.sub(r'[^a-zA-Z0-9]+','_',seq_id).strip('_')[:60]}",
              "states": [{"name": s} for s in states],
              "stateProbe": {"method": "GET", "path": probe_path},
              "operations": ops,
              "provenance": {"source": "mined:browser+network", "confidence": "inferred",
                             "sequenceId": seq_id, "uiStates": ordered_states}}
        intelligence.ingest_workflow(db, target_id, wf, source="mined:browser+network")
        intelligence.register_invariant(
            db, target_id,
            f"Browser-mined workflow {wf['name']} must enforce role/precondition checks across UI-driven operations.",
            source="inferred", confidence="low",
            scope={"workflow": wf["name"], "sequenceId": seq_id},
            rule={"type": "workflow_precondition", "expectedSecureStatusIn": [401, 403, 409]},
            evidence={"source": "browser+network", "sequenceId": seq_id})
        mined.append(wf)
    return {"targetId": target_id, "workflowsMined": len(mined), "workflows": mined}


def discover_relationships(db: Database, target_id: str) -> dict[str, Any]:
    """Discover explicit resource/ownership/tenant/frontend relationships from observations."""
    intelligence.ensure_schema(db)
    graph = intelligence.graph_payload(db, target_id)
    profiles = {p["name"]: p for p in intelligence.list_identity_profiles(db, target_id)}
    interactions = discovery.list_interactions(db, target_id)
    nodes = {n["key"]: n for n in graph["nodes"]}
    created_edges = 0

    def edge(src: str, dst: str, rel: str, props: dict[str, Any] | None = None, *,
             source: str = "observed", confidence: str = "observed") -> None:
        nonlocal created_edges
        before = len(intelligence.graph_payload(db, target_id)["edges"])
        intelligence.upsert_edge(db, target_id, src, dst, rel, properties=props or {},
                                 source=source, confidence=confidence, evidence_action_id=(props or {}).get("evidenceActionId"))
        created_edges += max(0, len(intelligence.graph_payload(db, target_id)["edges"]) - before)

    # resource path hierarchy (inferred parent-child/shared relationships)
    resource_paths: set[str] = set()
    for n in graph["nodes"]:
        if n["kind"] != "operation":
            continue
        p = str((n["properties"] or {}).get("path") or "")
        norm = discovery.normalize_path(p)
        parts = [x for x in norm.split("/") if x]
        # all resource prefixes (including parameter-scoped resources like /api/orgs/{id})
        for i in range(2, len(parts) + 1):
            prefix = "/" + "/".join(parts[:i])
            resource_paths.add(prefix)
    for rp in sorted(resource_paths):
        parts = [x for x in rp.split("/") if x]
        parent = "/" + "/".join(parts[:-1])
        rk = intelligence._node_kind_key("resource_path", rp)
        intelligence.upsert_node(db, target_id, rk, "resource", rp, {"path": rp}, source="inferred", confidence="inferred")
        if len(parts) > 2:
            pk = intelligence._node_kind_key("resource_path", parent)
            if parent not in ("/api", ""):
                intelligence.upsert_node(db, target_id, pk, "resource", parent, {"path": parent},
                                         source="inferred", confidence="inferred")
            edge(rk, pk, "child_of", {"path": rp}, source="inferred", confidence="inferred")
    # observed identity access + tenant boundary observations
    for it in interactions:
        if it["status"] is None:
            continue
        ident = it.get("identity") or ""
        op_key = intelligence._node_kind_key("operation", f"{it['method']} {discovery.normalize_path(it['path'])}")
        if ident:
            ik = intelligence._node_kind_key("identity", ident)
            prof = profiles.get(ident) if isinstance(profiles.get(ident), dict) else {}
            intelligence.upsert_node(db, target_id, ik, "identity", ident,
                                     {"role": prof.get("role", ""), "tenant": prof.get("tenant", "")},
                                     source="observation", confidence="observed")
            edge(ik, op_key, "invoked", {"status": it["status"], "interactionId": it["id"],
                                          "evidenceActionId": it.get("evidence_action_id")},
                 source="observation", confidence="observed")
        try:
            data = json.loads(it.get("response_excerpt") or "")
        except Exception:
            data = None
        tenant = str((profiles.get(ident) or {}).get("tenant") or "")
        if data is not None and ident and tenant:
            fields = _json_values(data)
            if fields:
                vals = {str(v) for _, _, v in fields}
                if tenant not in vals:
                    edge(intelligence._node_kind_key("identity", ident), op_key, "observed_cross_tenant_response",
                         {"tenant": tenant, "observedValues": sorted(vals)[:5], "interactionId": it["id"],
                          "evidenceActionId": it.get("evidence_action_id")}, source="observation", confidence="observed")
                else:
                    edge(intelligence._node_kind_key("identity", ident), op_key, "observed_own_tenant_response",
                         {"tenant": tenant, "interactionId": it["id"], "evidenceActionId": it.get("evidence_action_id")},
                         source="observation", confidence="observed")
        # frontend -> backend mapping from browser observations
        if it.get("source") == "browser" and it.get("ui_action"):
            fk = intelligence._node_kind_key("frontend_action", f"{it.get('route_url') or ''}#{it.get('ui_action')}")
            intelligence.upsert_node(db, target_id, fk, "frontend_action", str(it.get("ui_action")),
                                     {"routeUrl": it.get("route_url") or ""}, source="browser", confidence="observed")
            edge(fk, op_key, "calls_backend", {"sequenceId": it.get("sequence_id") or "",
                                                "evidenceActionId": it.get("evidence_action_id")},
                 source="browser", confidence="observed")
    intelligence.refresh_coverage(db, target_id)
    return {"targetId": target_id, "edgesAdded": created_edges,
            "resourceRelationships": sorted(resource_paths)}


def build_authorization_model(db: Database, target_id: str) -> dict[str, Any]:
    """Build explicit role/permission/tenant model from documented workflow roles + observed denials.
    Never infers allowed permissions from successful HTTP responses."""
    intelligence.ensure_schema(db)
    graph = intelligence.graph_payload(db, target_id)
    permissions: dict[str, dict[str, Any]] = {}
    roles: dict[str, list[str]] = {}
    unknowns: list[dict[str, Any]] = []
    for n in graph["nodes"]:
        if n["kind"] != "operation":
            continue
        props = n["properties"] or {}
        op_key = n["key"]
        label = f"{props.get('method')} {props.get('path')}"
        allowed = props.get("allowedRoles") if isinstance(props.get("allowedRoles"), list) else []
        perm_key = intelligence._node_kind_key("permission", label)
        intelligence.upsert_node(db, target_id, perm_key, "permission", label,
                                 {"operation": op_key, "known": bool(allowed)},
                                 source="documented" if allowed else "inferred",
                                 confidence="documented" if allowed else "unknown")
        intelligence.upsert_edge(db, target_id, op_key, perm_key, "requires_permission", source="documented" if allowed else "inferred",
                                confidence="documented" if allowed else "unknown")
        if allowed:
            permissions[label] = {"operation": op_key, "allowedRoles": allowed}
            for role in allowed:
                rk = intelligence._node_kind_key("role", str(role))
                intelligence.upsert_node(db, target_id, rk, "role", str(role), {"documented": True},
                                         source="documented", confidence="documented")
                intelligence.upsert_edge(db, target_id, rk, perm_key, "grants_permission",
                                         source="documented", confidence="documented")
                roles.setdefault(str(role), []).append(label)
        else:
            # role/operation access policy unknown unless explicitly documented.
            unknowns.append({"operation": op_key, "label": label, "reason": "no documented allowedRoles/permission policy"})
    # observed denials recorded as evidence (not used to infer allowed permissions)
    interactions = discovery.list_interactions(db, target_id)
    denials = []
    for it in interactions:
        if it["status"] in (401, 403) and it.get("identity"):
            denials.append({"identity": it["identity"], "method": it["method"], "path": it["path"], "status": it["status"],
                            "interactionId": it["id"]})
    for p in intelligence.list_identity_profiles(db, target_id):
        if p["role"] and p["tenant"]:
            rk = intelligence._node_kind_key("role", p["role"])
            tk = intelligence._node_kind_key("tenant", p["tenant"])
            intelligence.upsert_node(db, target_id, rk, "role", p["role"], source="identity_profile", confidence="observed")
            intelligence.upsert_node(db, target_id, tk, "tenant", p["tenant"], source="identity_profile", confidence="observed")
            intelligence.upsert_edge(db, target_id, intelligence._node_kind_key("identity", p["name"]), tk,
                                     "member_of_tenant", source="identity_profile", confidence="observed")
            intelligence.upsert_edge(db, target_id, intelligence._node_kind_key("identity", p["name"]), rk,
                                     "has_role", source="identity_profile", confidence="observed")
    intelligence.refresh_coverage(db, target_id)
    return {"roles": roles, "permissions": permissions, "unknownPolicies": unknowns,
            "observedDenials": denials[:50]}


def advanced_differentials(db: Database, target_id: str) -> dict[str, Any]:
    """Compare interactions across identities/tenants/owners/states/interfaces; emit evidence-backed hypotheses."""
    intelligence.ensure_schema(db)
    interactions = discovery.list_interactions(db, target_id)
    profiles = {p["name"]: p for p in intelligence.list_identity_profiles(db, target_id)}
    grouped: dict[str, list[dict[str, Any]]] = {}
    for it in interactions:
        key = f"{it['method']} {discovery.normalize_path(it['path'])}"
        grouped.setdefault(key, []).append(it)
    created = []
    for op, items in grouped.items():
        by_ident: dict[str, set[int]] = {}
        for it in items:
            if it["status"] is not None:
                by_ident.setdefault(it["identity"] or "anonymous", set()).add(int(it["status"]))
        if len(by_ident) < 2:
            continue
        classes = {ident: {s // 100 for s in sts} for ident, sts in by_ident.items()}
        if len({frozenset(v) for v in classes.values()}) > 1:
            # choose evidence interactions per identity
            evidence = [{"identity": it["identity"], "interactionId": it["id"], "status": it["status"],
                         "tenant": (profiles.get(it["identity"]) or {}).get("tenant", "")} for it in items]
            inv = intelligence.create_investigation(
                db, target_id, title=f"Authorization differential on {op}", category="differential",
                component=op.split(" ", 1)[1], identity=", ".join(sorted(by_ident)),
                object_ref=op.split(" ", 1)[1],
                weakness="Different status classes observed across identities for equivalent operation",
                supporting_evidence=json.dumps({"statusesByContext": {k: sorted(v) for k, v in by_ident.items()},
                                                "evidence": evidence[:12]}),
                expected_secure="Authorized policy applies consistently; denied contexts do not gain access",
                expected_vulnerable="A denied-boundary context obtains the same success/effect as the privileged context",
                test_plan=f"Compare {op} across contexts with structured plan", verification_criteria="Privilege mismatch observed",
                priority=80, confidence="medium", info_gain=75,
                fingerprint=f"differential|{op}", source="advanced-differential")
            created.append({"type": "identity_differential", "investigationId": inv["id"], "operation": op})
    return {"targetId": target_id, "created": len(created), "differentials": created}


def correlate_source_runtime(db: Database, target_id: str, facts: list[dict[str, Any]]) -> dict[str, Any]:
    """Correlate source-code facts (route, guards, sinks) with recorded runtime interactions."""
    intelligence.ensure_schema(db)
    interactions = discovery.list_interactions(db, target_id)
    profiles = {p["name"]: p for p in intelligence.list_identity_profiles(db, target_id)}
    created = []
    for fact in facts:
        if not isinstance(fact, dict):
            continue
        file = str(fact.get("file") or "unknown")
        line = int(fact.get("line") or 0)
        route = str(fact.get("route") or fact.get("path") or "")
        method = str(fact.get("method") or "GET").upper()
        guards = [str(g) for g in (fact.get("guards") or [])]
        sink = str(fact.get("sink") or "")
        skey = intelligence._node_kind_key("source", f"{file}:{line}")
        intelligence.upsert_node(db, target_id, skey, "source", f"{file}:{line}",
                                 {"file": file, "line": line, "route": route, "method": method,
                                  "guards": guards, "sink": sink, "note": str(fact.get("note") or "")},
                                 source=str(fact.get("source") or "source"), confidence="observed")
        op_key = intelligence._node_kind_key("operation", f"{method} {discovery.normalize_path(route)}")
        intelligence.upsert_edge(db, target_id, skey, op_key, "source_guards_or_sinks",
                                 properties={"guards": guards, "sink": sink}, source="source", confidence="observed")
        runtime = [it for it in interactions
                   if it["method"] == method and discovery.normalize_path(it["path"]) == discovery.normalize_path(route)]
        if not runtime:
            intelligence.create_investigation(
                db, target_id, title=f"Source/runtime gap: no runtime evidence for {method} {route}",
                category="source_runtime", component=skey, object_ref=route,
                weakness=f"Source declares guards {guards} at {file}:{line} but no runtime interaction observed",
                supporting_evidence=json.dumps(fact), expected_secure="Runtime behavior enforces source guards",
                expected_vulnerable="Runtime access bypasses source guard intent",
                test_plan=f"Observe runtime {method} {route} with identities", verification_criteria="Guard bypass demonstrated",
                priority=65, confidence="low", info_gain=60, source="source-runtime")
            created.append({"type": "awaiting_runtime", "route": route, "source": f"{file}:{line}"})
            continue
        has_auth_guard = any(g.lower() in ("auth", "authentication", "authorization", "role", "owner", "tenant") for g in guards)
        for it in runtime:
            if not (it["status"] and 200 <= int(it["status"]) < 300):
                continue
            ident = it.get("identity") or ""
            prof = profiles.get(ident) if isinstance(profiles.get(ident), dict) else {}
            tenant = str(prof.get("tenant") or "")
            boundary_violation = False
            if ident and tenant:
                try:
                    data = json.loads(it.get("response_excerpt") or "")
                    vals = _json_values(data)
                    if vals and tenant not in {str(v) for _, _, v in vals} and any(
                        g.lower() in ("tenant", "owner", "authorization", "role") for g in guards):
                        boundary_violation = True
                except Exception:
                    boundary_violation = False
            violation = (has_auth_guard and not ident) or boundary_violation
            if violation:
                inv = intelligence.create_investigation(
                    db, target_id, title=f"Source/runtime discrepancy: guarded {method} {route} answered anonymous 2xx",
                    category="source_runtime", component=skey, identity=(ident or "anonymous"), object_ref=route,
                    weakness=f"Source at {file}:{line} has guards {guards} but runtime interaction {it['id']} returned {it['status']}",
                    supporting_evidence=json.dumps({"source": fact, "interactionId": it["id"],
                                                    "status": it["status"], "responseHash": it.get("response_hash")}),
                    expected_secure="Anonymous/unprivileged request denied by source guard",
                    expected_vulnerable="Response/state reachable without source guard",
                    test_plan=f"Replay anonymous {method} {route} against runtime", verification_criteria="Anonymous 2xx with protected data/state",
                    priority=85, confidence="medium", info_gain=80,
                    source="source-runtime",
                    plan={"replay": True, "steps": [{"name": "action", "method": method,
                                                     "path": it["path"], "expect_secure": {"status_in": [401, 403]}}],
                          "impact": {"type": "unauthorized_access", "require2xx": True}},
                    plan_source="auto")
                created.append({"type": "source_runtime_discrepancy", "investigationId": inv["id"],
                                "source": f"{file}:{line}", "interactionId": it["id"]})
    return {"targetId": target_id, "created": len(created), "discrepancies": created}


def context_gap_analysis(db: Database, target_id: str) -> dict[str, Any]:
    """Detailed analysis of blocked hypotheses: exact missing evidence + context task status."""
    intelligence.ensure_schema(db)
    invs = intelligence.list_investigations(db, target_id)
    groups: dict[str, list[dict[str, Any]]] = {}
    analyzed = []
    for inv in invs:
        if (inv.get("plan") or {}).get("steps") or inv["status"] in ("verified", "rejected"):
            continue
        history = inv.get("history") or []
        reason = next((str(h.get("reason")) for h in reversed(history) if isinstance(h, dict) and h.get("reason")),
                      "no plan generated")
        rl = reason.lower(); title = inv["title"].lower()
        if "already observed successful" in rl:
            need = "documented_ownership_role_policy"
        elif "role/tenant allowed-permission" in rl or "role/tenant" in title:
            need = "role_tenant_policy"
        elif "workflow/state model" in rl or "workflow" in rl or inv["category"] in ("business_logic", "workflow"):
            need = "workflow_state_model"
        elif "missing object identifiers" in rl:
            need = "object_identifier"
        elif "covered by a workflow" in rl:
            need = "duplicate_covered_by_workflow"
        elif "no plan generator" in rl:
            need = "unsupported_pattern"
        else:
            need = "operation_or_identity_context"
        groups.setdefault(need, []).append({"id": inv["id"], "title": inv["title"], "category": inv["category"],
                                            "status": inv["status"], "reason": reason})
        analyzed.append({"id": inv["id"], "need": need, "reason": reason})
    with db.session() as c:
        tasks = [dict(r) for r in c.execute("SELECT * FROM context_tasks WHERE target_id=? ORDER BY id", (target_id,)).fetchall()]
    return {"targetId": target_id, "totalBlocked": len(analyzed),
            "groups": {k: {"count": len(v), "hypotheses": v} for k, v in sorted(groups.items())},
            "contextTasks": {"total": len(tasks), "resolved": sum(1 for t in tasks if t["status"] == "resolved"),
                             "unavailable": sum(1 for t in tasks if t["status"] == "unavailable"),
                             "queued": sum(1 for t in tasks if t["status"] == "queued")},
            "analyzed": analyzed}
