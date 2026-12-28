"""Deep application relationships: browser/runtime workflow mining, relationship
discovery, provenance-aware authorization model, advanced differential reasoning,
source-to-runtime correlation and context-gap analysis."""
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
                        evidence_action_id: int | None = None, request_body: Any = None) -> dict[str, Any]:
    return discovery.record_interaction(
        db, target_id, method=method, path=path, status=status, identity=identity,
        request_body=request_body, response_excerpt=response_excerpt,
        evidence_action_id=evidence_action_id, source="browser",
        sequence_id=sequence_id, step_index=step_index, ui_action=ui_action,
        ui_state=ui_state, route_url=route_url)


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


def _role_key(role: Any) -> str:
    return str(role or "").strip().lower()


def _graph_maps(graph: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    return {n["key"]: n for n in graph["nodes"]}, graph["edges"]


def _role_ancestors(graph: dict[str, Any], role: str) -> set[str]:
    """Roles that inherit `role` (directly or transitively)."""
    nodes, edges = _graph_maps(graph)
    children: dict[str, set[str]] = {}
    for e in edges:
        if e["relation"] != "inherits_role":
            continue
        child = _role_key(e["from"].split(":", 1)[-1])
        parent = _role_key(e["to"].split(":", 1)[-1])
        children.setdefault(parent, set()).add(child)
    found: set[str] = {role}
    changed = True
    while changed:
        changed = False
        for parent, kids in children.items():
            if parent in found:
                for kid in kids:
                    if kid not in found:
                        found.add(kid)
                        changed = True
    return found


def _expand_allowed_roles(graph: dict[str, Any], allowed: list[str]) -> set[str]:
    out: set[str] = set()
    for role in allowed:
        r = _role_key(role)
        if r:
            out |= _role_ancestors(graph, r)
    return out


def _merge_node_props(db: Database, target_id: str, node_key: str) -> dict[str, Any]:
    with db.session() as c:
        row = c.execute("SELECT properties_json FROM app_nodes WHERE target_id=? AND node_key=?",
                        (target_id, node_key)).fetchone()
    return dict(intelligence._jload(row["properties_json"], {}) if row else {})


def ingest_authorization_policy(db: Database, target_id: str, policy: dict[str, Any]) -> dict[str, Any]:
    """Persist documented RBAC/ABAC policy (roles, inheritance, permissions, object rules)."""
    intelligence.ensure_schema(db)
    if not isinstance(policy, dict):
        raise ValueError("policy must be an object")
    roles_doc = policy.get("roles")
    role_rows: dict[str, dict[str, Any]] = {}
    if isinstance(roles_doc, dict):
        for rname, spec in roles_doc.items():
            spec_d = spec if isinstance(spec, dict) else {}
            role_rows[_role_key(rname)] = {
                "inherits": [_role_key(x) for x in (spec_d.get("inherits") or spec_d.get("inheritsRoles") or [])],
                "permissions": [str(x) for x in (spec_d.get("permissions") or [])],
            }
    elif isinstance(roles_doc, list):
        for spec in roles_doc:
            if not isinstance(spec, dict) or not spec.get("name"):
                continue
            role_rows[_role_key(spec["name"])] = {
                "inherits": [_role_key(x) for x in (spec.get("inherits") or [])],
                "permissions": [str(x) for x in (spec.get("permissions") or [])],
            }
    inherit_doc = policy.get("roleInheritance") if isinstance(policy.get("roleInheritance"), dict) else {}
    for rname, parents in inherit_doc.items():
        role_rows.setdefault(_role_key(rname), {"inherits": [], "permissions": []})
        role_rows[_role_key(rname)]["inherits"] = sorted(
            set(role_rows[_role_key(rname)]["inherits"]) | {_role_key(x) for x in (parents or [])})
    roles_created = 0
    for rname, spec in role_rows.items():
        rk = intelligence._node_kind_key("role", rname)
        props = _merge_node_props(db, target_id, rk)
        props.update({"documented": True, "inherits": spec["inherits"], "permissions": spec["permissions"],
                      "provenance": "documented"})
        intelligence.upsert_node(db, target_id, rk, "role", rname, props, source="documented", confidence="documented")
        roles_created += 1
        for parent in spec["inherits"]:
            pk = intelligence._node_kind_key("role", parent)
            intelligence.upsert_node(db, target_id, pk, "role", parent, {"documented": True},
                                     source="documented", confidence="documented")
            intelligence.upsert_edge(db, target_id, rk, pk, "inherits_role",
                                     properties={"provenance": "documented"}, source="documented", confidence="documented")
        for perm in spec["permissions"]:
            pkey = intelligence._node_kind_key("permission", perm)
            intelligence.upsert_node(db, target_id, pkey, "permission", perm, {"documented": True},
                                     source="documented", confidence="documented")
            intelligence.upsert_edge(db, target_id, rk, pkey, "grants_permission",
                                     properties={"provenance": "documented"}, source="documented", confidence="documented")

    operations = policy.get("operations") or policy.get("operationPermissions") or {}
    op_count = 0
    if isinstance(operations, dict):
        op_items = list(operations.items())
    elif isinstance(operations, list):
        op_items = [(str(o.get("operation") or f"{o.get('method','GET')} {o.get('path','/')}"), o)
                    for o in operations if isinstance(o, dict)]
    else:
        op_items = []
    for label, rule in op_items:
        if not isinstance(rule, dict):
            continue
        label = str(label or "").strip()
        rule = dict(rule)
        if " " in label:
            method, path = label.split(" ", 1)
        else:
            method, path = str(rule.get("method") or "GET"), str(rule.get("path") or label)
        method = method.upper()
        norm = discovery.normalize_path(path)
        op_key = intelligence._node_kind_key("operation", f"{method} {norm}")
        props = _merge_node_props(db, target_id, op_key)
        props.update({"method": method, "path": norm, "sourceRoute": path,
                      "policySource": "documented", "documentedPolicy": rule})
        if isinstance(rule.get("allowedRoles"), list):
            props["allowedRoles"] = [_role_key(r) for r in rule["allowedRoles"]]
        if isinstance(rule.get("requiredPermissions"), list):
            props["requiredPermissions"] = [str(p) for p in rule["requiredPermissions"]]
        if rule.get("tenantScoped") is not None:
            props["tenantScoped"] = bool(rule.get("tenantScoped"))
        ownership = rule.get("ownership") or rule.get("ownershipRequired")
        if ownership:
            props["ownershipRequirement"] = str(ownership)
        for key in ("ownerField", "tenantField"):
            if rule.get(key):
                props[key] = str(rule[key])
        if isinstance(rule.get("objectAccessRules"), list):
            props["objectAccessRules"] = rule["objectAccessRules"]
        intelligence.upsert_node(db, target_id, op_key, "operation", f"{method} {norm}", props,
                                 source="documented", confidence="documented")
        for role in props.get("allowedRoles") or []:
            rk = intelligence._node_kind_key("role", role)
            intelligence.upsert_node(db, target_id, rk, "role", role, {"documented": True},
                                     source="documented", confidence="documented")
        op_count += 1

    resources = policy.get("resources") if isinstance(policy.get("resources"), dict) else {}
    res_count = 0
    for rpath, rule in resources.items():
        if not isinstance(rule, dict):
            continue
        norm = discovery.normalize_path(str(rpath))
        rk = intelligence._node_kind_key("resource_path", norm)
        props = _merge_node_props(db, target_id, rk)
        props.update({"path": norm, "sourceRoute": str(rpath), "provenance": "documented",
                      "policySource": "documented", "documentedPolicy": rule})
        for key in ("ownerField", "tenantField"):
            if rule.get(key):
                props[key] = str(rule[key])
        if rule.get("tenantScoped") is not None:
            props["tenantScoped"] = bool(rule.get("tenantScoped"))
        ownership = rule.get("ownership") or rule.get("ownershipRequired")
        if ownership:
            props["ownership"] = str(ownership)
            props["ownershipRequirement"] = str(ownership)
        if isinstance(rule.get("objectAccessRules"), list):
            props["objectAccessRules"] = rule["objectAccessRules"]
        intelligence.upsert_node(db, target_id, rk, "resource", norm, props,
                                 source="documented", confidence="documented")
        # link matching operations to resource policy
        for n in intelligence.graph_payload(db, target_id)["nodes"]:
            if n["kind"] != "operation":
                continue
            p = n["properties"] or {}
            if discovery.normalize_path(str(p.get("path") or "")) == norm:
                intelligence.upsert_edge(db, target_id, n["key"], rk, "requires_object_access",
                                         properties={"provenance": "documented"},
                                         source="documented", confidence="documented")
        res_count += 1
    return {"roles": roles_created, "operations": op_count, "resources": res_count,
            "provenance": "documented"}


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
    known_edges = {(e["from"], e["to"], e["relation"]) for e in graph["edges"]}

    def edge_exists(src: str, dst: str, rel: str) -> bool:
        return (src, dst, rel) in known_edges

    def edge(src: str, dst: str, rel: str, props: dict[str, Any] | None = None, *,
             source: str = "observed", confidence: str = "observed") -> None:
        nonlocal created_edges
        key = (src, dst, rel)
        if key in known_edges:
            return
        known_edges.add(key)
        created_edges += 1
        intelligence.upsert_edge(db, target_id, src, dst, rel, properties=props or {},
                                 source=source, confidence=confidence,
                                 evidence_action_id=(props or {}).get("evidenceActionId"))

    # resource path hierarchy (inferred parent-child/shared relationships)
    resource_paths: set[str] = set()
    for n in graph["nodes"]:
        if n["kind"] != "operation":
            continue
        p = str((n["properties"] or {}).get("path") or "")
        norm = discovery.normalize_path(p)
        parts = [x for x in norm.split("/") if x]
        for i in range(2, len(parts) + 1):
            prefix = "/" + "/".join(parts[:i])
            resource_paths.add(prefix)
    existing_resource_nodes = {n["key"]: n for n in graph["nodes"] if n["kind"] == "resource"}

    def ensure_resource_node(rp: str) -> str:
        rk = intelligence._node_kind_key("resource_path", rp)
        existing = existing_resource_nodes.get(rk)
        if existing is None:
            intelligence.upsert_node(db, target_id, rk, "resource", rp, {"path": rp},
                                     source="inferred", confidence="inferred")
            existing_resource_nodes[rk] = {"key": rk, "properties": {"path": rp}}
        elif not (existing.get("properties") or {}).get("path"):
            props = dict(existing.get("properties") or {})
            props["path"] = rp
            intelligence.upsert_node(db, target_id, rk, "resource", existing.get("name") or rp, props,
                                     source=existing.get("source") or "inferred",
                                     confidence=existing.get("confidence") or "inferred")
        return rk

    for rp in sorted(resource_paths):
        parts = [x for x in rp.split("/") if x]
        parent = "/" + "/".join(parts[:-1])
        rk = ensure_resource_node(rp)
        if len(parts) > 2 and parent not in ("/api", "/v1", ""):
            pk = ensure_resource_node(parent)
            edge(rk, pk, "child_of", {"path": rp}, source="inferred", confidence="inferred")
    # observed identity access + tenant boundary observations
    for it in interactions:
        if it["status"] is None:
            continue
        ident = it.get("identity") or ""
        op_key = intelligence._node_kind_key("operation", f"{it['method']} {discovery.normalize_path(it['path'])}")
        prof = profiles.get(ident) if isinstance(profiles.get(ident), dict) else {}
        if ident:
            ik = intelligence._node_kind_key("identity", ident)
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
        tenant = str(prof.get("tenant") or "")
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
                         {"tenant": tenant, "interactionId": it["id"],
                          "evidenceActionId": it.get("evidence_action_id")},
                         source="observation", confidence="observed")
        # observed resource objects with identifiers + boundary fields
        if data is not None and it["status"] and 200 <= int(it["status"]) < 300 and isinstance(data, dict):
            norm = discovery.normalize_path(it["path"])
            ids = {k: str(v) for k, v in data.items()
                   if k.lower() in ("id", "uuid", "key") or k.lower().endswith("id") and isinstance(v, (str, int))}
            if not ids:
                for seg in it["path"].split("/"):
                    if seg.isdigit() or re.fullmatch(discovery.UUID_RE, seg):
                        ids["id"] = seg
            if ids:
                ok = intelligence._node_kind_key("object", f"observed:{norm}")
                old = (nodes.get(ok) or {}).get("properties") or {}
                merged_ids = {**(old.get("sampleIds") or {}), **{k: v[:80] for k, v in list(ids.items())[:5]}}
                tvals = sorted({str(v) for _, _, v in _json_values(data) if str(v)})
                props = {**old, "sampleIds": merged_ids, "resourcePath": norm,
                         "observedSource": "interaction"}
                if tvals:
                    props["observedBoundaryValues"] = tvals[:5]
                intelligence.upsert_node(db, target_id, ok, "object", norm, props,
                                         source="observation", confidence="observed")
                edge(op_key, ok, "browser_observed_object" if it.get("source") == "browser" else "observed_object",
                     {"interactionId": it["id"], "normalizedPath": norm},
                     source="observation", confidence="observed")
        # frontend -> backend mapping from browser observations
        if it.get("source") == "browser" and it.get("ui_action"):
            fk = intelligence._node_kind_key("frontend_action", f"{it.get('route_url') or ''}#{it.get('ui_action')}")
            intelligence.upsert_node(db, target_id, fk, "frontend_action", str(it.get("ui_action")),
                                     {"routeUrl": it.get("route_url") or "", "sequenceId": it.get("sequence_id") or ""},
                                     source="browser", confidence="observed")
            edge(fk, op_key, "calls_backend", {"sequenceId": it.get("sequence_id") or "",
                                               "interactionId": it["id"],
                                               "evidenceActionId": it.get("evidence_action_id")},
                 source="browser", confidence="observed")
            if it.get("sequence_id"):
                sk = intelligence._node_kind_key("browser_session", str(it["sequence_id"]))
                existing_sess = (nodes.get(sk) or {}).get("properties") or {}
                sess_props = dict(existing_sess)
                sess_props.setdefault("sequenceId", str(it["sequence_id"]))
                if it.get("route_url"):
                    sess_props.setdefault("lastRoute", it["route_url"])
                if it.get("identity"):
                    sess_props.setdefault("identity", it["identity"])
                intelligence.upsert_node(db, target_id, sk, "browser_session", str(it["sequence_id"]),
                                         sess_props, source="browser", confidence="observed")
                edge(sk, fk, "performed", {"stepIndex": it.get("step_index") or 0}, source="browser", confidence="observed")
                edge(sk, op_key, "observed_operation", {"interactionId": it["id"]},
                     source="browser", confidence="observed")
    # Project any normalized external intelligence and target-facing pattern links (no-op when none imported).
    try:
        from .intel_providers import sync as _intel_sync, integration as _intel_integration
        if _intel_sync.record_counts(db, "hexbrain").get("total", 0) > 0:
            _intel_integration.link_intel_to_target_graph(db, target_id)
    except Exception:
        pass
    intelligence.refresh_coverage(db, target_id)
    return {"targetId": target_id, "edgesAdded": created_edges,
            "resourceRelationships": sorted(resource_paths)}


def build_authorization_model(db: Database, target_id: str) -> dict[str, Any]:
    """Explicit authorization model with provenance: documented/observed/inferred/source/unknown.
    Successful HTTP responses are never treated as permission evidence."""
    intelligence.ensure_schema(db)
    graph = intelligence.graph_payload(db, target_id)
    nodes, edges = _graph_maps(graph)
    profiles = intelligence.list_identity_profiles(db, target_id)
    interactions = discovery.list_interactions(db, target_id)

    # ---- roles, inheritance, permissions from documented graph nodes/edges
    role_nodes: dict[str, dict[str, Any]] = {}
    role_inheritance: dict[str, set[str]] = {}
    direct_role_perms: dict[str, set[str]] = {}
    for n in graph["nodes"]:
        if n["kind"] == "role":
            r = _role_key(n["name"])
            props = n.get("properties") or {}
            role_nodes[r] = props
            role_inheritance.setdefault(r, set())
            direct_role_perms.setdefault(r, set())
            for parent in props.get("inherits") or []:
                role_inheritance[r].add(_role_key(parent))
            for perm in props.get("permissions") or []:
                direct_role_perms[r].add(str(perm))
    for e in edges:
        if e["relation"] == "inherits_role":
            child = _role_key(e["from"].split(":", 1)[-1])
            parent = _role_key(e["to"].split(":", 1)[-1])
            role_inheritance.setdefault(child, set()).add(parent)
            role_inheritance.setdefault(parent, set())
        elif e["relation"] == "grants_permission":
            role = _role_key(e["from"].split(":", 1)[-1])
            perm_name = e["to"].split(":", 1)[-1]
            target_node = nodes.get(e["to"]) or {}
            tprops = target_node.get("properties") or {}
            if tprops.get("operation"):
                # permission derived from operation allowedRoles: map to operation label
                label = str(tprops.get("operationLabel") or target_node.get("name") or perm_name)
                direct_role_perms.setdefault(role, set()).add(f"op:{label}")
            else:
                direct_role_perms.setdefault(role, set()).add(str(tprops.get("permissionKey") or perm_name))
    # observed roles from identity profiles (no permission inference)
    for p in profiles:
        r = _role_key(p.get("role"))
        if r:
            role_nodes.setdefault(r, {})
            role_inheritance.setdefault(r, set())
            direct_role_perms.setdefault(r, set())

    def effective_perms(role: str) -> set[str]:
        seen: set[str] = set()
        stack = [role]
        perms: set[str] = set()
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            perms |= direct_role_perms.get(cur, set())
            stack.extend(role_inheritance.get(cur, set()))
        return perms

    effective_permissions: dict[str, list[str]] = {r: sorted(effective_perms(r)) for r in sorted(role_nodes)}

    def effective_roles_for_allowed(allowed: list[str]) -> list[str]:
        return sorted(_expand_allowed_roles(graph, allowed))

    # ---- operations & documented policy
    roles: dict[str, list[str]] = {r: [] for r in sorted(role_nodes)}
    permissions: dict[str, dict[str, Any]] = {}
    operation_policies: dict[str, dict[str, Any]] = {}
    unknowns: list[dict[str, Any]] = []
    permissions_count = 0
    doc_roles_count = 0
    resource_nodes = [n for n in graph["nodes"] if n["kind"] == "resource" and (n.get("properties") or {}).get("path")]
    resources: dict[str, dict[str, Any]] = {}
    for rn in resource_nodes:
        rp = (rn["properties"] or {}).get("path")
        if not rp:
            continue
        if rn["properties"].get("provenance") == "documented" or rn["source"] == "documented":
            resources[rp] = {"path": rp, "ownerField": rn["properties"].get("ownerField", ""),
                             "tenantField": rn["properties"].get("tenantField", ""),
                             "tenantScoped": bool(rn["properties"].get("tenantScoped")),
                             "objectAccessRules": rn["properties"].get("objectAccessRules") or [],
                             "provenance": "documented"}
    resource_by_path = resources

    source_expectations: list[dict[str, Any]] = []
    guards_by_op: dict[str, list[dict[str, Any]]] = {}
    for e in edges:
        if e["relation"] == "guarded_by":
            gname = e["to"].split(":", 1)[-1]
            guards_by_op.setdefault(e["from"], []).append(
                {"guard": gname, "source": e.get("source"), "line": (e.get("properties") or {}).get("line"),
                 "file": (e.get("properties") or {}).get("file")})
    security_ops_missing_policy = 0
    for n in graph["nodes"]:
        if n["kind"] != "operation":
            continue
        props = n.get("properties") or {}
        method = str(props.get("method") or "").upper()
        path = str(props.get("path") or "")
        if not method or not path:
            continue
        label = f"{method} {discovery.normalize_path(path)}"
        op_key = n["key"]
        documented_here = props.get("policySource") == "documented" or "documentedPolicy" in props
        allowed = [_role_key(r) for r in (props.get("allowedRoles") or []) if str(r).strip()]
        required_perms = [str(x) for x in (props.get("requiredPermissions") or [])]
        effective_allowed: set[str] = set(effective_roles_for_allowed(allowed)) if allowed else set()
        inferred_from_perms: list[str] = []
        if required_perms:
            for role in role_nodes:
                perms = effective_perms(role)
                if all(p in perms or f"op:{label}" in perms for p in required_perms):
                    inferred_from_perms.append(role)
            effective_allowed |= set(inferred_from_perms)
        # resource-level documented rules (tenant/ownership/object access)
        resource_rule = resource_by_path.get(discovery.normalize_path(path)) or {}
        tenant_scoped = bool(props.get("tenantScoped")) if "tenantScoped" in props else bool(resource_rule.get("tenantScoped"))
        ownership_req = str(props.get("ownershipRequirement") or props.get("ownership") or "")
        object_rules = props.get("objectAccessRules") or resource_rule.get("objectAccessRules") or []
        has_object_policy = bool(tenant_scoped or ownership_req or props.get("ownerField") or
                                 props.get("tenantField") or resource_rule.get("ownerField") or
                                 resource_rule.get("tenantField") or object_rules)
        documented_policy_present = bool(documented_here or allowed or required_perms or has_object_policy)
        guard_list = sorted({g["guard"] for g in guards_by_op.get(op_key, [])})
        if guard_list:
            source_expectations.append({"operation": label, "guards": guard_list,
                                        "provenance": "source"})
        if documented_policy_present:
            operation_policies[label] = {
                "operation": op_key, "allowedRoles": allowed,
                "effectiveAllowedRoles": sorted(effective_allowed | (set(allowed) if not required_perms else set())),
                "requiredPermissions": required_perms, "tenantScoped": tenant_scoped,
                "ownership": ownership_req,
                "ownerField": props.get("ownerField") or resource_rule.get("ownerField") or "",
                "tenantField": props.get("tenantField") or resource_rule.get("tenantField") or "",
                "objectAccessRules": object_rules,
                "provenance": "documented" if (documented_here or allowed or required_perms or has_object_policy) else "unknown",
                "inferredRolesFromPermissions": sorted(inferred_from_perms),
            }
        perm_key = intelligence._node_kind_key("permission", label)
        intel_props = {"operation": op_key, "operationLabel": label, "known": bool(allowed or required_perms),
                       "provenance": "documented" if (allowed or required_perms or documented_here) else "unknown"}
        intelligence.upsert_node(db, target_id, perm_key, "permission", label, intel_props,
                                 source="documented" if (allowed or required_perms or documented_here) else "inferred",
                                 confidence="documented" if (allowed or required_perms or documented_here) else "unknown")
        intelligence.upsert_edge(db, target_id, op_key, perm_key, "requires_permission",
                                 properties={"provenance": intel_props["provenance"]},
                                 source="documented" if (allowed or required_perms or documented_here) else "inferred",
                                 confidence="documented" if (allowed or required_perms or documented_here) else "unknown")
        permissions_count += 1
        permissions[label] = {"operation": op_key, "allowedRoles": allowed,
                              "effectiveAllowedRoles": sorted(effective_allowed),
                              "requiredPermissions": required_perms,
                              "provenance": "documented" if (allowed or required_perms or documented_here) else "unknown"}
        for role in sorted(effective_allowed):
            rk = intelligence._node_kind_key("role", role)
            if role in allowed:
                intelligence.upsert_edge(db, target_id, rk, perm_key, "grants_permission",
                                         properties={"provenance": "documented"}, source="documented", confidence="documented")
                doc_roles_count += 1
            elif role in inferred_from_perms:
                intelligence.upsert_edge(db, target_id, rk, perm_key, "grants_permission",
                                         properties={"provenance": "inferred", "via": "role_permissions"},
                                         source="inferred", confidence="inferred")
            elif role not in allowed:
                # inherited role of an allowed role
                intelligence.upsert_edge(db, target_id, rk, perm_key, "grants_permission",
                                         properties={"provenance": "inferred", "via": "role_inheritance"},
                                         source="inferred", confidence="inferred")
            roles.setdefault(role, []).append(label)
        missing: list[str] = []
        reasons: list[str] = []
        if not allowed and not required_perms:
            missing.append("allowed_roles_or_permissions")
            reasons.append("no documented allowedRoles/permission policy")
        object_op = "{" in path
        source_guards_here = []
        for sp in guards_by_op.get(op_key, []):
            if sp.get("source") == "source":
                source_guards_here.append(sp["guard"])
        if object_op and not has_object_policy:
            missing.append("object_access_policy")
            if source_guards_here:
                reasons.append(f"source guards {sorted(set(source_guards_here))} observed, but documented ownership/tenant policy missing")
            else:
                reasons.append("no documented ownership/tenant/object access policy")
        if missing:
            unknowns.append({"operation": op_key, "label": label, "missing": missing,
                             "reason": "; ".join(reasons)})
            if not documented_policy_present:
                security_ops_missing_policy += 1

    # ---- observed identity/role/tenant memberships + denials + boundary anomalies
    memberships: list[dict[str, Any]] = []
    tenants: set[str] = set()
    for p in profiles:
        ident = p["name"]
        ik = intelligence._node_kind_key("identity", ident)
        if p.get("role"):
            rk = intelligence._node_kind_key("role", _role_key(p["role"]))
            intelligence.upsert_node(db, target_id, rk, "role", _role_key(p["role"]),
                                     {"documented": bool(role_nodes.get(_role_key(p["role"]), {}).get("documented")),
                                      "observed": True}, source="identity_profile", confidence="observed")
            intelligence.upsert_edge(db, target_id, ik, rk, "has_role",
                                     properties={"provenance": "observed"}, source="identity_profile", confidence="observed")
            roles.setdefault(_role_key(p["role"]), [])
        if p.get("tenant"):
            tenants.add(p["tenant"])
            tk = intelligence._node_kind_key("tenant", p["tenant"])
            intelligence.upsert_node(db, target_id, tk, "tenant", p["tenant"], {}, source="identity_profile", confidence="observed")
            intelligence.upsert_edge(db, target_id, ik, tk, "member_of_tenant",
                                     properties={"provenance": "observed"}, source="identity_profile", confidence="observed")
        memberships.append({"identity": ident, "role": p.get("role") or "", "tenant": p.get("tenant") or "",
                            "provenance": "observed"})

    denials: list[dict[str, Any]] = []
    boundary_anomalies: list[dict[str, Any]] = []
    profiles_by_name = {p["name"]: p for p in profiles}
    observed_objects: dict[str, set[str]] = {}
    for it in interactions:
        if it["status"] is None:
            continue
        ident = it.get("identity") or ""
        method = it["method"]
        norm = discovery.normalize_path(it["path"])
        op_key = intelligence._node_kind_key("operation", f"{method} {norm}")
        if it["status"] in (401, 403) and ident:
            denials.append({"identity": ident, "method": method, "path": it["path"], "status": it["status"],
                            "interactionId": it["id"], "provenance": "observed"})
            ik = intelligence._node_kind_key("identity", ident)
            intelligence.upsert_edge(db, target_id, ik, op_key, "observed_denied",
                                     properties={"status": it["status"], "interactionId": it["id"],
                                                 "provenance": "observed"},
                                     source="observation", confidence="observed")
        prof = profiles_by_name.get(ident) or {}
        tenant = str(prof.get("tenant") or "")
        if not ident or not tenant or not (200 <= int(it["status"]) < 300):
            continue
        try:
            data = json.loads(it.get("response_excerpt") or "")
        except Exception:
            data = None
        if data is not None:
            vals = _json_values(data)
            if vals:
                boundary = sorted({str(v) for _, _, v in vals if str(v)})
                if tenant not in boundary:
                    boundary_anomalies.append({"identity": ident, "tenant": tenant, "method": method,
                                               "path": it["path"], "status": it["status"],
                                               "observedValues": boundary[:5], "interactionId": it["id"],
                                               "provenance": "observed"})
                    ik = intelligence._node_kind_key("identity", ident)
                    intelligence.upsert_edge(db, target_id, ik, op_key, "observed_cross_tenant_response",
                                             properties={"tenant": tenant, "observedValues": boundary[:5],
                                                         "interactionId": it["id"], "provenance": "observed"},
                                             source="observation", confidence="observed")
            if isinstance(data, dict):
                obj_ids = {k: str(v) for k, v in data.items()
                           if isinstance(v, (str, int)) and (k.lower() in ("id", "uuid") or k.lower().endswith("id"))}
                if obj_ids:
                    observed_objects.setdefault(norm, set()).update(
                        f"{k}={v}" for k, v in list(obj_ids.items())[:3])
                    existing = resources.get(norm)
                    if existing and existing.get("provenance") == "documented":
                        existing.setdefault("observedObjects", []).append({"interactionId": it["id"], **obj_ids})
                    elif existing is None:
                        resources[norm] = {"path": norm, "observedObjects": [{"interactionId": it["id"], **obj_ids}],
                                           "provenance": "observed"}

    # ---- unresolved policy context tasks (deduplicated)
    tasks_created = 0
    for u in unknowns:
        need = f"documented authorization policy for {u['label']}: {', '.join(u['missing'])}"
        with db.session() as c:
            existing = c.execute("SELECT id FROM context_tasks WHERE target_id=? AND kind='identity_policy' AND need=? LIMIT 1",
                                 (target_id, need)).fetchone()
            if existing is None:
                c.execute("""INSERT INTO context_tasks(target_id,investigation_id,need,kind,status,created_at,updated_at)
                             VALUES(?,?,?,?,?,?,?)""",
                          (target_id, "", need, "identity_policy", "queued", now_iso(), now_iso()))
                tasks_created += 1

    intelligence.refresh_coverage(db, target_id)
    return {
        "roles": roles, "permissions": permissions, "unknownPolicies": unknowns,
        "observedDenials": denials[:80], "observedBoundaryAnomalies": boundary_anomalies[:80],
        "roleInheritance": {r: sorted(v) for r, v in sorted(role_inheritance.items())},
        "effectivePermissions": effective_permissions,
        "memberships": memberships, "tenants": sorted(tenants),
        "resources": {k: v for k, v in sorted(resources.items())},
        "operationPolicies": operation_policies,
        "objectAccessRules": [{"operation": l, **{k: p.get(k) for k in ("tenantScoped", "ownership", "objectAccessRules", "ownerField", "tenantField")}}
                              for l, p in operation_policies.items()
                              if p.get("tenantScoped") or p.get("ownership") or p.get("objectAccessRules")],
        "sourceExpectations": source_expectations,
        "provenance": {"documentedPolicies": len(operation_policies),
                       "documentedRoleGrants": doc_roles_count,
                       "sourceGuards": sum(len(s["guards"]) for s in source_expectations),
                       "observedMemberships": len(memberships),
                       "observedDenials": len(denials),
                       "observedBoundaryAnomalies": len(boundary_anomalies),
                       "inferredPermissions": sum(1 for r in effective_permissions for p in effective_permissions[r]
                                                  if p not in direct_role_perms.get(r, set())),
                       "unknownPolicies": len(unknowns)},
        "contextTasksCreated": tasks_created,
        "inferencePolicy": "successful responses are never treated as permission grants",
    }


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
            evidence = [{"identity": it["identity"], "interactionId": it["id"], "status": it["status"],
                         "tenant": (profiles.get(it["identity"]) or {}).get("tenant", ""),
                         "source": it.get("source") or "observation"} for it in items]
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


def _expand_source_allowed_roles(graph: dict[str, Any], allowed: list[str]) -> set[str]:
    return _expand_allowed_roles(graph, allowed)


def correlate_source_runtime(db: Database, target_id: str, facts: list[dict[str, Any]]) -> dict[str, Any]:
    """Correlate source-code facts (route, guards, sinks, allowedRoles) with runtime interactions.
    Produces traceable hypotheses for guard/runtime contradictions and inventory gaps."""
    intelligence.ensure_schema(db)
    interactions = discovery.list_interactions(db, target_id)
    profiles = {p["name"]: p for p in intelligence.list_identity_profiles(db, target_id)}
    graph = intelligence.graph_payload(db, target_id)
    created = []
    seen_fp: set[str] = set()
    for fact in facts:
        if not isinstance(fact, dict):
            continue
        file = str(fact.get("file") or "unknown")
        line = int(fact.get("line") or 0)
        route = str(fact.get("route") or fact.get("path") or "")
        method = str(fact.get("method") or "GET").upper()
        if not route:
            continue
        norm = discovery.normalize_path(route)
        guards = [str(g) for g in (fact.get("guards") or [])]
        sinks_list = fact.get("sinks") if isinstance(fact.get("sinks"), list) else []
        sink = str(fact.get("sink") or (sinks_list[0] if sinks_list else ""))
        skey = intelligence._node_kind_key("source", f"{file}:{line}")
        intelligence.upsert_node(db, target_id, skey, "source", f"{file}:{line}",
                                 {"file": file, "line": line, "route": route, "method": method,
                                  "normalizedRoute": norm, "guards": guards,
                                  "allowedRoles": fact.get("allowedRoles") or [],
                                  "validation": fact.get("validation") or [],
                                  "sink": sink, "note": str(fact.get("note") or ""),
                                  "sourceLocation": f"{file}:{line}"},
                                 source=str(fact.get("source") or "source"), confidence="observed")
        op_key = intelligence._node_kind_key("operation", f"{method} {norm}")
        op_props = _merge_node_props(db, target_id, op_key)
        op_props.update({"method": method, "path": norm, "sourceRoute": route,
                         "sourceFile": file, "sourceLine": line,
                         "securityRequired": bool(op_props.get("securityRequired")) or bool(set(guards) & {"auth", "role", "owner", "tenant"})})
        intelligence.upsert_node(db, target_id, op_key, "operation", f"{method} {norm}", op_props,
                                 source="source", confidence="observed")
        intelligence.upsert_edge(db, target_id, skey, op_key, "source_guards_or_sinks",
                                 properties={"guards": guards, "sink": sink}, source="source", confidence="observed")
        for g in guards:
            gk = intelligence._node_kind_key("guard", g)
            intelligence.upsert_node(db, target_id, gk, "guard", g, {"type": g}, source="source", confidence="observed")
            intelligence.upsert_edge(db, target_id, op_key, gk, "guarded_by",
                                     properties={"file": file, "line": line, "scope": "route"},
                                     source="source", confidence="observed")
        runtime = [it for it in interactions
                   if it["method"] == method and discovery.normalize_path(it["path"]) == norm]
        if not runtime:
            fp = f"source-inventory|{method} {norm}"
            if fp in seen_fp:
                continue
            seen_fp.add(fp)
            inv = intelligence.create_investigation(
                db, target_id, title=f"Source route without runtime observation: {method} {norm}",
                category="source_runtime", component=norm, object_ref=norm,
                weakness=f"Source declares route with guards {guards} at {file}:{line} but no runtime interaction observed",
                supporting_evidence=json.dumps({"operation": f"{method} {norm}", "source": fact, "inventory": "source_without_runtime"}),
                expected_secure="Runtime behavior enforces source guards", expected_vulnerable="Runtime access bypasses source guard intent",
                test_plan=f"Observe runtime {method} {norm} with identities", verification_criteria="Runtime evidence available",
                priority=50, confidence="low", info_gain=55, fingerprint=fp, source="source-runtime")
            created.append({"type": "awaiting_runtime", "route": route,
                            "operation": f"{method} {norm}", "source": f"{file}:{line}",
                            "investigationId": inv["id"]})
            continue
        has_auth_guard = bool(set(g.lower() for g in guards) & {"auth", "authentication", "authorization", "role", "owner", "tenant"})
        allowed_roles = [_role_key(r) for r in (fact.get("allowedRoles") or [])
                         if str(r).strip()]
        if not allowed_roles:
            allowed_roles = [_role_key(r) for r in (op_props.get("allowedRoles") or []) if str(r).strip()]
        effective_allowed = _expand_source_allowed_roles(graph, allowed_roles)
        for it in runtime:
            if not (it["status"] and 200 <= int(it["status"]) < 300):
                continue
            ident = it.get("identity") or ""
            prof = profiles.get(ident) if isinstance(profiles.get(ident), dict) else {}
            tenant = str(prof.get("tenant") or "")
            role = _role_key(prof.get("role"))
            violations: list[tuple[str, str, dict[str, Any]]] = []
            if has_auth_guard and not ident:
                violations.append(("missing_auth_guard", "anonymous", {}))
            if ident and allowed_roles and role and role not in {r for r in effective_allowed}:
                violations.append(("role_guard_bypass", f"identity role '{role}' not in allowed roles {sorted(effective_allowed)}", {}))
            boundary_vals: list[str] = []
            if ident and tenant and (set(g.lower() for g in guards) & {"tenant", "owner"}):
                try:
                    data = json.loads(it.get("response_excerpt") or "")
                    vals = sorted({str(v) for _, _, v in _json_values(data)})
                except Exception:
                    vals = []
                boundary_vals = vals
                if "tenant" in {g.lower() for g in guards} and vals and tenant not in vals:
                    violations.append(("tenant_boundary_violation",
                                       f"caller tenant '{tenant}' not in response boundary values {vals}",
                                       {"observedBoundaryValues": vals}))
                elif "owner" in {g.lower() for g in guards} and vals and ident not in vals and tenant not in vals:
                    violations.append(("ownership_boundary_violation",
                                       f"caller '{ident}' / tenant '{tenant}' not in response boundary values {vals}",
                                       {"observedBoundaryValues": vals}))
            for vtype, vdesc, extra in violations:
                # One root-cause hypothesis per operation/source location/violation type: multiple
                # identities observing the same guard bypass are evidence, not duplicate findings.
                fp = f"source-runtime|{method}|{norm}|{file}:{line}|{vtype}"
                if fp in seen_fp:
                    continue
                seen_fp.add(fp)
                step: dict[str, Any] = {"name": "action", "method": method, "path": it["path"],
                                        "expect_secure": {"status_in": [401, 403, 404]}}
                if ident:
                    step["identity"] = ident
                if vtype == "tenant_boundary_violation" or vtype == "ownership_boundary_violation":
                    if tenant:
                        impact = {"type": vtype, "callerTenant": tenant, "fields": list(TENANT_FIELDS)}
                    else:
                        impact = {"type": vtype, "callerOwner": ident, "fields": ["owner", "ownerId", "owner_id", "user"]}
                else:
                    impact = {"type": "unauthorized_access", "require2xx": True}
                    if tenant:
                        impact.update({"callerTenant": tenant, "fields": list(TENANT_FIELDS)})
                title_detail = ("answered anonymous 2xx" if vtype == "missing_auth_guard"
                                else f"allowed {ident} ({vdesc}) with 2xx" if vtype == "role_guard_bypass"
                                else f"returned boundary data to {ident} ({vdesc})")
                inv = intelligence.create_investigation(
                    db, target_id, title=f"Source/runtime discrepancy: {method} {norm} {title_detail}",
                    category="source_runtime", component=skey, identity=(ident or "anonymous"), object_ref=norm,
                    weakness=f"Source at {file}:{line} has guards {guards} allowedRoles={sorted(effective_allowed)} "
                             f"but runtime interaction {it['id']} returned {it['status']} ({vdesc})",
                    supporting_evidence=json.dumps({
                        "source": {"file": file, "line": line, "route": route, "method": method,
                                   "guards": guards, "allowedRoles": allowed_roles,
                                   "validation": fact.get("validation") or [],
                                   "sinks": fact.get("sinks") or []},
                        "runtime": {"interactionId": it["id"], "status": it["status"],
                                    "responseHash": it.get("response_hash"),
                                    "path": it["path"], "interactionSource": it.get("source") or "observation"},
                        "identity": {"profile": ident or "anonymous", "role": role, "tenant": tenant},
                        "violationType": vtype, **extra}),
                    expected_secure="Anonymous/unprivileged or out-of-boundary request denied by source guard",
                    expected_vulnerable="Response/state reachable without effective source guard enforcement",
                    test_plan=f"Replay {method} {it['path']} with identity {ident or 'anonymous'} against runtime",
                    verification_criteria="Runtime secure expectation fails with demonstrated impact and replay consistency",
                    priority=85, confidence="medium", info_gain=80,
                    fingerprint=fp, source="source-runtime", plan_source="auto",
                    plan={"kind": "http_sequence", "replay": True, "timeoutSeconds": 10,
                          "impact": impact, "steps": [step]})
                created.append({"type": vtype, "investigationId": inv["id"],
                                "source": f"{file}:{line}", "interactionId": it["id"],
                                "operation": f"{method} {norm}", "identity": ident or "anonymous"})
    return {"targetId": target_id, "created": len(created), "discrepancies": created}


def enrich_investigation_evidence(db: Database, investigation_id: str, evidence_sources: list[str],
                                  combined_evidence: dict[str, Any]) -> bool:
    """Attach multi-source provenance to an existing investigation without duplicating it."""
    intelligence.ensure_schema(db)
    with db.session() as c:
        row = c.execute("SELECT * FROM investigations WHERE id=?", (investigation_id,)).fetchone()
    if row is None:
        return False
    raw = row["supporting_evidence"] or ""
    try:
        base = json.loads(raw)
        if not isinstance(base, dict):
            base = {"summary": raw}
    except Exception:
        base = {"summary": raw[:800]}
    merged_sources = sorted(set((base.get("evidenceSources") or [])) | {str(s) for s in evidence_sources if s})
    base["evidenceSources"] = merged_sources
    # keep combined evidence compact
    details = dict(base.get("combinedEvidence") or {})
    for k, v in (combined_evidence or {}).items():
        if k in ("source", "runtime", "browser", "identity", "authorization", "workflow",
                 "invariants", "boundary", "sourcePolicyGap"):
            details[k] = v
    base["combinedEvidence"] = details
    encoded = json.dumps(base, ensure_ascii=False, default=str)
    if len(encoded) > 6000:
        base["combinedEvidence"] = {"operation": details.get("operation"),
                                    "sourceFile": (details.get("source") or {}).get("file"),
                                    "sourceLine": (details.get("source") or {}).get("line"),
                                    "runtimeCount": len(details.get("runtime") or []),
                                    "browserCount": len(details.get("browser") or []),
                                    "workflow": details.get("workflow") or {},
                                    "authorization": details.get("authorization") or {}}
        base["combinedEvidence"]["truncated"] = True
        encoded = json.dumps(base, ensure_ascii=False, default=str)[:5900]
    history = intelligence._jload(row["history_json"], [])
    history.append({"at": now_iso(), "event": "evidence_combined", "evidenceSources": merged_sources})
    with db.session() as c:
        c.execute("UPDATE investigations SET supporting_evidence=?, history_json=?, updated_at=? WHERE id=?",
                  (encoded, intelligence._jdump(history[-100:]), now_iso(), investigation_id))
    return True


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
        elif inv["category"] == "source_runtime":
            need = "source_runtime_evidence"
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
