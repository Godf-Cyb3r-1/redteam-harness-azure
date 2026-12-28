"""Automatic investigation plan generation + validation against executor capabilities."""
from __future__ import annotations

import re
from typing import Any

from .db import Database, now_iso

WRITE_METHODS = {"post", "put", "patch", "delete"}
SUPPORTED_CATEGORIES = {"authorization", "business_logic", "differential", "chain", "discrepancy", "workflow", "source_runtime", "intel_pattern"}
LOW_ROLE_HINTS = ("viewer", "guest", "user", "member", "readonly", "reader", "student")


def _jload(raw: Any, default: Any) -> Any:
    import json
    try:
        v = json.loads(raw) if raw else default
    except Exception:
        return default
    return v if isinstance(v, type(default)) else default


def _jdump(v: Any) -> str:
    import json
    return json.dumps(v if v is not None else {}, ensure_ascii=False, default=str)


def validate_plan(plan: dict[str, Any], profiles: list[dict[str, Any]], *,
                  max_steps: int = 20) -> list[str]:
    errors: list[str] = []
    if not isinstance(plan, dict):
        return ["plan is not an object"]
    steps = plan.get("steps")
    if not isinstance(steps, list) or not steps:
        return ["plan has no steps"]
    if len(steps) > max_steps:
        errors.append(f"plan exceeds maxSteps={max_steps}")
    names = {p.get("name") for p in profiles}
    has_assertion = False
    for i, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            errors.append(f"step {i} is not an object"); continue
        if not str(step.get("method") or "").strip():
            errors.append(f"step {i} missing method")
        path = str(step.get("path") or "")
        if not path or "://" in path:
            errors.append(f"step {i} path must be relative")
        ident = step.get("identity")
        if ident and ident not in names:
            errors.append(f"step {i} references unknown identity profile '{ident}'")
        if isinstance(step.get("expect_secure"), dict) and step["expect_secure"]:
            has_assertion = True
        expect = step.get("expect_secure")
        if expect is not None and not isinstance(expect, dict):
            errors.append(f"step {i} expect_secure must be an object")
    cleanup = plan.get("cleanup")
    if cleanup is not None and not isinstance(cleanup, list):
        errors.append("cleanup must be a list")
    if not has_assertion:
        errors.append("plan has no expect_secure verification assertion")
    if plan.get("timeoutSeconds") is not None:
        try:
            t = float(plan["timeoutSeconds"])
            if t < 1 or t > 60:
                errors.append("timeoutSeconds out of bounds 1..60")
        except Exception:
            errors.append("timeoutSeconds invalid")
    return errors


def _find_operation(graph: dict[str, Any], inv: dict[str, Any]) -> dict[str, Any] | None:
    title = str(inv.get("title") or "").lower()
    obj = str(inv.get("objectRef") or inv.get("object_ref") or "").lower()
    ops = [n for n in graph["nodes"] if n["kind"] == "operation"]
    # Pass 1: exact method+path
    for op in ops:
        p = op["properties"] or {}
        needle = f"{str(p.get('method') or '').lower()} {str(p.get('path') or '').lower()}"
        if needle and (needle in title or needle in obj):
            return op
    # Pass 2: path in object_ref/title AND method token present
    for op in ops:
        p = op["properties"] or {}
        method_l = str(p.get("method") or "").lower()
        path_l = str(p.get("path") or "").lower()
        if path_l and (path_l in title or path_l in obj):
            if method_l in title or method_l in obj or path_l.strip("/") == obj.strip("/"):
                return op
    return None


def _workflow_for_operation(graph: dict[str, Any], op: dict[str, Any]) -> dict[str, Any] | None:
    op_key = op["key"]
    wf_key = None
    for e in graph["edges"]:
        if e["relation"] == "has_operation" and e["to"] == op_key:
            wf_key = e["from"]
    # operations may belong to workflow via properties
    wf_name = (op["properties"] or {}).get("workflow")
    for n in graph["nodes"]:
        if n["kind"] == "workflow" and (n["key"] == wf_key or (wf_name and n["name"] == wf_name)):
            return (n["properties"] or {}).get("workflow") or {}
    return None


def _sample_ids(graph: dict[str, Any]) -> dict[str, str]:
    ids: dict[str, str] = {}
    for n in graph["nodes"]:
        props = n["properties"] or {}
        sample = props.get("sampleIds")
        if isinstance(sample, dict):
            for k, v in sample.items():
                ids.setdefault(str(k), str(v))
        if n["kind"] in ("object", "resource") and props.get("id") is not None:
            ids.setdefault("id", str(props["id"]))
            ids.setdefault(n["name"], str(props["id"]))
    return ids


def _resolve_path(path: str, sample: dict[str, str]) -> tuple[str, list[str]]:
    missing: list[str] = []

    def repl(m: re.Match[str]) -> str:
        name = m.group(1)
        if name in sample:
            return sample[name]
        if "id" in sample and (name.lower() == "id" or name.lower().endswith("id")):
            return sample["id"]
        missing.append(name)
        return m.group(0)

    return re.sub(r"\{([^}/]+)\}", repl, str(path)), missing


def _low_profile(profiles: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not profiles:
        return None
    for p in profiles:
        if str(p.get("role") or "").lower() in LOW_ROLE_HINTS:
            return p
    return profiles[0]


def _other_profile(profiles: list[dict[str, Any]], chosen: dict[str, Any]) -> dict[str, Any] | None:
    for p in profiles:
        if p.get("name") != chosen.get("name"):
            return p
    return None


def _workflow_plan(op: dict[str, Any], wf: dict[str, Any], profiles: list[dict[str, Any]],
                   sample: dict[str, str]) -> tuple[dict[str, Any] | None, str, str]:
    props = op["properties"] or {}
    path, missing = _resolve_path(str(props.get("path") or ""), sample)
    if missing:
        return None, "awaiting_context", f"missing object identifiers for path params: {missing}"
    roles = props.get("allowedRoles") or []
    chosen = _low_profile(profiles)
    if not chosen:
        return None, "awaiting_context", "no identity profiles for workflow role test"
    if roles and str(chosen.get("role") or "") in roles:
        alt = next((p for p in profiles if str(p.get("role") or "") not in roles), None)
        if alt is None:
            return None, "blocked", "all available profiles have allowed workflow roles"
        chosen = alt
    steps: list[dict[str, Any]] = []
    state_probe = wf.get("stateProbe") if isinstance(wf.get("stateProbe"), dict) else None
    if state_probe:
        sp, smiss = _resolve_path(str(state_probe.get("path") or ""), sample)
        if smiss:
            return None, "awaiting_context", f"missing state-probe identifiers: {smiss}"
        steps.append({"name": "precondition", "identity": chosen["name"],
                      "method": str(state_probe.get("method") or "GET"), "path": sp})
    expect = {"status_in": props.get("expectedSecureStatusIn") or [401, 403, 409]}
    steps.append({"name": "action", "identity": chosen["name"],
                  "method": str(props.get("method") or "POST"), "path": path, "expect_secure": expect})
    if state_probe:
        steps.append({"name": "postcondition", "identity": chosen["name"],
                      "method": str(state_probe.get("method") or "GET"), "path": sp})
    impact = ({"type": "invalid_workflow_transition", "preconditionStep": "precondition",
               "postconditionStep": "postcondition"} if state_probe else
              {"type": "unauthorized_access", "require2xx": True})
    plan = {"kind": "http_sequence", "replay": True, "timeoutSeconds": 10, "maxSteps": 20,
            "workflow": {"name": wf.get("name") or props.get("workflow"), "fromState": props.get("fromState"),
                         "toState": props.get("toState"), "preconditions": props.get("preconditions") or []},
            "impact": impact, "steps": steps}
    return plan, "ready_to_execute", "auto-generated workflow plan"


def _auth_plan(inv: dict[str, Any], op: dict[str, Any], profiles: list[dict[str, Any]],
               sample: dict[str, str], *, differential: bool = False) -> tuple[dict[str, Any] | None, str, str]:
    props = op["properties"] or {}
    path, missing = _resolve_path(str(props.get("path") or ""), sample)
    if missing:
        return None, "awaiting_context", f"missing object identifiers for path params: {missing}"
    if not profiles:
        return None, "awaiting_context", "no identity profiles available"
    ident_text_all = f"{inv.get('identity') or ''} {inv.get('title') or ''}".lower()
    anonymous = ("anonymous" in ident_text_all or "unauthenticated" in ident_text_all)
    chosen = None if anonymous else _low_profile(profiles)
    ident_text = ident_text_all
    if chosen is not None:
        for p in profiles:
            if p.get("name") and str(p["name"]).lower() in ident_text:
                chosen = p
                break
    documented_roles = [str(r).lower() for r in (props.get("allowedRoles") or [])]
    if props.get("securityRequired") is False and not documented_roles and inv.get("category") == "authorization":
        return None, "awaiting_context", (
            "operation is documented without authentication; evaluate via unauthenticated access "
            "differential instead of assuming an authenticated identity must be denied")
    if chosen is not None and documented_roles and \
            str(chosen.get("role") or "").lower() in documented_roles:
        return None, "awaiting_context", (
            f"documented allowedRoles {documented_roles} allow chosen role "
            f"'{chosen.get('role')}'; object ownership/tenant context required for a contradictory test")
    steps = [{"name": "action", "identity": (chosen or {}).get("name", ""), "method": str(props.get("method") or "GET"),
              "path": path, "expect_secure": {"status_in": [401, 403, 404]}}]
    impact: dict[str, Any] = {"type": "unauthorized_access", "require2xx": True}
    if chosen and chosen.get("tenant"):
        impact.update({"callerTenant": chosen["tenant"],
                       "fields": ["tenant", "tenantId", "tenant_id", "organizationId", "owner", "ownerId"]})
    plan: dict[str, Any] = {"kind": "http_sequence", "replay": True, "timeoutSeconds": 10,
                            "impact": impact, "steps": steps}
    if differential and chosen is not None:
        other = _other_profile(profiles, chosen)
        if other is None:
            return None, "awaiting_context", "differential test needs two identity profiles"
        # compare second context first (baseline/other identity), then test identity action
        steps.insert(0, {"name": "baseline-other-identity", "identity": other["name"],
                         "method": str(props.get("method") or "GET"), "path": path})
        plan["differential"] = {"identities": [other["name"], chosen["name"]],
                                "resource": props.get("path")}
    return plan, "ready_to_execute", "auto-generated authorization plan"


def _intel_plan(inv: dict[str, Any], graph: dict[str, Any], profiles: list[dict[str, Any]],
                sample: dict[str, str]) -> tuple[dict[str, Any] | None, str, str]:
    """Plan only executor-verifiable intel patterns; never replay external payloads."""
    supporting = _jload(inv.get("supportingEvidence") or "", {})
    if not isinstance(supporting, dict):
        supporting = {}
    hint = supporting.get("intelPlanHint") if isinstance(supporting.get("intelPlanHint"), dict) else {}
    pattern = str(hint.get("pattern") or supporting.get("intelPattern") or "")
    if pattern == "object_authorization":
        op = _find_operation(graph, inv)
        if op is None:
            return None, "awaiting_context", "target operation for intel pattern is no longer in graph"
        name = str(hint.get("identity") or "")
        profile_names = {p.get("name") for p in profiles}
        if not name or name not in profile_names:
            return None, "awaiting_context", f"required identity profile '{name or '(none)'}' is unavailable"
        method = str(hint.get("method") or (op.get("properties") or {}).get("method") or "GET").upper()
        path_t = str(hint.get("path") or (op.get("properties") or {}).get("path") or "")
        sample_id = str(hint.get("sampleId") or sample.get("id") or "")
        if not sample_id:
            return None, "awaiting_context", "object sample identifier context is required for intel pattern test"
        concrete, missing = _resolve_path(path_t, {**sample, "id": sample_id})
        if missing:
            concrete, missing = _resolve_path(path_t, {**sample, "id": sample_id})
        if "{" in concrete or missing:
            # explicit parameter substitution for templates whose parameter names are known only to the hint
            concrete = re.sub(r"\{[^}/]+\}", sample_id, path_t)
        if not concrete.startswith("/") or "://" in concrete:
            return None, "awaiting_context", "intel pattern operation path is not a safe relative path"
        expect_status = hint.get("expectedStatusIn") if isinstance(hint.get("expectedStatusIn"), list) else [401, 403, 404]
        step = {"name": "action", "identity": name, "method": method, "path": concrete,
                "expect_secure": {"status_in": expect_status}}
        impact: dict[str, Any] = {"type": "unauthorized_access", "require2xx": True,
                                  "intelPattern": "object_authorization"}
        caller_tenant = str(hint.get("callerTenant") or "")
        if caller_tenant:
            impact.update({"callerTenant": caller_tenant,
                           "fields": ["tenant", "tenantId", "tenant_id", "org", "orgId", "organization",
                                      "organizationId", "owner", "ownerId"]})
        plan = {"kind": "http_sequence", "replay": True, "timeoutSeconds": 10, "maxSteps": 20,
                "intelPattern": "object_authorization", "impact": impact, "steps": [step],
                "intelPreferences": {"referenceOnly": True, "payloadsFromIntelReplayed": False}}
        errors = validate_plan(plan, profiles)
        if errors:
            return None, "unsupported", "; ".join(errors)
        return plan, "ready_to_execute", "intel object-authorization pattern plan (existing executor/verifier)"
    if pattern == "workflow_logic":
        op = _find_operation(graph, inv)
        if op is None:
            return None, "awaiting_context", "target workflow operation not found in graph"
        wf = _workflow_for_operation(graph, op)
        if not wf:
            return None, "awaiting_context", "no target workflow/state model found for historical workflow pattern"
        return _workflow_plan(op, wf, profiles, sample)
    if pattern in ("cve_check", "protection_bypass", "manual_verification"):
        return None, "awaiting_context", (
            "historical intelligence is context/reference only for this pattern; scoped manual/external verification "
            "is required and external payloads/vendor templates are never auto-replayed")
    return None, "awaiting_context", "historical pattern has no executor-verifiable plan shape"


def generate_plan_for_investigation(db: Database, inv: dict[str, Any],
                                    graph: dict[str, Any], profiles: list[dict[str, Any]],
                                    invariants: list[dict[str, Any]] | None = None) -> tuple[dict[str, Any] | None, str, str]:
    category = str(inv.get("category") or "")
    if category not in SUPPORTED_CATEGORIES:
        return None, "unsupported", f"no plan generator for category '{category}'"
    if category == "authorization" and str(inv.get("title") or "").lower().startswith("role/tenant enforcement"):
        return None, "awaiting_context", "role/tenant allowed-permission policy is not modeled; add workflow allowedRoles or ACL context"
    sample = _sample_ids(graph)
    if category == "intel_pattern":
        return _intel_plan(inv, graph, profiles, sample)
    op = _find_operation(graph, inv)
    if op is None:
        return None, "plan_generation_required", "no matching operation node in application graph"
    props = op["properties"] or {}
    method = str(props.get("method") or "").upper()
    # workflow-modeled write operation -> multi-step workflow plan
    wf = _workflow_for_operation(graph, op)
    if wf and method.lower() in WRITE_METHODS:
        if category not in ("business_logic", "workflow"):
            return None, "awaiting_context", "operation is modeled by a workflow investigation; avoid duplicate authorization plan"
        plan, status, reason = _workflow_plan(op, wf, profiles, sample)
    elif category in ("authorization", "differential", "chain") and ("{" in str(props.get("path") or "") or props.get("securityRequired")):
        if props.get("observedSuccess") and category == "authorization" and not (props.get("allowedRoles") or []):
            return None, "awaiting_context", "operation already observed successful with an available identity and no documented role policy; ownership/role policy context required"
        plan, status, reason = _auth_plan(inv, op, profiles, sample, differential=(category == "differential"))
    elif method.lower() in WRITE_METHODS and category in ("business_logic", "workflow"):
        return None, "awaiting_context", "write operation lacks workflow/state model (preconditions, state probe, allowed roles)"
    else:
        return None, "unsupported", "hypothesis lacks a supported execution pattern"
    if plan is not None:
        errors = validate_plan(plan, profiles)
        if errors:
            return None, "unsupported", "; ".join(errors)
    return plan, status, reason


def generate_missing_plans(db: Database, target_id: str) -> dict[str, Any]:
    from . import intelligence
    intelligence.ensure_schema(db)
    graph = intelligence.graph_payload(db, target_id)
    profiles = intelligence.list_identity_profiles(db, target_id)
    logger = intelligence.list_invariants(db, target_id)
    invs = intelligence.list_investigations(db, target_id)
    generated = 0
    statuses: dict[str, int] = {}
    details = []
    for inv in invs:
        if (inv.get("plan") or {}).get("steps"):
            statuses["already_planned"] = statuses.get("already_planned", 0) + 1
            continue
        if inv["status"] in ("verified", "rejected", "unsupported", "blocked"):
            statuses[inv["status"]] = statuses.get(inv["status"], 0) + 1
            continue
        plan, status, reason = generate_plan_for_investigation(db, inv, graph, profiles, logger)
        ts = now_iso()
        with db.session() as c:
            row = c.execute("SELECT history_json FROM investigations WHERE id=?", (inv["id"],)).fetchone()
            history = _jload(row["history_json"], []) if row else []
            history.append({"at": ts, "event": "plan_generation", "status": status, "reason": reason,
                            "automatic": True})
            if plan is not None:
                c.execute("UPDATE investigations SET plan_json=?, plan_source=?, status=?, history_json=?, updated_at=? WHERE id=?",
                          (_jdump(plan), "auto", status, _jdump(history[-100:]), ts, inv["id"]))
                generated += 1
            else:
                c.execute("UPDATE investigations SET status=?, history_json=?, updated_at=? WHERE id=?",
                          (status, _jdump(history[-100:]), ts, inv["id"]))
        statuses[status] = statuses.get(status, 0) + 1
        details.append({"id": inv["id"], "title": inv["title"], "category": inv["category"],
                        "status": status, "reason": reason})
    intelligence.refresh_coverage(db, target_id)
    return {"targetId": target_id, "plansGenerated": generated, "statuses": statuses, "details": details}
