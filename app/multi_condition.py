"""M8.1 multi-condition investigation planning.

Combines evidenced identity/role, tenant/ownership boundary, workflow state and
input parameter conditions into a bounded executor plan. Conditions are planning
evidence only; execution/verification remains with investigation_executor and
the independent verifier. Missing/untrusted condition evidence blocks planning.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlencode

from . import conditions as condmod

EVIDENCED_SOURCES = {"documented", "openapi", "source", "observed"}
TENANT_FIELDS = [
    "tenant", "tenantId", "tenant_id", "org", "orgId", "org_id", "organization",
    "organizationId", "organization_id", "workspace", "workspaceId",
]
OWNER_FIELDS = ["owner", "ownerId", "owner_id", "user", "userId", "user_id", "createdBy"]
_LOCAL_STATE_KEYS = {"status", "state", "stage", "phase", "workflowstate", "lifecycle",
                     "approval_status", "approvalstatus"}
_TENANT_KEYS = {
    "tenant", "tenantid", "tenant_id", "org", "orgid", "org_id", "organization",
    "organizationid", "organization_id", "workspace", "workspaceid", "workspace_id",
    "clinic", "clinicid", "clinic_id", "company", "companyid", "company_id",
}
_OWNER_KEYS = {
    "owner", "ownerid", "owner_id", "user", "userid", "user_id", "createdby", "created_by",
    "account", "account_id", "accountid",
}


def _jload(raw: Any, default: Any) -> Any:
    try:
        val = json.loads(raw) if isinstance(raw, str) else raw
        return val if isinstance(val, type(default)) else default
    except Exception:
        return default


def _role(v: Any) -> str:
    return str(v or "").strip().lower()


def _singular(token: str) -> str:
    t = str(token or "").strip().lower()
    if len(t) > 4 and t.endswith("ies"):
        return t[:-3] + "y"
    if len(t) > 4 and t.endswith(("sses", "xes", "zes", "ches", "shes")):
        return t[:-2]
    if len(t) > 3 and t.endswith("s") and not t.endswith("ss"):
        return t[:-1]
    return t


def _path_tokens(path: str) -> set[str]:
    out = set()
    for seg in str(path or "").split("/"):
        if not seg or seg.startswith("{") or seg in ("api", "ui-api", "legacy", "v1", "v2", "v3", "rest"):
            continue
        out.add(_singular(seg))
    return out


def _state_map(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return {str(k): v for k, v in raw.items() if isinstance(v, (str, int, float, bool))}
    if isinstance(raw, list):
        out: dict[str, Any] = {}
        for item in raw:
            if isinstance(item, dict) and item.get("field") and isinstance(item.get("value"), (str, int, float, bool)):
                out[str(item["field"])] = item["value"]
        return out
    return {}


def _boundary_value(raw: Any, keys: set[str]) -> str:
    if not isinstance(raw, dict):
        return ""
    for k, v in raw.items():
        if str(k).lower() in keys:
            if isinstance(v, list) and v:
                return str(v[0])[:120]
            if isinstance(v, (str, int)) and not isinstance(v, bool):
                return str(v)[:120]
    return ""


def _extract_policy(graph: dict[str, Any], op: dict[str, Any], wf: dict[str, Any],
                    wf_op: dict[str, Any]) -> dict[str, Any]:
    props = op.get("properties") or {}
    op_key = op.get("key") or ""
    norm_path = str(props.get("path") or "")
    allowed_roles: list[str] = []
    for src in (props.get("allowedRoles"), wf_op.get("allowedRoles"), wf_op.get("roles")):
        if isinstance(src, list):
            for r in src:
                if _role(r) and _role(r) not in allowed_roles:
                    allowed_roles.append(_role(r))
    allowed_source = "documented" if props.get("allowedRoles") or props.get("policySource") == "documented" else "inferred"
    # Source function facts linked to the operation can provide documented/source policy hints.
    source_guards: set[str] = set()
    source_roles: list[str] = []
    for n in graph.get("nodes") or []:
        if n.get("kind") != "source_function":
            continue
        if not any(e.get("from") == n.get("key") and e.get("to") == op_key and e.get("relation") == "handles_operation"
                   for e in (graph.get("edges") or [])):
            continue
        sp = n.get("properties") or {}
        for g in sp.get("guards") or []:
            source_guards.add(str(g).lower())
        for r in sp.get("allowedRoles") or []:
            if _role(r) and _role(r) not in source_roles:
                source_roles.append(_role(r))
    if source_roles and not allowed_roles:
        allowed_roles = list(source_roles)
        allowed_source = "source"
    for e in graph.get("edges") or []:
        if e.get("from") == op_key and e.get("relation") == "guarded_by":
            source_guards.add(str(e.get("to", "")).split(":", 1)[-1].lower())
    tenant_scoped = props.get("tenantScoped")
    ownership = props.get("ownershipRequirement") or props.get("ownership") or ""
    owner_field = str(props.get("ownerField") or "")
    tenant_field = str(props.get("tenantField") or "")
    policy_source = "documented" if (props.get("policySource") == "documented" or props.get("documentedPolicy")) else ""
    policy_evidence: dict[str, Any] = {"operation": norm_path, "source": policy_source or "inferred"}
    for n in graph.get("nodes") or []:
        if n.get("kind") not in ("resource", "resource_path"):
            continue
        np = n.get("properties") or {}
        npath = str(np.get("path") or (n.get("name") if n.get("kind") == "resource_path" else "") or "")
        if not npath:
            continue
        if npath.rstrip("/") != norm_path.rstrip("/"):
            continue
        if np.get("tenantScoped") is not None:
            tenant_scoped = bool(np.get("tenantScoped"))
            if n.get("source") == "documented" or np.get("provenance") == "documented" or policy_source:
                policy_source = "documented"
            policy_evidence["resourcePolicyNode"] = n.get("key")
        if np.get("ownership") or np.get("ownershipRequirement"):
            ownership = ownership or np.get("ownership") or np.get("ownershipRequirement")
            if n.get("source") == "documented" or np.get("provenance") == "documented":
                policy_source = "documented"
        owner_field = owner_field or str(np.get("ownerField") or "")
        tenant_field = tenant_field or str(np.get("tenantField") or "")
        if np.get("objectAccessRules"):
            policy_evidence["objectAccessRules"] = list(np.get("objectAccessRules") or [])
    boundary_kind = ""
    boundary_source = ""
    if tenant_scoped:
        boundary_kind, boundary_source = "tenant", policy_source or "documented"
    elif ownership:
        boundary_kind, boundary_source = "owner", policy_source or "documented"
    elif "tenant" in source_guards:
        boundary_kind, boundary_source = "tenant", "source"
    elif "owner" in source_guards:
        boundary_kind, boundary_source = "owner", "source"
    return {
        "allowedRoles": allowed_roles,
        "allowedRolesSource": allowed_source,
        "boundaryKind": boundary_kind,
        "boundarySource": boundary_source,
        "tenantField": tenant_field,
        "ownerField": owner_field,
        "tenantScoped": bool(tenant_scoped),
        "ownership": str(ownership or ""),
        "sourceGuards": sorted(source_guards),
        "policyEvidence": policy_evidence,
    }


def _object_contexts(graph: dict[str, Any], op: dict[str, Any], policy: dict[str, Any]) -> list[dict[str, Any]]:
    props = op.get("properties") or {}
    norm_path = str(props.get("path") or "")
    op_key = op.get("key") or ""
    linked: set[str] = set()
    for e in graph.get("edges") or []:
        if e.get("from") == op_key and e.get("relation") in ("operates_on", "browser_observed_object", "observed_object", "addresses_object"):
            linked.add(str(e.get("to") or ""))
    op_tokens = _path_tokens(norm_path)
    out: list[dict[str, Any]] = []
    for n in graph.get("nodes") or []:
        if n.get("kind") not in ("object", "observed_object", "resource", "resource_path"):
            continue
        np = n.get("properties") or {}
        npath = str(np.get("resourcePath") or np.get("observedPath") or np.get("path") or "")
        name_tokens = set(_path_tokens(str(n.get("name") or ""))) | set(_path_tokens(str(np.get("resource") or "")))
        if not npath and n.get("kind") == "resource_path":
            npath = str(n.get("name") or "")
        same_path = bool(npath and npath.rstrip("/") == norm_path.rstrip("/"))
        match = (n.get("key") in linked) or same_path or bool(op_tokens & name_tokens)
        if not match:
            continue
        boundary_tenant = _boundary_value(np.get("observedBoundaryFields"), _TENANT_KEYS)
        boundary_owner = _boundary_value(np.get("observedBoundaryFields"), _OWNER_KEYS)
        node_tenant = str(np.get("tenant") or np.get("org") or boundary_tenant or "")
        node_owner = str(np.get("owner") or boundary_owner or "")
        node_state = _state_map(np.get("state")) or _state_map(np.get("observedState"))
        samples: list[dict[str, Any]] = []
        for s in np.get("samples") or []:
            if not isinstance(s, dict):
                continue
            sid = s.get("id")
            if sid is None or str(sid) == "":
                continue
            samples.append({
                "sampleId": str(sid),
                "tenant": str(s.get("tenant") or node_tenant or ""),
                "owner": str(s.get("owner") or node_owner or ""),
                "state": _state_map(s.get("state")) or node_state,
                "identity": str(s.get("identity") or ""),
                "interactionId": s.get("lastInteractionId"),
                "source": "observed-sample",
                "resourcePath": str(s.get("observedPath") or npath or norm_path),
                "resource": str(np.get("resource") or n.get("name") or ""),
            })
        if not samples:
            sample_ids = np.get("sampleIds") if isinstance(np.get("sampleIds"), dict) else {}
            sid = ""
            for k, v in sample_ids.items():
                if v is not None and str(v) != "" and (str(k).lower() in ("id", "uuid") or not sid):
                    sid = str(v)
                    if str(k).lower() in ("id", "uuid"):
                        break
            if not sid and np.get("id") is not None:
                sid = str(np.get("id"))
            if sid:
                samples.append({
                    "sampleId": sid, "tenant": node_tenant, "owner": node_owner, "state": node_state,
                    "identity": "", "interactionId": np.get("lastInteractionId"),
                    "source": n.get("source") or "graph",
                    "resourcePath": npath or norm_path,
                    "resource": str(np.get("resource") or n.get("name") or ""),
                })
        for s in samples:
            # Prefer more complete records if duplicate sample ids exist.
            prev = next((x for x in out if x["sampleId"] == s["sampleId"]
                         and x["resourcePath"] == s["resourcePath"]), None)
            if prev is None:
                out.append(s)
            else:
                for key in ("tenant", "owner", "identity", "interactionId", "resource", "state"):
                    if not prev.get(key) and s.get(key):
                        prev[key] = s.get(key)
    # dedupe by sampleId + resourcePath + boundary fields
    unique: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for s in out:
        key = (str(s.get("sampleId")), str(s.get("resourcePath")), str(s.get("tenant")), str(s.get("owner")))
        if key in seen:
            continue
        seen.add(key)
        unique.append(s)
    return unique


def _state_conditions(conditions: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    states = []
    missing: list[str] = []
    for c in conditions:
        if c.get("kind") != "state" and c.get("dimension") not in ("state", "approval"):
            continue
        if c.get("source") not in EVIDENCED_SOURCES:
            missing.append(f"state condition '{c.get('field')}' lacks evidenced provenance")
            continue
        if c.get("operator") not in ("eq", "in"):
            missing.append(f"state condition operator '{c.get('operator')}' is not executable")
            continue
        if c.get("value") is None:
            missing.append(f"state condition '{c.get('field')}' has no concrete required value")
            continue
        states.append(c)
    return states, missing


def _input_conditions(conditions: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    out = []
    missing: list[str] = []
    seen_fields: dict[tuple[str, str], Any] = {}
    for c in conditions:
        if c.get("kind") != "input":
            continue
        if c.get("source") not in EVIDENCED_SOURCES:
            missing.append(f"input condition '{c.get('field')}' lacks evidenced provenance")
            continue
        loc = str(c.get("in") or c.get("dimension") or "").lower()
        if loc not in ("query", "body", "header", "cookie"):
            missing.append(f"input condition '{c.get('field')}' location '{loc or '?'}' is not executable")
            continue
        if c.get("operator") not in ("eq", "in") or c.get("value") is None:
            missing.append(f"input condition '{c.get('field')}' requires an evidenced concrete eq/in value")
            continue
        val = c.get("value")
        if c.get("operator") == "in":
            if not isinstance(val, list) or not val:
                missing.append(f"input condition '{c.get('field')}' has an empty allowed value list")
                continue
            val = val[0]
        key = (loc, str(c.get("field") or ""))
        if key in seen_fields and str(seen_fields[key]) != str(val):
            missing.append(f"conflicting input conditions for {loc}:{c.get('field')}")
            continue
        seen_fields[key] = val
        out.append(c)
    return out, missing


def _role_conditions(conditions: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    roles: list[str] = []
    missing: list[str] = []
    for c in conditions:
        if c.get("kind") != "identity" or c.get("dimension") != "role":
            continue
        op = c.get("operator")
        if op in ("eq", "in"):
            if c.get("source") not in EVIDENCED_SOURCES:
                missing.append("role condition lacks evidenced provenance")
                continue
            raw = c.get("value")
            vals = raw if isinstance(raw, list) else [raw]
            for v in vals:
                rv = _role(v)
                if rv and rv not in roles:
                    roles.append(rv)
        # negated/neq role checks are denial-branch comparisons, not reachability evidence.
    return roles, missing


def _boundary_condition(conditions: list[dict[str, Any]]) -> bool:
    for c in conditions:
        if c.get("kind") == "relation" and c.get("dimension") in ("tenant", "owner") and c.get("operator") == "boundary_differs":
            if c.get("source") in EVIDENCED_SOURCES:
                return True
    return False


def select_conditions(raw_conditions: Any) -> dict[str, Any]:
    """Validate/normalize conditions and separate executable evidence from missing pieces."""
    norm = condmod.merge_conditions([], raw_conditions or [])
    state, missing_state = _state_conditions(norm)
    inputs, missing_input = _input_conditions(norm)
    roles, missing_role = _role_conditions(norm)
    boundary = _boundary_condition(norm)
    active = state + inputs + [c for c in norm if c.get("kind") == "identity" and c.get("dimension") == "role"
                               and c.get("operator") in ("eq", "in") and c.get("source") in EVIDENCED_SOURCES]
    if boundary:
        active.extend([c for c in norm if c.get("kind") == "relation" and c.get("dimension") in ("tenant", "owner")
                       and c.get("operator") == "boundary_differs"])
    seen: set[str] = set()
    active_unique = []
    for c in active:
        fp = condmod.condition_fingerprint(c)
        if fp not in seen:
            seen.add(fp)
            active_unique.append(c)
    missing = missing_state + missing_input + missing_role
    return {"all": norm, "active": active_unique, "state": state, "input": inputs,
            "roles": roles, "boundaryExplicit": boundary, "missing": missing}


def _state_ok(sample: dict[str, Any] | None, states: list[dict[str, Any]],
              setup_present: bool) -> tuple[bool, dict[str, Any]]:
    if not states:
        return True, {}
    if setup_present:
        return True, {}
    sm = _state_map((sample or {}).get("state"))
    if not sm:
        return False, {}
    matched: dict[str, Any] = {}
    for c in states:
        field = str(c.get("field") or "")
        leaf = field.rsplit(".", 1)[-1]
        val = sm.get(field)
        if val is None:
            for k, v in sm.items():
                if str(k).lower() == leaf.lower() or str(k).lower() == field.lower():
                    val = v; break
        if val is None:
            return False, {}
        allowed = c.get("value") if c.get("operator") == "in" else [c.get("value")]
        if str(val) not in {str(x) for x in (allowed or [])}:
            return False, {}
        matched[field] = val
    return True, matched


def _violations_for(profile: dict[str, Any], sample: dict[str, Any] | None,
                    policy: dict[str, Any], role_constraint: list[str]) -> list[dict[str, Any]]:
    role = _role(profile.get("role"))
    if role_constraint and role not in role_constraint:
        return []
    violations: list[dict[str, Any]] = []
    allowed = policy.get("allowedRoles") or []
    if allowed and role not in allowed:
        violations.append({"type": "role", "detail": f"role '{role}' not in documented/source allowed roles {allowed}",
                           "source": policy.get("allowedRolesSource") or "inferred"})
    if sample:
        bkind = policy.get("boundaryKind") or ""
        ptenant = str(profile.get("tenant") or "")
        pname = str(profile.get("name") or "")
        if bkind == "tenant":
            otenant = str(sample.get("tenant") or "")
            if ptenant and otenant and ptenant != otenant:
                violations.append({"type": "tenant", "detail": f"caller tenant '{ptenant}' != object tenant '{otenant}'",
                                   "source": policy.get("boundarySource") or "documented"})
        elif bkind == "owner":
            oowner = str(sample.get("owner") or "")
            if pname and oowner and pname.lower() != oowner.lower():
                violations.append({"type": "owner", "detail": f"caller '{pname}' != object owner '{oowner}'",
                                   "source": policy.get("boundarySource") or "documented"})
    return violations


def _setup_operations(op_props: dict[str, Any], wf: dict[str, Any], wf_op: dict[str, Any]) -> list[dict[str, Any]]:
    for src in (wf_op.get("setupOperations"), op_props.get("setupOperations"), wf.get("setupOperations")):
        if isinstance(src, list) and src:
            return [x for x in src if isinstance(x, dict)]
    return []


def _cleanup_operations(op_props: dict[str, Any], wf: dict[str, Any], wf_op: dict[str, Any]) -> list[dict[str, Any]]:
    for src in (wf_op.get("cleanupOperations"), op_props.get("cleanupOperations"), wf.get("cleanupOperations")):
        if isinstance(src, list) and src:
            return [x for x in src if isinstance(x, dict)]
    return []


def _resolve_object_path(path: str, sample_id: str) -> str:
    path = str(path or "/")
    if "{" not in path:
        return path
    if not sample_id:
        return ""
    return re.sub(r"\{[^}/]+\}", sample_id, path)


def _state_probe_for(graph: dict[str, Any], op: dict[str, Any], wf: dict[str, Any], wf_op: dict[str, Any],
                     states: list[dict[str, Any]]) -> dict[str, Any] | None:
    for src in (wf.get("stateProbe"), wf_op.get("stateProbe"), (op.get("properties") or {}).get("stateProbe")):
        if isinstance(src, dict) and src.get("method") and src.get("path"):
            return dict(src)
    if not states:
        return None
    op_path = str((op.get("properties") or {}).get("path") or "")
    base = op_path.rsplit("/", 1)[0] if "/" in op_path else op_path
    if not base:
        return None
    for n in graph.get("nodes") or []:
        if n.get("kind") != "operation":
            continue
        p = n.get("properties") or {}
        if str(p.get("method") or "").upper() == "GET" and str(p.get("path") or "") == base:
            return {"method": "GET", "path": base}
    return None


def _identity_map(profiles: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {str(p.get("name")): p for p in profiles if isinstance(p, dict) and p.get("name")}


def _probe_profile(profiles: list[dict[str, Any]], sample: dict[str, Any] | None,
                   chosen: dict[str, Any]) -> dict[str, Any]:
    if sample:
        owner = str(sample.get("owner") or "").lower()
        if owner:
            for p in profiles:
                if str(p.get("name") or "").lower() == owner:
                    return p
        tenant = str(sample.get("tenant") or "")
        if tenant:
            for p in profiles:
                if str(p.get("tenant") or "") == tenant:
                    return p
    return chosen


def _scalar_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _set_nested(obj: dict[str, Any], field: str, value: Any) -> None:
    if "." not in field:
        obj[field] = value
        return
    cur = obj
    parts = field.split(".")
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1]] = value


def _apply_inputs(path: str, body: dict[str, Any] | None, headers: dict[str, Any] | None,
                  input_conds: list[dict[str, Any]]) -> tuple[str, dict[str, Any] | None, dict[str, Any], list[dict[str, Any]]]:
    query: dict[str, str] = {}
    out_body = dict(body) if isinstance(body, dict) else body
    out_headers = dict(headers or {})
    applied: list[dict[str, Any]] = []
    for c in sorted(input_conds, key=lambda x: (str(x.get("dimension") or ""), str(x.get("field") or ""))):
        dim = str(c.get("in") or c.get("dimension") or "").lower()
        field = str(c.get("field") or "")
        val = c.get("value")
        if c.get("operator") == "in" and isinstance(val, list):
            val = val[0]
        if dim == "query":
            query[field] = _scalar_text(val)
        elif dim == "body":
            if out_body is None:
                out_body = {}
            if isinstance(out_body, dict):
                _set_nested(out_body, field, val)
        elif dim == "header":
            out_headers[field] = _scalar_text(val)
        elif dim == "cookie":
            existing = str(out_headers.get("Cookie") or "")
            piece = f"{field}={_scalar_text(val)}"
            out_headers["Cookie"] = f"{existing}; {piece}" if existing else piece
        else:
            continue
        applied.append({"dimension": dim, "field": field, "value": val,
                        "source": c.get("source"), "evidence": c.get("evidence")})
    if query:
        sep = "&" if "?" in path else "?"
        path = path + sep + urlencode(sorted(query.items()))
    return path, out_body, out_headers, applied


def _build_variant(graph: dict[str, Any], op: dict[str, Any], wf: dict[str, Any], wf_op: dict[str, Any],
                   profile: dict[str, Any], sample: dict[str, Any] | None, *,
                   input_conds: list[dict[str, Any]], state_conds: list[dict[str, Any]],
                   state_probe: dict[str, Any] | None, setup_ops: list[dict[str, Any]],
                   cleanup_ops: list[dict[str, Any]], profiles: list[dict[str, Any]],
                   policy: dict[str, Any]) -> tuple[list[dict[str, Any]] | None, list[dict[str, Any]] | None, list[dict[str, Any]], str]:
    props = op.get("properties") or {}
    method = str(props.get("method") or "GET").upper()
    sample_id = str((sample or {}).get("sampleId") or "")
    base_path = str(props.get("path") or "")
    if "{" in base_path and not sample_id:
        return None, None, [], "missing object sample identifier for object path"
    path = _resolve_object_path(base_path, sample_id)
    if not path.startswith("/") or "://" in path:
        return None, None, [], "resolved operation path is not a safe relative path"
    path, body, headers, applied = _apply_inputs(path, None, {}, input_conds)

    def build_aux(items: list[dict[str, Any]], prefix: str) -> tuple[list[dict[str, Any]], str]:
        out_steps: list[dict[str, Any]] = []
        for idx, item in enumerate(items[:6]):
            m = str(item.get("method") or "POST").upper()
            pth = _resolve_object_path(str(item.get("path") or base_path), sample_id)
            if not pth.startswith("/") or "://" in pth:
                return [], f"{prefix} operation path is not a safe relative path"
            ident = str(item.get("identity") or "")
            if not ident:
                allowed = [_role(r) for r in (item.get("allowedRoles") or [])]
                match = next((p for p in profiles if not allowed or _role(p.get("role")) in allowed), None)
                if match is None:
                    return [], f"no identity profile available for {prefix} operation"
                ident = str(match.get("name") or "")
            if ident not in _identity_map(profiles):
                return [], f"{prefix} operation references unknown identity '{ident}'"
            ipath = pth
            ibody = item.get("body") if isinstance(item.get("body"), dict) else None
            iheaders = item.get("headers") if isinstance(item.get("headers"), dict) else {}
            iquery = item.get("query") if isinstance(item.get("query"), dict) else {}
            if iquery:
                ipath = ipath + ("&" if "?" in ipath else "?") + urlencode(sorted((str(k), _scalar_text(v)) for k, v in iquery.items()))
            st: dict[str, Any] = {"name": f"{prefix}-{idx + 1}", "identity": ident, "method": m, "path": ipath}
            if iheaders:
                st["headers"] = {str(k): str(v) for k, v in iheaders.items()}
            if ibody is not None:
                st["body"] = ibody
            out_steps.append(st)
        return out_steps, ""

    setup_steps, err = build_aux(setup_ops, "setup")
    if err:
        return None, None, [], err
    cleanup_steps, err = build_aux(cleanup_ops, "cleanup")
    if err:
        return None, None, [], err

    steps: list[dict[str, Any]] = []
    steps.extend(setup_steps)
    probe_profile = _probe_profile(profiles, sample, profile)
    if state_probe:
        sp = _resolve_object_path(str(state_probe.get("path") or ""), sample_id)
        if not sp.startswith("/") or "://" in sp:
            return None, None, [], "state probe path is not a safe relative path"
        steps.append({"name": "precondition", "identity": str(probe_profile.get("name") or ""),
                      "method": str(state_probe.get("method") or "GET").upper(), "path": sp})
    expect_status = props.get("expectedSecureStatusIn")
    if not isinstance(expect_status, list) or not expect_status:
        expect_status = wf_op.get("expectedSecureStatusIn")
    if not isinstance(expect_status, list) or not expect_status:
        expect_status = [401, 403, 409] if method in ("POST", "PUT", "PATCH", "DELETE") else [401, 403, 404]
    action: dict[str, Any] = {"name": "action", "identity": str(profile.get("name") or ""),
                              "method": method, "path": path,
                              "expect_secure": {"status_in": [int(x) for x in expect_status]}}
    if headers:
        action["headers"] = headers
    if body is not None:
        action["body"] = body
    steps.append(action)
    if state_probe:
        sp = _resolve_object_path(str(state_probe.get("path") or ""), sample_id)
        steps.append({"name": "postcondition", "identity": str(probe_profile.get("name") or ""),
                      "method": str(state_probe.get("method") or "GET").upper(), "path": sp})
    return steps, cleanup_steps, applied, ""


def _attach_replay_variants(primary: list[dict[str, Any]], alternate: list[dict[str, Any]] | None) -> None:
    if not alternate:
        return
    alt_by_name = {str(s.get("name")): s for s in alternate}
    for step in primary:
        alt = alt_by_name.get(str(step.get("name")))
        if alt is None:
            continue
        override: dict[str, Any] = {}
        for key in ("identity", "method", "path", "headers", "body"):
            if alt.get(key) != step.get(key) and alt.get(key) is not None:
                override[key] = alt[key]
        if override:
            step["replay"] = override


def _boundary_condition_dict(policy: dict[str, Any]) -> dict[str, Any] | None:
    kind = str(policy.get("boundaryKind") or "")
    if not kind:
        return None
    source = str(policy.get("boundarySource") or "documented")
    if source not in EVIDENCED_SOURCES:
        return None
    field = str(policy.get("tenantField") or policy.get("ownerField") or kind)
    ev = dict(policy.get("policyEvidence") or {})
    ev.update({"boundaryKind": kind, "field": field})
    return condmod.normalize_condition({
        "kind": "relation", "dimension": kind, "field": field, "operator": "boundary_differs",
        "value": True, "source": source,
        "confidence": "documented" if source == "documented" else "source" if source == "source" else "observed",
        "evidence": ev,
    })


def build_condition_plan(db: Any, inv: dict[str, Any], op: dict[str, Any], graph: dict[str, Any],
                         profiles: list[dict[str, Any]], wf: dict[str, Any],
                         wf_op: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None, str]:
    """Return (plan, status, reason). `(None, None, '')` means no evidenced conditions to apply."""
    props = op.get("properties") or {}
    raw_conditions = list(props.get("conditions") or []) + list(wf_op.get("conditions") or [])
    if not raw_conditions and not props.get("conditions"):
        return None, None, ""
    selected = select_conditions(raw_conditions)
    if not selected["active"] and not selected["missing"]:
        return None, None, ""
    if selected["missing"]:
        return None, "awaiting_context", "; ".join(selected["missing"])
    if not profiles:
        return None, "awaiting_context", "multi-condition plan requires an identity profile"
    policy = _extract_policy(graph, op, wf, wf_op)
    states = selected["state"]
    inputs = selected["input"]
    role_constraint = selected["roles"]
    setup_ops = _setup_operations(props, wf, wf_op)
    cleanup_ops = _cleanup_operations(props, wf, wf_op)
    setup_present = bool(setup_ops)
    state_probe = _state_probe_for(graph, op, wf, wf_op, states)
    if states and state_probe is None and not setup_present:
        return None, "awaiting_context", (
            f"state condition(s) {[c.get('field') for c in states]} require a state probe operation or setup operations")
    boundary_required = bool(policy.get("boundaryKind")) or selected["boundaryExplicit"]
    if selected["boundaryExplicit"] and not policy.get("boundaryKind"):
        policy["boundaryKind"] = "tenant"
        policy["boundarySource"] = "documented"
    samples = _object_contexts(graph, op, policy) if "{" in str(props.get("path") or "") else [None]
    if "{" in str(props.get("path") or "") and not samples:
        return None, "awaiting_context", "multi-condition plan requires observed object identifier/boundary context"
    eligible_profiles = [p for p in profiles if not role_constraint or _role(p.get("role")) in role_constraint]
    if not eligible_profiles:
        return None, "awaiting_context", f"no identity profile satisfies evidenced role condition(s) {role_constraint}"
    candidates: list[tuple[tuple[Any, ...], dict[str, Any], dict[str, Any] | None, list[dict[str, Any]], dict[str, Any]]] = []
    for prof in eligible_profiles:
        for sample in samples:
            if sample is not None:
                ok_state, matched_state = _state_ok(sample, states, setup_present)
                if not ok_state:
                    continue
            else:
                matched_state = {}
            violations = _violations_for(prof, sample, policy, role_constraint)
            if not violations:
                continue
            vtypes = {v["type"] for v in violations}
            # Prefer a clean boundary violation using an otherwise authorized role; then role/boundary candidates.
            role_ok = not policy.get("allowedRoles") or _role(prof.get("role")) in (policy.get("allowedRoles") or [])
            if "tenant" in vtypes or "owner" in vtypes:
                tier = 3 if role_ok else 2
            else:
                tier = 1
            score = (tier, len(selected["active"]), len(matched_state), len(inputs),
                     str(prof.get("name") or ""), str((sample or {}).get("sampleId") or ""))
            # Sort descending on numeric quality fields then deterministic names; use negated printable key.
            rank = (tier, len(selected["active"]), len(matched_state), len(inputs))
            candidates.append((rank, prof, sample, violations, matched_state))
    if not candidates:
        if selected["active"]:
            return None, "awaiting_context", (
                "evidenced conditions are insufficient to construct an unauthorized context "
                "(no documented role/tenant/owner contradiction or matching object state)")
        return None, None, ""
    # Deterministic best candidate: highest quality, then stable name/id ordering.
    candidates.sort(key=lambda x: (-x[0][0], -x[0][1], -x[0][2], -x[0][3], str(x[1].get("name")), str((x[2] or {}).get("sampleId"))))
    _, profile, sample, violations, matched_state = candidates[0]
    vtypes = {v["type"] for v in violations}
    boundary_violation = "tenant" if "tenant" in vtypes else "owner" if "owner" in vtypes else ""
    primary_steps, cleanup_steps, applied, err = _build_variant(
        graph, op, wf, wf_op, profile, sample, input_conds=inputs, state_conds=states,
        state_probe=state_probe, setup_ops=setup_ops, cleanup_ops=cleanup_ops, profiles=profiles, policy=policy)
    if primary_steps is None:
        return None, "awaiting_context", err or "unable to resolve multi-condition plan"

    # Replay-safe fresh object variant with equivalent state/boundary semantics.
    replay_policy = "same-object"
    if sample is not None:
        alt_sample = None
        for cand in samples:
            if cand is None or str(cand.get("sampleId")) == str(sample.get("sampleId")):
                continue
            ok_state, _ = _state_ok(cand, states, setup_present)
            if not ok_state:
                continue
            alt_v = _violations_for(profile, cand, policy, role_constraint)
            alt_types = {v["type"] for v in alt_v}
            if boundary_violation and boundary_violation not in alt_types:
                continue
            if not alt_types:
                continue
            alt_sample = cand
            break
        if alt_sample is not None:
            alt_steps, alt_cleanup, _, alt_err = _build_variant(
                graph, op, wf, wf_op, profile, alt_sample, input_conds=inputs, state_conds=states,
                state_probe=state_probe, setup_ops=setup_ops, cleanup_ops=cleanup_ops, profiles=profiles, policy=policy)
            if alt_steps is not None:
                _attach_replay_variants(primary_steps, alt_steps)
                if cleanup_steps and alt_cleanup:
                    _attach_replay_variants(cleanup_steps, alt_cleanup)
                replay_policy = "fresh-object"

    # Impact model: strict evidence required; never confirm from HTTP 200 alone.
    method = str(props.get("method") or "GET").upper()
    state_field = ""
    if states:
        state_field = str(states[0].get("field") or "")
    if not state_field:
        state_field = str((state_probe or {}).get("stateField") or props.get("stateField") or "")
    from_state = ""
    to_state = str(wf_op.get("toState") or props.get("toState") or "")
    if states:
        from_state = str(matched_state.get(str(states[0].get("field")), states[0].get("value")))
    if not from_state:
        from_state = str(wf_op.get("fromState") or props.get("fromState") or "")
    if state_probe and (states or from_state or to_state):
        impact: dict[str, Any] = {
            "type": "invalid_workflow_transition", "preconditionStep": "precondition",
            "postconditionStep": "postcondition", "stateField": state_field,
            "fromState": from_state, "toState": to_state, "strict": True,
        }
    elif boundary_violation:
        ptenant = str(profile.get("tenant") or "")
        pname = str(profile.get("name") or "")
        if boundary_violation == "tenant":
            impact = {"type": "tenant_boundary_violation", "callerTenant": ptenant,
                      "fields": list(TENANT_FIELDS), "strict": True}
        else:
            impact = {"type": "ownership_boundary_violation", "callerOwner": pname,
                      "fields": list(OWNER_FIELDS), "strict": True}
    else:
        ptenant = str(profile.get("tenant") or "")
        impact = {"type": "unauthorized_access", "require2xx": True, "strict": True}
        if ptenant:
            impact.update({"callerTenant": ptenant, "fields": list(TENANT_FIELDS)})

    model_conditions = list(selected["all"])
    bcond = _boundary_condition_dict(policy)
    if bcond and boundary_required and not any(
            c.get("kind") == "relation" and c.get("dimension") in ("tenant", "owner")
            and c.get("operator") == "boundary_differs" for c in model_conditions):
        model_conditions.append(bcond)
    sig = condmod.condition_signature(model_conditions)
    condition_model = {
        "conditions": model_conditions,
        "activeConditions": selected["active"],
        "satisfiedBy": {
            "identity": {"name": profile.get("name"), "role": profile.get("role"), "tenant": profile.get("tenant")},
            "object": ({"sampleId": sample.get("sampleId"), "tenant": sample.get("tenant"),
                        "owner": sample.get("owner"), "state": sample.get("state"),
                        "resourcePath": sample.get("resourcePath")} if sample else None),
            "appliedInputs": applied,
            "stateMatched": matched_state,
            "violations": violations,
            "boundaryPolicy": {"kind": policy.get("boundaryKind"), "source": policy.get("boundarySource"),
                               "allowedRoles": policy.get("allowedRoles"),
                               "sourceGuards": policy.get("sourceGuards")},
        },
        "signature": sig,
        "missing": [],
    }
    plan: dict[str, Any] = {
        "kind": "http_sequence", "replay": True, "timeoutSeconds": 10,
        "maxSteps": 20, "steps": primary_steps,
        "impact": impact, "conditionModel": condition_model,
        "conditionSignature": sig,
        "dedupeKey": f"{method} {props.get('path')}|{sig}",
        "replayPolicy": replay_policy,
        "multiCondition": True,
    }
    if cleanup_steps:
        plan["cleanup"] = cleanup_steps
    return plan, "ready_to_execute", (
        f"multi-condition plan ({len(condition_model['conditions'])} conditions, "
        f"violations={sorted(vtypes)}, replay={replay_policy})")
