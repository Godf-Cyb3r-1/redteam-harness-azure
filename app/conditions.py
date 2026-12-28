"""Structured M8 condition/input model with provenance and graph persistence.

Conditions describe evidenced input, state, identity, or boundary facts that a
multi-condition investigation may rely on. They are planning/explanation metadata
only: they never confirm findings and the executor/verifier remains authority.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

INPUT_DIMENSIONS = ("query", "body", "header", "path", "cookie")
CONDITION_DIMENSIONS = {
    "query", "body", "header", "path", "cookie",
    "role", "tenant", "owner", "identity",
    "state", "approval",
    "interface",
}
CONDITION_KINDS = {"input", "state", "identity", "relation"}
OPERATORS = {
    "eq", "neq", "in", "not_in", "exists", "not_exists",
    "gt", "gte", "lt", "lte", "contains", "boundary_differs",
}
SOURCES = {"documented", "openapi", "source", "observed", "inferred"}
CONFIDENCES = {"documented", "observed", "source", "inferred"}
_STATE_FIELD_ALIASES = {"status", "state", "stage", "phase", "workflowstate", "lifecycle", "approvalstatus", "approval_status"}
_ROLE_FIELDS = {"role", "roles", "role_name", "rolename"}
_TENANT_FIELDS = {
    "tenant", "tenantid", "tenant_id", "org", "orgid", "org_id",
    "organization", "organizationid", "organization_id", "workspace", "workspaceid",
    "workspace_id", "clinic", "clinicid", "clinic_id", "company", "companyid", "company_id",
}
_OWNER_FIELDS = {
    "owner", "ownerid", "owner_id", "user", "userid", "user_id",
    "createdby", "created_by", "account", "account_id", "accountid",
}
SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|authorization|cookie|session|otp|mfa|"
    r"credit[_-]?card|card[_-]?number|cvv|cvc|ssn|private[_-]?key|access[_-]?key)",
    re.I,
)
_FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,119}$")


def _clean_text(value: Any, limit: int = 300) -> str:
    return " ".join(str(value if value is not None else "").split())[:limit]


def is_sensitive_field(field: str) -> bool:
    return bool(SENSITIVE_KEY_RE.search(str(field or "")))


def _safe_scalar(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:200]
    return None


def _safe_value(field: str, value: Any) -> tuple[bool, Any]:
    """Return (allowed, safe_value). Sensitive fields never carry literal values."""
    if is_sensitive_field(field):
        return False, None
    if isinstance(value, (list, tuple)):
        vals = []
        for item in value[:20]:
            scalar = _safe_scalar(item)
            if scalar is not None:
                vals.append(scalar)
        return True, vals
    scalar = _safe_scalar(value)
    return (scalar is not None), scalar


def _safe_enum(field: str, enum: Any) -> list[Any]:
    if is_sensitive_field(field) or not isinstance(enum, (list, tuple)):
        return []
    out = []
    for item in enum[:20]:
        if item is None or isinstance(item, (bool, int, float, str)):
            out.append(item[:200] if isinstance(item, str) else item)
    return out


def _normalize_evidence(evidence: Any, source: str, confidence: str) -> dict[str, Any]:
    ev: dict[str, Any] = {}
    items: list[dict[str, Any]] = []
    if isinstance(evidence, list):
        items = [dict(x) for x in evidence if isinstance(x, dict)]
        ev = {"items": items[:20]}
    elif isinstance(evidence, dict):
        ev = dict(evidence)
    # Keep evidence bounded and serializable; drop any accidental secret values.
    clean: dict[str, Any] = {}
    for key, val in list(ev.items())[:20]:
        if key in ("items",) and isinstance(val, list):
            clean[key] = [{k: _clean_text(v, 200) if isinstance(v, str) else v
                           for k, v in (item or {}).items() if k in (
                               "file", "line", "function", "route", "method", "snippet",
                               "interactionId", "sequenceId", "source", "policyKey", "field")}
                          for item in val[:20]]
        elif isinstance(val, (dict, list)):
            try:
                clean[key] = json.loads(json.dumps(val, default=str)) if not is_sensitive_field(key) else None
            except Exception:
                clean[key] = None
        else:
            clean[key] = _safe_scalar(val) if not is_sensitive_field(key) else _clean_text(val, 40)
    clean.setdefault("source", source)
    clean.setdefault("confidence", confidence)
    return clean


def normalize_input(raw: Any, *, default_source: str = "openapi",
                    default_confidence: str = "observed") -> dict[str, Any] | None:
    """Normalize one input/parameter definition with provenance."""
    if isinstance(raw, str):
        raw = {"field": raw, "in": default_source if default_source in INPUT_DIMENSIONS else "query"}
    if not isinstance(raw, dict):
        return None
    field = str(raw.get("field") or raw.get("name") or "").strip()
    if not field or not _FIELD_RE.match(field) or is_sensitive_field(field):
        return None
    location = str(raw.get("dimension") or raw.get("in") or "").strip().lower()
    if location == "formdata":
        location = "body"
    if location not in INPUT_DIMENSIONS:
        return None
    source = str(raw.get("source") or default_source or "openapi").lower()
    if source not in SOURCES:
        source = "inferred"
    confidence = str(raw.get("confidence") or default_confidence or "observed").lower()
    if confidence not in CONFIDENCES:
        confidence = "inferred"
    norm: dict[str, Any] = {
        "kind": "input",
        "dimension": location,
        "in": location,
        "field": field,
        "required": bool(raw.get("required")),
        "source": source,
        "confidence": confidence,
        "evidence": _normalize_evidence(raw.get("evidence"), source, confidence),
    }
    if raw.get("type"):
        norm["type"] = _clean_text(raw.get("type"), 80)
    enum = _safe_enum(field, raw.get("enum"))
    if enum:
        norm["enum"] = enum
    for key in ("default", "example", "value"):
        if key in raw and raw.get(key) is not None:
            allowed, val = _safe_value(field, raw.get(key))
            if allowed:
                norm["observedValue" if key == "value" else key] = val
    # observedValues is a bounded list for runtime/browser observation.
    if isinstance(raw.get("observedValues"), list):
        vals = []
        for item in raw["observedValues"][:10]:
            allowed, val = _safe_value(field, item)
            if allowed and val not in vals:
                vals.append(val)
        if vals:
            norm["observedValues"] = vals
    if raw.get("description"):
        norm["description"] = _clean_text(raw.get("description"), 200)
    return norm


def _infer_kind(dimension: str, explicit: str = "") -> str:
    kind = str(explicit or "").strip().lower()
    if kind in CONDITION_KINDS:
        return kind
    if dimension in INPUT_DIMENSIONS:
        return "input"
    if dimension in ("state", "approval"):
        return "state"
    if dimension == "role":
        return "identity"
    if dimension in ("tenant", "owner", "interface"):
        return "relation"
    return "input"


def normalize_condition(raw: Any, *, default_source: str = "inferred",
                        default_confidence: str = "inferred") -> dict[str, Any] | None:
    """Normalize one structured condition. Returns None when invalid/unsafe."""
    if not isinstance(raw, dict):
        return None
    dimension = str(raw.get("dimension") or "").strip().lower()
    location = str(raw.get("in") or "").strip().lower()
    if dimension in ("", "query", "body", "header", "path", "cookie") and not dimension and location:
        dimension = location
    if not dimension and location in INPUT_DIMENSIONS:
        dimension = location
    if dimension not in CONDITION_DIMENSIONS:
        return None
    kind = _infer_kind(dimension, str(raw.get("kind") or ""))
    field = str(raw.get("field") or raw.get("name") or "").strip()
    if not field:
        field = dimension
    if not _FIELD_RE.match(field) or is_sensitive_field(field):
        return None
    operator = str(raw.get("operator") or raw.get("op") or "eq").strip().lower()
    operator = {"==": "eq", "=": "eq", "!=": "neq", "===": "eq", "!==": "neq",
                "equals": "eq", "not_equals": "neq"}.get(operator, operator)
    if operator not in OPERATORS:
        return None
    source = str(raw.get("source") or default_source or "inferred").lower()
    if source not in SOURCES:
        source = "inferred"
    confidence = str(raw.get("confidence") or default_confidence or "inferred").lower()
    if confidence not in CONFIDENCES:
        confidence = "inferred"
    value = raw.get("value")
    if operator not in ("exists", "not_exists", "boundary_differs"):
        if value is None:
            # A condition without a concrete expected value is not executable evidence.
            return None
        if operator in ("in", "not_in") and not isinstance(value, (list, tuple, set)):
            value = [value]
        if isinstance(value, (set, tuple)):
            value = list(value)
        allowed, safe = _safe_value(field, value)
        if not allowed or safe in (None, "", []):
            return None
        value = safe
    elif operator == "boundary_differs":
        value = bool(value) if value is not None else True
    else:
        value = None
    if kind == "input" and dimension in INPUT_DIMENSIONS:
        location = dimension
    elif kind == "input" and location in INPUT_DIMENSIONS:
        dimension = location
    norm: dict[str, Any] = {
        "kind": kind,
        "dimension": dimension,
        "field": field,
        "operator": operator,
        "source": source,
        "confidence": confidence,
        "required": bool(raw.get("required", True)),
        "evidence": _normalize_evidence(raw.get("evidence"), source, confidence),
    }
    if value is not None:
        norm["value"] = value
    if location in INPUT_DIMENSIONS:
        norm["in"] = location
    elif kind == "input" and dimension in INPUT_DIMENSIONS:
        norm["in"] = dimension
    if raw.get("description"):
        norm["description"] = _clean_text(raw.get("description"), 200)
    return norm


def merge_inputs(existing: Any, new: Any, *, limit: int = 100) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for source in (existing if isinstance(existing, list) else [], new if isinstance(new, list) else []):
        for item in source:
            norm = normalize_input(item, default_source=(item.get("source") if isinstance(item, dict) else "inferred"),
                                   default_confidence=(item.get("confidence") if isinstance(item, dict) else "inferred"))
            if norm is None:
                continue
            fp = input_fingerprint(norm)
            if fp in seen:
                continue
            seen.add(fp)
            out.append(norm)
            if len(out) >= limit:
                return out
    return out


def merge_conditions(existing: Any, new: Any, *, limit: int = 80) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for source in (existing if isinstance(existing, list) else [], new if isinstance(new, list) else []):
        for item in source:
            norm = normalize_condition(item)
            if norm is None:
                continue
            fp = condition_fingerprint(norm)
            if fp in seen:
                continue
            seen.add(fp)
            out.append(norm)
            if len(out) >= limit:
                return out
    return out


def input_fingerprint(item: dict[str, Any]) -> str:
    payload = {k: item.get(k) for k in ("dimension", "in", "field", "type", "enum", "source")}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()[:16]


def condition_fingerprint(item: dict[str, Any]) -> str:
    payload = {k: item.get(k) for k in ("kind", "dimension", "in", "field", "operator", "value")}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()[:16]


def condition_signature(conditions: Any) -> str:
    """Logical condition signature used for dedupe/prioritization.

    Evidence/provenance strings are deliberately excluded so repeated observations
    with the same logical requirement collapse to one branch signature.
    """
    items = []
    for raw in conditions if isinstance(conditions, list) else []:
        item = normalize_condition(raw)
        if item is None:
            continue
        items.append({k: item.get(k) for k in ("kind", "dimension", "in", "field", "operator", "value")})
    if not items:
        return ""
    items.sort(key=lambda x: json.dumps(x, sort_keys=True, default=str))
    return hashlib.sha256(json.dumps(items, sort_keys=True, default=str).encode()).hexdigest()[:20]


def describe_condition(item: dict[str, Any]) -> str:
    kind = item.get("kind") or "condition"
    dim = item.get("dimension") or ""
    field = item.get("field") or ""
    op = item.get("operator") or "eq"
    val = item.get("value")
    if op in ("exists", "not_exists", "boundary_differs"):
        expr = f"{field} {op}"
    else:
        expr = f"{field} {op} {val!r}"
    return f"{kind}:{dim}:{expr} [{item.get('source', 'inferred')}]"


def _cond_key(item: dict[str, Any]) -> str:
    fp = condition_fingerprint(item)
    return f"condition:{fp}"


def _input_key(item: dict[str, Any]) -> str:
    fp = input_fingerprint(item)
    return f"input:{fp}"


def persist_input(db: Any, target_id: str, item: dict[str, Any] | None, *,
                  operation_key: str = "", evidence_action_id: int | None = None) -> str:
    from . import intelligence
    norm = normalize_input(item)
    if norm is None:
        return ""
    key = intelligence._node_kind_key("input", _input_key(norm))
    intelligence.upsert_node(db, target_id, key, "input",
                             f"{norm['dimension']}:{norm['field']}",
                             {**norm, "fingerprint": input_fingerprint(norm)},
                             source=norm["source"], confidence=norm["confidence"],
                             evidence_action_id=evidence_action_id)
    if operation_key:
        intelligence.upsert_edge(db, target_id, operation_key, key, "accepts_input",
                                 properties={"source": norm["source"], "field": norm["field"],
                                             "in": norm["dimension"]},
                                 source=norm["source"], confidence=norm["confidence"])
    return key


def persist_condition(db: Any, target_id: str, item: dict[str, Any] | None, *,
                      operation_key: str = "", source_entity_key: str = "",
                      relation: str = "requires_condition",
                      evidence_action_id: int | None = None) -> str:
    from . import intelligence
    norm = normalize_condition(item)
    if norm is None:
        return ""
    fp = condition_fingerprint(norm)
    key = intelligence._node_kind_key("condition", _cond_key(norm))
    intelligence.upsert_node(db, target_id, key, "condition", describe_condition(norm),
                             {**norm, "fingerprint": fp, "text": describe_condition(norm)},
                             source=norm["source"], confidence=norm["confidence"],
                             evidence_action_id=evidence_action_id)
    if operation_key:
        intelligence.upsert_edge(db, target_id, operation_key, key, relation,
                                 properties={"source": norm["source"], "field": norm["field"],
                                             "dimension": norm["dimension"]},
                                 source=norm["source"], confidence=norm["confidence"])
    if source_entity_key:
        intelligence.upsert_edge(db, target_id, source_entity_key, key, "establishes_condition",
                                 properties={"source": norm["source"], "field": norm["field"]},
                                 source=norm["source"], confidence=norm["confidence"])
    return key


def persist_operation_model(db: Any, target_id: str, operation_key: str, *, inputs: Any = None,
                            conditions: Any = None) -> dict[str, Any]:
    """Persist input/condition nodes/edges for one operation and return normalized lists."""
    norm_inputs = merge_inputs([], inputs)
    norm_conds = merge_conditions([], conditions)
    for inp in norm_inputs:
        persist_input(db, target_id, inp, operation_key=operation_key)
    for cond in norm_conds:
        persist_condition(db, target_id, cond, operation_key=operation_key)
    return {"inputs": norm_inputs, "conditions": norm_conds}


def list_condition_nodes(db: Any, target_id: str, *, kind: str | None = None) -> list[dict[str, Any]]:
    """Read persisted condition/input nodes for explainability/tests."""
    from . import intelligence
    intelligence.ensure_schema(db)
    with db.session() as c:
        if kind:
            rows = c.execute("SELECT * FROM app_nodes WHERE target_id=? AND kind=? ORDER BY node_key",
                             (target_id, kind)).fetchall()
        else:
            rows = c.execute("SELECT * FROM app_nodes WHERE target_id=? AND kind IN ('condition','input') ORDER BY node_key",
                             (target_id,)).fetchall()
    return [{"key": r["node_key"], "kind": r["kind"], "name": r["name"],
             "properties": intelligence._jload(r["properties_json"], {}),
             "source": r["source"], "confidence": r["confidence"]} for r in rows]
