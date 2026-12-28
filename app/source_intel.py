"""Milestone 6: real source-code intelligence pipeline.

- Python: AST-based route/controller/guard/validation/sink/model/condition analysis.
- JavaScript/TypeScript, Java, PHP: structural parsers with handler-body extraction
  (never claimed to be full ASTs for those languages).
- Persists traceable source locations and source->sink/guard/model/condition
  relationships into the Application Intelligence Graph.
- Correlates source expectations with observed runtime interactions and combines
  evidence from source, runtime, browser, identity, authorization, workflow and
  invariants into deduplicated, traceable investigations.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path
from typing import Any

from . import conditions as conditions_mod, discovery, intelligence, relationships
from .db import Database

# --------------------------------------------------------------------------- patterns
# Each entry: (regex, mechanism). Mechanisms are used as middleware/graph evidence.
GUARD_PATTERNS: dict[str, list[tuple[str, str]]] = {
    "auth": [
        (r"@login_required\b|\blogin_required\b", "decorator"),
        (r"@jwt_required\b|\bjwt_required\b", "decorator"),
        (r"\bauth_required\b|\brequire_auth\b|\brequireAuth\b", "middleware"),
        (r"\brequireUser\b|\brequire_user\b", "middleware"),
        (r"\bauthenticate\w*\b|\bcheckAuth\b|\bisAuthenticated\b|\bverify_token\b", "middleware"),
        (r"\bget_current_user\b|\bcurrent_user\b|\brequest\.user\b|\breq\.user\b", "dependency"),
        (r"\bpassport\.authenticate\b|\bauthMiddleware\b|\bAuthGuard\b|\bAuthenticatedGuard\b", "middleware"),
        (r"Depends\s*\(\s*(?:get_current_user|require_auth|authenticate|current_user)\b", "dependency"),
        (r"@Authenticated\b", "annotation"),
        (r"->middleware\s*\(\s*['\"](?:auth|authenticated)\b", "middleware"),
        (r"middleware\s*\(\s*['\"](?:auth|authenticated)\b", "middleware"),
        (r"\bSecurity\s*\(", "dependency"),
    ],
    "role": [
        (r"\brequireRole\b|\brequire_role\b|\brequireAdmin\w*\b|\brequire_admin\w*\b", "middleware"),
        (r"\brequire_(?:agent|manager|staff|editor|moderator|owner_role)\w*\b", "dependency"),
        (r"\.role\s*(?:===?|!==?)|\brole\s*(?:===?|!==?\s*['\"])", "inline"),
        (r"\bhasRole\b|\bhas_role\b|\bhasAuthority\b|\bis_admin\b|\bisAdmin\b", "inline"),
        (r"\badmin_only\b|\badminOnly\b|\brole_required\b|\broleRequired\b|\broleGuard\b", "middleware"),
        (r"\bcheckRole\b|\brequirePermission\b|\brequire_permission\b|\bpermission_required\b", "inline"),
        (r"@PreAuthorize\b|@RolesAllowed\b|@Secured\b|@RoleRequired\b", "annotation"),
        (r"->middleware\s*\(\s*['\"]role:", "middleware"),
        (r"middleware\s*\(\s*['\"]role:", "middleware"),
        (r"\bRolesGuard\b|\bRoles\s*\(", "decorator"),
    ],
    "tenant": [
        (r"\btenantGuard\b|\btenant_guard\b|\brequireTenant\b|\brequire_tenant\b", "middleware"),
        (r"\btenantScoped\b|\btenant_scoped\b|\bensureTenant\b|\bcheck_tenant\b|\bassert_tenant\b", "inline"),
        (r"\b(?:tenant_?id|tenantId|org_?id|orgId|organization_?id|organizationId)\s*(?:===?|!==?)", "inline"),
        (r"\.tenant\s*(?:===?|!==?)|\.org\s*(?:===?|!==?)|\breq\.tenant\b|\brequest\.tenant\b", "inline"),
        (r"->middleware\s*\(\s*['\"]tenant", "middleware"),
    ],
    "owner": [
        (r"\bownerGuard\b|\brequire_owner\b|\brequireOwner\b|\bcheckOwner\b|\bcheck_ownership\b", "inline"),
        (r"\bensureOwner\b|\bowner_required\b|\bownerOnly\b|\bowner_only\b", "inline"),
        (r"\b(?:owner_?id|ownerId|user_?id|userId)\s*(?:===?|!==?)", "inline"),
        (r"\.owner\s*(?:===?|!==?)", "inline"),
        (r"\b(?:current_user|req\.user|request\.user|session\[['\"]user['\"]\])\.id\s*(?:===?|!==?)", "inline"),
    ],
}
VALIDATION_PATTERNS = [
    r"\bvalidate[A-Za-z0-9_]*\b", r"\bvalidate\s*\(", r"\bschema\.(?:parse|validate|safeParse)\b",
    r"\bjoi\.", r"\bzod\b", r"\bBaseModel\b", r"@Valid\b", r"@Validated\b", r"\bFormRequest\b",
    r"\bValidationPipe\b", r"\bvalidator\b", r"\bmarshmallow\b",
]
SINK_PATTERNS = [
    r"\bexec\s*\(", r"\beval\s*\(", r"\bos\.system\s*\(", r"\bsubprocess\b", r"\bshell_exec\b",
    r"(?<![\w.])system\s*\(", r"\bmysqli_query\b", r"\bRuntime\.getRuntime\b", r"\bchild_process\b",
    r"\bsend_file\b", r"\bsendFile\b", r"\bfs\.(?:readFile|writeFile)", r"\braw\s*\(",
]
DB_WORDS = ("query(", "execute(", "findbyid", "find_one", "objects.filter", ".filter(", "select ",
            "insert into", "update ", "delete from", "model::where", "session.query", "db::table",
            ".find(", ".findone(", ".findmany(", ".findoneandupdate(", "repository.find")
SENSITIVE_FIELDS = ("password", "passwd", "secret", "token", "api_key", "apikey", "ssn", "credit_card",
                    "card_number", "iban", "salary", "medical_record", "access_token", "refresh_token")
SENSITIVE_RE = re.compile(
    r"[\"']([A-Za-z0-9_]*(?:" + "|".join(SENSITIVE_FIELDS) + r")[A-Za-z0-9_]*)[\"']", re.I)
ALLOWED_ROLES_RES = [
    re.compile(r"requireRole\s*\(\s*\[?\s*['\"]([^'\"]+)['\"]", re.I),
    re.compile(r"require_role\s*\(\s*\[?\s*['\"]([^'\"]+)['\"]", re.I),
    re.compile(r"@RolesAllowed\s*\(\s*\{?\s*([^)]+)\)"),
    re.compile(r"@Secured\s*\(\s*\{?\s*([^)]+)\)"),
    re.compile(r"has(?:Any)?Role\s*\(\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"@Roles\s*\(\s*([^)]+)\)"),
    re.compile(r"middleware\s*\(\s*['\"]role:([^'\"]+)['\"]"),
    re.compile(r"Depends\s*\(\s*(require_(?:admin|agent|manager|staff|editor|moderator|owner))\b"),
    re.compile(r"\.role\s*===?\s*['\"]([A-Za-z0-9_-]+)['\"]"),
    re.compile(r"\brole\s*===?\s*['\"]([A-Za-z0-9_-]+)['\"]"),
    re.compile(r"Depends\s*\(\s*(requireAdmin\w*)\b"),
]
WORKFLOW_COND_RE = re.compile(
    r"(?:if|elif|unless|case|when|where)\b[^\n]{0,180}\b(status|state|stage|balance|amount|quantity|role|permission|owner|tenant)\b[^\n]{0,180}",
    re.I)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _strip_comments(text: str, language: str) -> str:
    """Remove comments without changing line count so evidence line numbers stay exact."""
    def keep_newlines(m: re.Match[str]) -> str:
        return "".join("\n" if ch == "\n" else " " for ch in m.group(0))
    out = re.sub(r"/\*.*?\*/", keep_newlines, text, flags=re.S)
    if language == "python":
        out = re.sub(r"#[^\n]*", keep_newlines, out)
    else:
        out = re.sub(r"//[^\n]*", keep_newlines, out)
        if language == "php":
            out = re.sub(r"#[^\n]*", keep_newlines, out)
    return out


def _guard_evidence(text: str, base_line: int = 1) -> list[dict[str, Any]]:
    ev: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    lines = text.splitlines()
    for guard_type, patterns in GUARD_PATTERNS.items():
        for pattern, mechanism in patterns:
            for m in re.finditer(pattern, text, re.I):
                line_no = base_line + text.count("\n", 0, m.start())
                if (guard_type, line_no) in seen:
                    continue
                seen.add((guard_type, line_no))
                snippet = (lines[line_no - base_line].strip() if 0 <= line_no - base_line < len(lines) else m.group(0))[:200]
                mw_match = re.search(
                    r"\b([A-Za-z_][A-Za-z0-9_]*(?:auth|Auth|role|Role|tenant|Tenant|owner|Owner|admin|Admin|agent|Agent|permission|Permission)[A-Za-z0-9_]*)\b",
                    snippet)
                middleware = mw_match.group(1) if mw_match else ""
                if middleware.lower() in ("authorization", "authorize", "authenticated", "authentication", "permission"):
                    middleware = ""
                ev.append({"type": guard_type, "line": line_no, "mechanism": mechanism,
                           "middleware": middleware, "snippet": snippet})
    return sorted(ev, key=lambda e: (e["line"], e["type"]))


def _guards_from_evidence(evidence: list[dict[str, Any]]) -> list[str]:
    return sorted({str(e["type"]) for e in evidence})


def _allowed_roles(text: str) -> list[str]:
    roles: set[str] = set()
    for rx in ALLOWED_ROLES_RES:
        for m in rx.finditer(text):
            raw = m.group(1)
            if rx.pattern.startswith("Depends"):
                token = raw.lower().removeprefix("require_")
                if token.startswith("requireadmin"):
                    token = token.removeprefix("require")
                roles.add(token)
                continue
            for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_-]*", raw):
                if tok.lower() in ("role", "roles", "role_", "hasrole", "hasanyrole", "requestmethod"):
                    continue
                roles.add(tok.lower())
    return sorted(roles)


def _pattern_evidence(text: str, patterns: list[str], base_line: int) -> tuple[list[str], list[dict[str, Any]]]:
    found: list[str] = []
    ev: list[dict[str, Any]] = []
    lines = text.splitlines()
    for pat in patterns:
        for m in re.finditer(pat, text, re.I):
            line_no = base_line + text.count("\n", 0, m.start())
            token = m.group(0).strip().rstrip("(").strip().lower()
            if token and token not in found:
                found.append(token)
            if not any(e["line"] == line_no and e["pattern"] == pat for e in ev):
                snippet = lines[line_no - base_line].strip()[:200] if 0 <= line_no - base_line < len(lines) else token
                ev.append({"line": line_no, "pattern": pat, "token": token, "snippet": snippet})
    return sorted(found), ev


def _models_db(text: str) -> tuple[list[str], list[str]]:
    low = text.lower()
    db_access = [w for w in DB_WORDS if w in low]
    models: list[str] = []
    for rx in (r"\b([A-Z][A-Za-z0-9_]+)\.(?:objects|query|find|findOne|findById|findOneAndUpdate|findMany|create|update|delete|where|count)\b",
               r"\b([A-Z][A-Za-z0-9_]+)::(?:where|find|create|update|first|all|get)\b",
               r"query\s*\(\s*([A-Z][A-Za-z0-9_]+)\b",
               r"(?:session|db)\.query\s*\(\s*([A-Z][A-Za-z0-9_]+)\b"):
        for m in re.finditer(rx, text):
            if m.group(1) not in models:
                models.append(m.group(1))
    return models, db_access


def _sensitive_and_conditions(text: str, base_line: int) -> tuple[list[str], list[dict[str, Any]]]:
    sensitive: list[str] = []
    for m in SENSITIVE_RE.finditer(text):
        name = m.group(1).lower()
        if name not in sensitive:
            sensitive.append(name)
    conditions: list[dict[str, Any]] = []
    for m in WORKFLOW_COND_RE.finditer(text):
        cond = " ".join(m.group(0).split())[:200]
        line_no = base_line + text.count("\n", 0, m.start())
        if not any(c["line"] == line_no for c in conditions):
            conditions.append({"line": line_no, "condition": cond})
    return sorted(sensitive), conditions


# --------------------------------------------------------------------------- structured M8 extraction
_STATE_FIELDS = set(discovery.STATE_KEYS) | {"workflowState", "lifecycle"}
_ROLE_FIELDS = {"role", "roles", "role_name", "roleName"}
_TENANT_FIELDS = set(relationships.TENANT_FIELDS)
_OWNER_FIELDS = {"owner", "ownerId", "owner_id", "user", "userId", "user_id", "createdBy", "created_by"}


def _condition_from_accessor(accessor: dict[str, Any] | None, operator: str, value: Any, *,
                             file: str, line: int, function: str, route: str, method: str,
                             lines: list[str]) -> dict[str, Any] | None:
    if not accessor:
        return None
    snippet = lines[line - 1].strip()[:200] if 0 <= line - 1 < len(lines) else ""
    evidence = {"file": file, "line": int(line), "function": function,
                "route": route, "method": method, "snippet": snippet}
    raw: dict[str, Any] = {
        "kind": accessor.get("kind") or "input",
        "dimension": accessor.get("dimension") or "query",
        "field": accessor.get("field") or "",
        "operator": operator,
        "value": value,
        "source": "source", "confidence": "source", "evidence": evidence,
    }
    if accessor.get("in"):
        raw["in"] = accessor["in"]
    return conditions_mod.normalize_condition(raw)


def _accessor_for_field(field: str, base_kind: str = "", explicit_dim: str = "") -> dict[str, Any] | None:
    lf = str(field or "").strip()
    low = lf.lower()
    if not lf:
        return None
    if low in _STATE_FIELDS:
        return {"kind": "state", "dimension": "state", "field": lf}
    if low in _ROLE_FIELDS:
        return {"kind": "identity", "dimension": "role", "field": lf}
    if lf in _TENANT_FIELDS or low in {x.lower() for x in _TENANT_FIELDS}:
        return {"kind": "relation", "dimension": "tenant", "field": lf}
    if lf in _OWNER_FIELDS or low in {x.lower() for x in _OWNER_FIELDS}:
        return {"kind": "relation", "dimension": "owner", "field": lf}
    if base_kind in ("input", "body", "query", "header", "path", "cookie") or explicit_dim:
        dim = explicit_dim or (base_kind if base_kind in ("query", "body", "header", "path", "cookie") else "body")
        return {"kind": "input", "dimension": dim, "in": dim, "field": lf}
    return None


def _py_literal(node: ast.AST) -> tuple[bool, Any]:
    if isinstance(node, ast.Constant):
        if node.value is None or isinstance(node.value, (str, int, float, bool)):
            return True, node.value
        return False, None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        ok, val = _py_literal(node.operand)
        if ok and isinstance(val, (int, float)) and not isinstance(val, bool):
            return True, -val if isinstance(node.op, ast.USub) else val
        return False, None
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        vals = []
        for el in node.elts:
            ok, val = _py_literal(el)
            if not ok:
                return False, None
            vals.append(val)
        return True, vals
    return False, None


def _py_expr_base_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Call):
        return _py_expr_base_name(node.func)
    return ""


def _py_accessor(node: ast.AST, aliases: dict[str, dict[str, Any]], *,
                 body_vars: set[str], query_vars: set[str], header_vars: set[str],
                 path_vars: set[str]) -> dict[str, Any] | None:
    if isinstance(node, ast.Name):
        return dict(aliases[node.id]) if node.id in aliases else None
    if isinstance(node, ast.Attribute):
        attr = node.attr
        base_name = _py_expr_base_name(node.value)
        if attr in ("query_params", "args"):
            return None
        if attr in ("headers", "cookies", "json"):
            return None
        container = node.value
        if isinstance(container, ast.Attribute) and _py_expr_base_name(container) in ("request", "req"):
            if container.attr == "headers":
                return {"kind": "input", "dimension": "header", "in": "header", "field": attr}
            if container.attr in ("query_params", "args"):
                return {"kind": "input", "dimension": "query", "in": "query", "field": attr}
            if container.attr in ("cookies",):
                return {"kind": "input", "dimension": "cookie", "in": "cookie", "field": attr}
        if base_name in body_vars:
            return _accessor_for_field(attr, "body")
        # semantic attributes (role/status/owner/tenant) are recognized regardless of receiver
        sem = _accessor_for_field(attr)
        if sem and (sem["kind"] != "input" or base_name in query_vars or base_name in header_vars):
            if base_name in query_vars and sem.get("dimension") in ("state", "role", "tenant", "owner"):
                return sem
            return sem
        return None
    if isinstance(node, ast.Subscript):
        key = node.slice
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
            return None
        fld = key.value
        base = node.value
        base_name = _py_expr_base_name(base)
        if base_name in body_vars:
            return _accessor_for_field(fld, "body")
        if base_name in query_vars:
            return _accessor_for_field(fld, "query")
        if base_name in header_vars:
            return _accessor_for_field(fld, "header")
        if isinstance(base, ast.Attribute) and base.attr in ("query_params", "args"):
            return _accessor_for_field(fld, "query")
        if isinstance(base, ast.Attribute) and base.attr == "headers":
            return _accessor_for_field(fld, "header")
        sem = _accessor_for_field(fld)
        if sem:
            return sem
        if base_name in ("body", "data", "payload", "json", "form"):
            return _accessor_for_field(fld, "body")
        return None
    if isinstance(node, ast.Call):
        fn = node.func
        if isinstance(fn, ast.Attribute) and fn.attr in ("get", "getlist"):
            if not node.args:
                return None
            arg0 = node.args[0]
            if not isinstance(arg0, ast.Constant) or not isinstance(arg0.value, str):
                return None
            fld = arg0.value
            target = fn.value
            target_name = _py_expr_base_name(target)
            if target_name in body_vars:
                return _accessor_for_field(fld, "body")
            if target_name in query_vars:
                return _accessor_for_field(fld, "query")
            if target_name in header_vars:
                return _accessor_for_field(fld, "header")
            if isinstance(target, ast.Attribute):
                if target.attr in ("query_params", "args"):
                    return _accessor_for_field(fld, "query")
                if target.attr == "headers":
                    return _accessor_for_field(fld, "header")
            if isinstance(target, ast.Call):
                tbase = _py_expr_base_name(target.func)
                if tbase in ("json", "get_json"):
                    return _accessor_for_field(fld, "body")
            sem = _accessor_for_field(fld)
            if sem:
                return sem
            if target_name in ("body", "payload", "data"):
                return _accessor_for_field(fld, "body")
        return None
    return None


def _python_inputs_conditions(node: ast.FunctionDef | ast.AsyncFunctionDef, text: str, file: str,
                              framework: str, route: str, method: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    lines = text.splitlines()
    fn_name = getattr(node, "name", "handler")
    route_params = set(re.findall(r"\{([^}/]+)\}", route or ""))
    body_vars: set[str] = {"body", "payload", "data", "json_body", "data_json"}
    query_vars: set[str] = {"query", "params", "query_params", "args"}
    header_vars: set[str] = {"headers"}
    path_vars: set[str] = set(route_params)
    aliases: dict[str, dict[str, Any]] = {}
    inputs: list[dict[str, Any]] = []

    def add_input(raw: dict[str, Any]) -> None:
        norm = conditions_mod.normalize_input(raw)
        if norm is None:
            return
        prev = next((x for x in inputs if x.get("dimension") == norm.get("dimension")
                     and x.get("field") == norm.get("field") and x.get("source") == norm.get("source")), None)
        if prev is not None:
            for k, v in norm.items():
                if k not in ("kind", "dimension", "in", "field", "source", "confidence", "evidence") and v not in (None, "", []):
                    if prev.get(k) in (None, "", []) or k in ("enum", "observedValue"):
                        prev[k] = v
            return
        inputs.append(norm)

    def handle_default(arg: ast.arg, default: ast.AST | None, annotation: ast.AST | None) -> None:
        name = str(arg.arg or "")
        if not name or name in ("self", "cls", "request", "req", "response", "background_tasks"):
            return
        line_no = int(getattr(arg, "lineno", node.lineno) or node.lineno)
        evidence = {"file": file, "line": line_no, "function": fn_name, "route": route, "method": method,
                    "snippet": lines[line_no - 1].strip()[:200] if 0 <= line_no - 1 < len(lines) else ""}
        ann_name = ""
        if isinstance(annotation, ast.Name):
            ann_name = annotation.id
        elif isinstance(annotation, ast.Attribute):
            ann_name = annotation.attr
        elif isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
            ann_name = annotation.value
        # Dependencies/request objects are not input parameters.
        if isinstance(default, ast.Call):
            fn = default.func
            fn_name_default = fn.id if isinstance(fn, ast.Name) else fn.attr if isinstance(fn, ast.Attribute) else ""
            if fn_name_default == "Depends":
                return
            if fn_name_default in ("Query", "Header", "Body", "Path", "Form", "Cookie"):
                dim = {"Query": "query", "Header": "header", "Body": "body", "Path": "path",
                       "Form": "body", "Cookie": "cookie"}[fn_name_default]
                val = None
                if default.args:
                    ok, val = _py_literal(default.args[0])
                    if not ok:
                        val = None
                enum = None
                required = None
                alias = None
                for kw in default.keywords or []:
                    if kw.arg == "default":
                        ok, val = _py_literal(kw.value)
                        if not ok:
                            val = None
                    elif kw.arg == "enum":
                        ok, ev = _py_literal(kw.value)
                        if ok:
                            enum = ev
                    elif kw.arg == "required":
                        ok, rv = _py_literal(kw.value)
                        if ok:
                            required = bool(rv)
                    elif kw.arg == "alias":
                        ok, av = _py_literal(kw.value)
                        if ok and isinstance(av, str):
                            alias = av
                fld = alias or name
                inp_type = ""
                if ann_name in ("str", "int", "float", "bool"):
                    inp_type = ann_name
                raw = {"field": fld, "in": dim, "required": bool(required) if required is not None else val is None,
                       "type": inp_type, "enum": enum, "default": val,
                       "source": "source", "confidence": "source", "evidence": evidence}
                add_input(raw)
                aliases[name] = {"kind": "input", "dimension": dim, "in": dim, "field": fld}
                if dim == "body":
                    body_vars.add(name)
                return
        if name in route_params:
            add_input({"field": name, "in": "path", "required": True, "source": "source",
                       "confidence": "source", "evidence": evidence})
            path_vars.add(name)
            aliases[name] = {"kind": "input", "dimension": "path", "in": "path", "field": name}
            return
        # Request/response/db/payload-model-like args without a scalar annotation are not inferred.
        if isinstance(annotation, ast.Name) and annotation.id in ("Request", "Response", "WebSocket", "UploadFile"):
            return
        if name in ("db", "session", "user", "current_user", "background", "background_tasks", "files"):
            return
        if ann_name in ("str", "int", "float", "bool") or (annotation is None and default is not None and not isinstance(default, ast.Call)):
            ok, val = _py_literal(default) if default is not None else (True, None)
            if not ok:
                val = None
            add_input({"field": name, "in": "query", "required": default is None,
                       "type": ann_name if ann_name in ("str", "int", "float", "bool") else "",
                       "default": val, "source": "source", "confidence": "source", "evidence": evidence})
            aliases[name] = {"kind": "input", "dimension": "query", "in": "query", "field": name}
            return
        # Pydantic/FastAPI model body argument (annotation is a class name, not a scalar).
        if ann_name and ann_name[0:1].isupper() and ann_name not in ("Request", "Response", "HTTPException", "Depends"):
            body_vars.add(name)

    # Signature inputs
    args = list(node.args.args) + list(node.args.kwonlyargs)
    defaults = list(node.args.defaults)
    kw_defaults = list(node.args.kw_defaults)
    pos_defaults: dict[str, ast.AST] = {}
    if defaults:
        for arg, d in zip(args[len(args) - len(defaults):], defaults):
            pos_defaults[arg.arg] = d
    for arg in args:
        d = pos_defaults.get(arg.arg)
        if d is None:
            for karg, kd in zip(node.args.kwonlyargs, kw_defaults):
                if karg is arg:
                    d = kd; break
        handle_default(arg, d, arg.annotation)

    # Assignment pre-pass: request container aliases and scalar input aliases.
    def scan_assign(target: ast.AST, value: ast.AST) -> None:
        if not isinstance(target, ast.Name):
            return
        name = target.id
        if isinstance(value, ast.Call):
            fn = value.func
            fn_attr = fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""
            if fn_attr in ("json", "get_json"):
                body_vars.add(name)
                return
        if isinstance(value, ast.Attribute):
            if value.attr in ("query_params", "args"):
                query_vars.add(name); return
            if value.attr == "headers":
                header_vars.add(name); return
            if value.attr == "cookies":
                return
        acc = _py_accessor(value, aliases, body_vars=body_vars, query_vars=query_vars,
                           header_vars=header_vars, path_vars=path_vars)
        if acc:
            aliases[name] = acc

    body_nodes = list(node.body)
    for _pass in range(2):
        for stmt in body_nodes:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Assign):
                    for t in sub.targets:
                        scan_assign(t, sub.value)
                elif isinstance(sub, ast.AnnAssign) and sub.value is not None:
                    scan_assign(sub.target, sub.value)
                elif isinstance(sub, (ast.With, ast.AsyncWith)):
                    pass

    conditions: list[dict[str, Any]] = []

    def cond_from_cmp(cmp: ast.Compare) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if len(cmp.ops) != 1 or len(cmp.comparators) != 1:
            return out
        left, opnode, right = cmp.left, cmp.ops[0], cmp.comparators[0]
        acc = _py_accessor(left, aliases, body_vars=body_vars, query_vars=query_vars,
                           header_vars=header_vars, path_vars=path_vars)
        if acc is None:
            acc = _py_accessor(right, aliases, body_vars=body_vars, query_vars=query_vars,
                               header_vars=header_vars, path_vars=path_vars)
            if acc is None:
                return out
            left, right = right, left
        ok, lit = _py_literal(right)
        if not ok:
            return out
        operator = None
        value: Any = lit
        if isinstance(opnode, ast.Eq):
            operator = "in" if isinstance(lit, (list, tuple, set)) else "eq"
        elif isinstance(opnode, ast.NotEq):
            operator = "not_in" if isinstance(lit, (list, tuple, set)) else "neq"
        elif isinstance(opnode, ast.In):
            operator = "in"
            if not isinstance(lit, (list, tuple, set)):
                value = [lit]
        elif isinstance(opnode, ast.NotIn):
            operator = "not_in"
            if not isinstance(lit, (list, tuple, set)):
                value = [lit]
        elif isinstance(opnode, ast.Gt):
            operator = "gt"
        elif isinstance(opnode, ast.GtE):
            operator = "gte"
        elif isinstance(opnode, ast.Lt):
            operator = "lt"
        elif isinstance(opnode, ast.LtE):
            operator = "lte"
        elif isinstance(opnode, ast.Is):
            operator = "eq" if lit is True or lit is None else None
        if not operator:
            return out
        c = _condition_from_accessor(acc, operator, value, file=file, line=int(getattr(cmp, "lineno", node.lineno)),
                                     function=fn_name, route=route, method=method, lines=lines)
        if c:
            out.append(c)
        return out

    def walk_condition(expr: ast.AST) -> list[dict[str, Any]]:
        if isinstance(expr, ast.BoolOp):
            parts = [walk_condition(v) for v in expr.values]
            if isinstance(expr.op, ast.And):
                merged: list[dict[str, Any]] = []
                for p in parts:
                    merged.extend(p)
                return merged
            if isinstance(expr.op, ast.Or):
                flat = [c for p in parts for c in p]
                if len(flat) >= 2 and all(c.get("operator") == "eq" for c in flat):
                    keys = {(c.get("kind"), c.get("dimension"), c.get("in"), c.get("field")) for c in flat}
                    if len(keys) == 1:
                        first = dict(flat[0])
                        first["operator"] = "in"
                        first["value"] = [c.get("value") for c in flat]
                        return [conditions_mod.normalize_condition(first) or first]
                return []  # avoid treating OR branches as required conjunction
            return []
        if isinstance(expr, ast.Compare):
            return cond_from_cmp(expr)
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
            return []  # negated comparisons need context; do not guess required value
        return []

    for sub in ast.walk(node):
        if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)) and sub is not node:
            continue
        if isinstance(sub, ast.Compare):
            conditions.extend(walk_condition(sub))

    # Add input metadata implied by source-referenced input conditions.
    for c in conditions:
        if c.get("kind") == "input" and c.get("dimension") in conditions_mod.INPUT_DIMENSIONS:
            add_input({"field": c.get("field"), "in": c.get("dimension"), "required": False,
                       "value": c.get("value") if c.get("operator") in ("eq", "in") else None,
                       "source": "source", "confidence": "source", "evidence": c.get("evidence")})
    # If a condition came from an alias/body access, capture the source evidence line as input metadata.
    for c in conditions:
        if c.get("kind") == "input":
            add_input({"field": c.get("field"), "in": c.get("dimension"), "required": False,
                       "value": c.get("value") if c.get("operator") in ("eq", "in") else None,
                       "source": "source", "confidence": "source", "evidence": c.get("evidence")})
    norm_conditions = conditions_mod.merge_conditions([], conditions)
    norm_inputs = conditions_mod.merge_inputs([], inputs)
    return norm_inputs, norm_conditions


def _structural_inputs_conditions(text: str, base_line: int, *, file: str, function: str,
                                  route: str, method: str, language: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    lines = text.splitlines()

    def line_info(pos: int) -> tuple[int, str]:
        line_no = base_line + text.count("\n", 0, pos)
        snippet = lines[line_no - base_line].strip()[:200] if 0 <= line_no - base_line < len(lines) else ""
        return line_no, snippet

    def ev(line_no: int, snippet: str) -> dict[str, Any]:
        return {"file": file, "line": int(line_no), "function": function, "route": route,
                "method": method, "snippet": snippet, "language": language}

    inputs: list[dict[str, Any]] = []
    conditions: list[dict[str, Any]] = []

    def add_input(field: str, dim: str, line_no: int, snippet: str, *, required: bool = False,
                  type_name: str = "", enum: Any = None, default: Any = None) -> None:
        norm = conditions_mod.normalize_input({
            "field": field, "in": dim, "required": required, "type": type_name, "enum": enum,
            "default": default, "source": "source", "confidence": "source",
            "evidence": ev(line_no, snippet),
        })
        if norm:
            inputs.append(norm)

    def add_cond(acc: dict[str, Any] | None, op: str, value: Any, line_no: int, snippet: str) -> None:
        c = _condition_from_accessor(acc, op, value, file=file, line=line_no, function=function,
                                     route=route, method=method, lines=lines if base_line == 1 else [""] * (line_no - 1) + lines)
        if c:
            # Ensure absolute snippet evidence rather than segment-relative line lookup.
            c["evidence"] = ev(line_no, snippet)
            conditions.append(c)

    def parse_literal(raw: str) -> Any:
        raw = raw.strip()
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
            return raw[1:-1]
        if raw == "true":
            return True
        if raw == "false":
            return False
        if raw == "null":
            return None
        try:
            return int(raw) if re.fullmatch(r"-?\d+", raw) else float(raw)
        except Exception:
            return raw

    # Input parameter accesses (bounded structural extraction).
    param_patterns: list[tuple[re.Pattern[str], str, tuple[int, ...]]] = [
        (re.compile(r"\b(?:req|request)\.query(?:\.([A-Za-z_]\w*)|\[\s*['\"]([^'\"]+)['\"]\s*\])"), "query", (1, 2)),
        (re.compile(r"\b(?:req|request)\.body(?:\.([A-Za-z_]\w*)|\[\s*['\"]([^'\"]+)['\"]\s*\])"), "body", (1, 2)),
        (re.compile(r"\b(?:req|request)\.params(?:\.([A-Za-z_]\w*)|\[\s*['\"]([^'\"]+)['\"]\s*\])"), "path", (1, 2)),
        (re.compile(r"\b(?:req|request)\.headers(?:\.([A-Za-z_][\w-]*)|\[\s*['\"]([^'\"]+)['\"]\s*\])"), "header", (1, 2)),
        (re.compile(r"\brequest\.(?:args|query_params)\.get\(\s*['\"]([^'\"]+)['\"]"), "query", (1,)),
        (re.compile(r"\brequest\.headers\.get\(\s*['\"]([^'\"]+)['\"]"), "header", (1,)),
        (re.compile(r"\brequest\.(?:get_json\(\)|json\(\)|form)\.?get?\(?\s*['\"]([^'\"]+)['\"]"), "body", (1,)),
        (re.compile(r"\$request->(query|input|post|header)\(\s*['\"]([^'\"]+)['\"]"), "php", (1, 2)),
        (re.compile(r"@RequestParam\s*\(\s*(?:(?:value|name)\s*=\s*)?['\"]([^'\"]+)['\"]"), "query", (1,)),
        (re.compile(r"@RequestHeader\s*\(\s*(?:(?:value|name)\s*=\s*)?['\"]([^'\"]+)['\"]"), "header", (1,)),
        (re.compile(r"@PathVariable\s*\(\s*(?:(?:value|name)\s*=\s*)?['\"]([^'\"]+)['\"]"), "path", (1,)),
    ]
    for rx, dim, groups in param_patterns:
        for m in rx.finditer(text):
            line_no, snippet = line_info(m.start())
            if dim == "php":
                kind_php = m.group(1).lower()
                dim_use = "query" if kind_php == "query" else "header" if kind_php == "header" else "body"
                field = m.group(2)
            else:
                field = next((m.group(g) for g in groups if m.group(g)), "")
                dim_use = dim
            if field:
                add_input(field, dim_use, line_no, snippet)

    # Alias variables in JS/PHP so `const legacy = req.query.legacy; legacy === 'true'` is correlated.
    alias_map: dict[str, dict[str, Any]] = {}
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$]\w*)\s*=\s*(?:req|request)\.(query|body|params|headers)(?:\.([A-Za-z_]\w*)|\[\s*['\"]([^'\"]+)['\"]\s*\])", text):
        fld = m.group(3) or m.group(4)
        dim = m.group(2)
        line_no, snippet = line_info(m.start())
        add_input(fld, dim, line_no, snippet)
        alias_map[m.group(1)] = _accessor_for_field(fld, dim) or {"kind": "input", "dimension": dim, "in": dim, "field": fld}
    for m in re.finditer(r"\$([A-Za-z_]\w*)\s*=\s*\$request->(query|input|post|header)\(\s*['\"]([^'\"]+)['\"]", text):
        kind_php = m.group(2).lower()
        dim = "query" if kind_php == "query" else "header" if kind_php == "header" else "body"
        fld = m.group(3)
        line_no, snippet = line_info(m.start())
        add_input(fld, dim, line_no, snippet)
        alias_map["$" + m.group(1)] = _accessor_for_field(fld, dim) or {"kind": "input", "dimension": dim, "in": dim, "field": fld}
    # Java/Spring annotated parameters -> variable aliases for subsequent comparisons.
    for m in re.finditer(
            r"@(RequestParam|RequestHeader|PathVariable)\b(?:\s*\(\s*(?:(?:value|name)\s*=\s*)?['\"]([^'\"]+)['\"][^)]*\))?"
            r"\s*(?:final\s+)?[A-Za-z_][\w<>\[\].]*\s+([A-Za-z_]\w*)", text):
        ann, explicit, var = m.group(1), m.group(2), m.group(3)
        dim = {"RequestParam": "query", "RequestHeader": "header", "PathVariable": "path"}[ann]
        fld = explicit or var
        line_no, snippet = line_info(m.start())
        add_input(fld, dim, line_no, snippet)
        alias_map[var] = _accessor_for_field(fld, dim) or {"kind": "input", "dimension": dim, "in": dim, "field": fld}

    # Comparisons on container accesses (JS/TS/PHP).
    cmp_rx = re.compile(
        r"(?P<access>(?:req|request)\.(?:query|body|params|headers)(?:\.\w+|\[\s*['\"][^'\"]+['\"]\s*\])"
        r"|(?:body|payload|data)\.(?:get\(\s*['\"][^'\"]+['\"]\s*\)|\w+)"
        r"|(?:[A-Za-z_$]\w*)\.(?:role|roles|status|state|stage|phase|tenant|tenantId|org|owner|ownerId|userId)"
        r"|\$[A-Za-z_]\w*)"
        r"\s*(?P<op>===?|!==?|==|!=)\s*(?P<val>'[^']*'|\"[^\"]*\"|true|false|-?\d+(?:\.\d+)?)")
    op_map = {"=": "eq", "==": "eq", "===": "eq", "!=": "neq", "!==": "neq"}
    for m in cmp_rx.finditer(text):
        access = m.group("access").strip()
        val = parse_literal(m.group("val"))
        op = op_map.get(m.group("op"), "eq")
        line_no, snippet = line_info(m.start())
        acc = None
        if access in alias_map:
            acc = dict(alias_map[access])
        elif access.startswith(("req.", "request.")):
            cm = re.match(r"(?:req|request)\.(query|body|params|headers)(?:\.([A-Za-z_]\w*)|\[\s*['\"]([^'\"]+)['\"]\s*\])", access)
            if cm:
                dim = cm.group(1)
                fld = cm.group(2) or cm.group(3)
                acc = _accessor_for_field(fld, dim) or {"kind": "input", "dimension": dim, "in": dim, "field": fld}
        elif access.startswith("$"):
            acc = alias_map.get(access)
            if acc is None:
                acc = None
        elif access.startswith(("body.", "payload.", "data.")):
            gm = re.search(r"['\"]([^'\"]+)['\"]", access)
            fld = gm.group(1) if gm else access.split(".", 1)[1].split("(", 1)[0]
            acc = _accessor_for_field(fld, "body") or {"kind": "input", "dimension": "body", "in": "body", "field": fld}
        else:
            attr = access.rsplit(".", 1)[-1]
            acc = _accessor_for_field(attr)
            if acc is None and "." in access:
                # e.g. claim.status is caught by semantic attr above
                acc = None
        if acc:
            add_cond(acc, op, val, line_no, snippet)

    # Direct PHP request-helper comparisons (e.g. $request->query('legacy') == 'true').
    php_direct_rx = re.compile(
        r"\$request->(query|input|post|header)\(\s*['\"]([^'\"]+)['\"]\s*\)\s*"
        r"(?P<op>===?|!==?|==|!=)\s*(?P<val>'[^']*'|\"[^\"]*\"|true|false|-?\d+(?:\.\d+)?)")
    for m in php_direct_rx.finditer(text):
        kind_php = m.group(1).lower()
        dim_php = "query" if kind_php == "query" else "header" if kind_php == "header" else "body"
        fld = m.group(2)
        line_no, snippet = line_info(m.start())
        add_input(fld, dim_php, line_no, snippet)
        acc = _accessor_for_field(fld, dim_php) or {"kind": "input", "dimension": dim_php, "in": dim_php, "field": fld}
        add_cond(acc, op_map.get(m.group("op"), "eq"), parse_literal(m.group("val")), line_no, snippet)

    # PHP alias-variable comparisons (e.g. $legacy == 'true').
    php_cmp_rx = re.compile(r"(?P<access>\$[A-Za-z_]\w*)\s*(?P<op>===?|!==?|==|!=)\s*(?P<val>'[^']*'|\"[^\"]*\"|true|false|-?\d+(?:\.\d+)?)")
    for m in php_cmp_rx.finditer(text):
        alias = m.group("access")
        if alias not in alias_map:
            continue
        line_no, snippet = line_info(m.start())
        add_cond(dict(alias_map[alias]), op_map.get(m.group("op"), "eq"), parse_literal(m.group("val")),
                 line_no, snippet)

    # Alias-variable comparisons (e.g. const legacy = req.query.legacy; legacy === 'true').
    alias_cmp_rx = re.compile(r"(?<![A-Za-z0-9_$])([A-Za-z_$][A-Za-z0-9_$]*)\s*(?P<op>===?|!==?|==|!=)\s*(?P<val>'[^']*'|\"[^\"]*\"|true|false|-?\d+(?:\.\d+)?)")
    for m in alias_cmp_rx.finditer(text):
        alias = m.group(1)
        if alias not in alias_map:
            continue
        line_no, snippet = line_info(m.start())
        add_cond(dict(alias_map[alias]), op_map.get(m.group("op"), "eq"), parse_literal(m.group("val")),
                 line_no, snippet)

    # Java/PHP method-style comparisons on variables/fields.
    for m in re.finditer(r"\b([A-Za-z_]\w*|req\.query\.\w+|req\.body\.\w+)\.equals\(\s*\"([^\"]+)\"\s*\)", text):
        target, val = m.group(1), m.group(2)
        line_no, snippet = line_info(m.start())
        if target in alias_map:
            acc = dict(alias_map[target])
        elif target.startswith("req.query."):
            acc = _accessor_for_field(target.rsplit(".", 1)[-1], "query")
        elif target.startswith("req.body."):
            acc = _accessor_for_field(target.rsplit(".", 1)[-1], "body")
        else:
            acc = _accessor_for_field(target)
        if acc:
            add_cond(acc, "eq", val, line_no, snippet)

    # Input metadata for condition-referenced fields, deduped/normalized at return.
    for c in conditions:
        if c.get("kind") == "input" and c.get("dimension") in conditions_mod.INPUT_DIMENSIONS:
            evd = c.get("evidence") if isinstance(c.get("evidence"), dict) else {}
            norm = conditions_mod.normalize_input({
                "field": c.get("field"), "in": c.get("dimension"), "required": False,
                "value": c.get("value") if c.get("operator") in ("eq", "in") else None,
                "source": "source", "confidence": "source",
                "evidence": {"file": file, "line": evd.get("line", 0), "function": function,
                             "route": route, "method": method, "snippet": evd.get("snippet", "")},
            })
            if norm:
                inputs.append(norm)
    return conditions_mod.merge_inputs([], inputs), conditions_mod.merge_conditions([], conditions)


def _new_fact(file: str, language: str, framework: str, *, line: int, end_line: int,
              function: str, route: str, method: str, route_line: int, segment: str,
              base_line: int, guard_evidence: list[dict[str, Any]] | None = None,
              is_handler: bool | None = None) -> dict[str, Any]:
    cleaned = _strip_comments(segment, language)
    ge = guard_evidence if guard_evidence is not None else _guard_evidence(cleaned, base_line)
    guards = _guards_from_evidence(ge)
    allowed = _allowed_roles(segment)
    validation, validation_ev = _pattern_evidence(cleaned, VALIDATION_PATTERNS, base_line)
    sinks, sink_ev = _pattern_evidence(cleaned, SINK_PATTERNS, base_line)
    models, db_access = _models_db(cleaned)
    sensitive, conditions = _sensitive_and_conditions(cleaned, base_line)
    inputs: list[dict[str, Any]] = []
    structured_conditions: list[dict[str, Any]] = []
    if language in ("javascript", "typescript", "java", "php") and route and method:
        inputs, structured_conditions = _structural_inputs_conditions(
            cleaned, base_line, file=file, function=function, route=route, method=method.upper() if method else "",
            language=language)
    return {
        "file": file, "line": int(line), "endLine": int(end_line), "language": language,
        "framework": framework, "function": function, "isHandler": bool(is_handler if is_handler is not None else route),
        "route": route, "method": method.upper() if method else "", "routeLine": int(route_line or line),
        "sourceLocation": f"{file}:{int(line)}", "guards": guards, "guardEvidence": ge,
        "allowedRoles": allowed, "validation": validation, "validationEvidence": validation_ev,
        "sinks": sinks, "sinkEvidence": sink_ev, "dbAccess": db_access, "models": models,
        "workflowConditions": conditions, "sensitiveData": sensitive,
        "inputs": inputs, "conditions": structured_conditions,
        "ownershipChecks": "owner" in guards, "tenantChecks": "tenant" in guards,
        "roleChecks": "role" in guards, "authChecks": "auth" in guards,
    }


def _py_route_decorators(dec: ast.AST) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(dec, ast.Call):
        attr = ""
        if isinstance(dec.func, ast.Attribute):
            attr = dec.func.attr
        elif isinstance(dec.func, ast.Name):
            attr = dec.func.id
        low = attr.lower()
        if low in ("get", "post", "put", "patch", "delete", "route") and dec.args:
            arg = dec.args[0]
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith("/"):
                route = arg.value
                if low == "route":
                    methods: list[str] = []
                    for kw in dec.keywords:
                        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                            methods = [e.value.upper() for e in kw.value.elts
                                       if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                    for m in (methods or ["GET"]):
                        out.append((route, m))
                else:
                    out.append((route, low.upper()))
    return out


def _analyze_python(file: str, text: str, framework: str) -> list[dict[str, Any]]:
    facts: list[dict[str, Any]] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return facts
    lines = text.splitlines()
    funcs_by_name: dict[str, dict[str, Any]] = {}
    captured_functions: set[int] = set()

    def add_fact(fact: dict[str, Any]) -> None:
        # include decorator/signature bytes in segment already; expand line/end line props
        facts.append(fact)

    class_facts: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            continue
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        end_line = int(getattr(node, "end_lineno", node.lineno) or node.lineno)
        dec_lines: list[str] = []
        route_decs: list[tuple[str, str, int]] = []
        for dec in node.decorator_list:
            dec_src = ast.get_source_segment(text, dec) or ""
            if dec_src:
                dec_lines.append(dec_src)
            dec_line = int(getattr(dec, "lineno", node.lineno))
            for route, method in _py_route_decorators(dec):
                route_decs.append((route, method, dec_line))
        body_seg = "\n".join(lines[node.lineno - 1:end_line])
        header_seg = "\n".join(dec_lines)
        # dec lines precede def line; scan header separately for exact evidence lines
        full_seg = (header_seg + "\n" if header_seg else "") + body_seg
        ge: list[dict[str, Any]] = []
        if header_seg:
            dec_start = int(getattr(node.decorator_list[0], "lineno", node.lineno))
            ge.extend(_guard_evidence(_strip_comments(header_seg, "python"), dec_start))
        ge.extend(_guard_evidence(_strip_comments(body_seg, "python"), node.lineno))
        # dedupe evidence by type/line/snippet
        dedup: dict[tuple[str, int, str], dict[str, Any]] = {}
        for e in ge:
            dedup[(e["type"], e["line"], e.get("snippet", ""))] = e
        ge = sorted(dedup.values(), key=lambda e: (e["line"], e["type"]))
        if route_decs:
            captured_functions.add(id(node))
            for route, method, dec_line in route_decs:
                fact = _new_fact(
                    file, "python", framework, line=node.lineno, end_line=end_line,
                    function=node.name, route=route, method=method, route_line=dec_line,
                    segment=full_seg, base_line=min(dec_line, node.lineno),
                    guard_evidence=ge, is_handler=True)
                # scan the body/allowed roles using the actual full text (header+body)
                allowed = _allowed_roles(full_seg)
                if allowed:
                    fact["allowedRoles"] = allowed
                py_inputs, py_conditions = _python_inputs_conditions(
                    node, text, file, framework, route, method.upper())
                fact["inputs"] = py_inputs
                fact["conditions"] = py_conditions
                add_fact(fact)
                funcs_by_name[node.name] = fact
        else:
            fact = _new_fact(
                file, "python", framework, line=node.lineno, end_line=end_line,
                function=node.name, route="", method="", route_line=node.lineno,
                segment=full_seg, base_line=min([int(getattr(d, "lineno", node.lineno)) for d in node.decorator_list] + [node.lineno]),
                guard_evidence=ge, is_handler=False)
            allowed = _allowed_roles(full_seg)
            if allowed:
                fact["allowedRoles"] = allowed
            py_inputs, py_conditions = _python_inputs_conditions(node, text, file, framework, "", "")
            fact["inputs"] = py_inputs
            fact["conditions"] = py_conditions
            add_fact(fact)
            funcs_by_name[node.name] = fact
    # Django / URLconf path()/re_path() resolution using function facts from this file
    if "urlpatterns" in text or "path(" in text:
        for m in re.finditer(r"\b(?:re_)?path\(\s*['\"]([^'\"]*)['\"]\s*,\s*([A-Za-z_][A-Za-z0-9_.]*)", text):
            raw_route = "/" + m.group(1).lstrip("^/")
            view_expr = m.group(2)
            view_name = view_expr.split(".")[-1]
            if view_name in ("as_view", "include"):
                continue
            target = funcs_by_name.get(view_name)
            line_no = _line_of(text, m.start())
            if target is None:
                continue
            route = re.sub(r"\(\?P<([^>]+)>[^)]*\)", r"{\1}", raw_route)
            route = route.replace("^", "").replace("$", "")
            fact = {**target, "route": route, "method": "GET", "routeLine": line_no,
                    "line": int(target["line"]), "isHandler": True, "framework": "django",
                    "djangoView": view_name}
            facts.append(fact)
    return facts


# --------------------------------------------------------------------------- structural parsers
_JS_ROUTE_RE = re.compile(
    r"\b(?:app|router|server|api|fastify|hono|koaRouter|routes)\.(get|post|put|patch|delete)\s*\(\s*['\"`]([^'\"`]+)['\"`]",
    re.I)
_JAVA_CLASS_MAPPING = re.compile(r"@RequestMapping\s*\(\s*(?:value\s*=\s*)?[\"']([^\"']+)[\"']")
_JAVA_METHOD = re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*(?:\(([^)]*)\))?")
_PHP_LARAVEL_ROUTE = re.compile(
    r"Route::(get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*([^;]+);", re.I)
_PHP_LARAVEL_GROUP = re.compile(
    r"Route::middleware\s*\(\s*\[?([^\)\]]+)\]?\s*\)\s*->\s*(get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*([^;]+);",
    re.I)
_PHP_SYMFONY_ATTR = re.compile(r"#\[Route\(\s*['\"]([^'\"]+)['\"](.*?)\)\]", re.S)
_NEST_CONTROLLER = re.compile(r"@Controller\s*\(\s*['\"]([^'\"]*)['\"]\s*\)")
_NEST_ROUTE = re.compile(r"@(Get|Post|Put|Patch|Delete)\s*\(\s*(?:['\"]([^'\"]*)['\"])?\s*\)")


def _slice_braces(text: str, start: int, max_len: int = 4000) -> int:
    """Return index of matching closing brace for first '{' after start (bounded)."""
    window_end = min(len(text), start + max_len)
    d0 = text.find("{", start, window_end)
    if d0 < 0:
        return min(window_end, start + 800)
    depth = 0
    for i in range(d0, window_end):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return window_end


def _analyze_structural(file: str, text: str, language: str) -> list[dict[str, Any]]:
    facts: list[dict[str, Any]] = []
    captured_lines: set[tuple[str, int]] = set()
    captured_route_spans: list[tuple[int, int]] = []

    def in_captured(pos: int) -> bool:
        return any(a <= pos < b for a, b in captured_route_spans)

    def handler_name(seg: str, fallback: str) -> str:
        m = re.search(r"\bfunction\s+([A-Za-z_]\w*)", seg)
        if m:
            return m.group(1)
        if language == "java":
            jm = re.search(r"\b(?:public|private|protected)?\s*[A-Za-z0-9_<>\[\], ?]+\s+([A-Za-z_]\w*)\s*\(", seg)
            if jm:
                return jm.group(1)
        return fallback

    if language in ("javascript", "typescript"):
        framework = "javascript"
        low = text.lower()
        if "@controller" in low or re.search(r"@get\s*\(", text):
            framework = "nestjs"
        elif "fastify" in low:
            framework = "fastify"
        elif "express" in low or re.search(r"\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\(", text):
            framework = "express"
        matches = list(_JS_ROUTE_RE.finditer(text))
        for i, m in enumerate(matches):
            limit = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            limit = min(limit, m.end() + 5000)
            end = _slice_braces(text, m.end(), max_len=limit - m.end())
            segment = text[m.start():end]
            method, route = m.group(1).upper(), m.group(2)
            stmt_end = text.find(";", m.end(), min(len(text), m.end() + 1200))
            call_tail = text[m.end():(stmt_end if stmt_end != -1 else min(len(text), m.end() + 400))]
            stripped_tail = call_tail.rstrip()
            while stripped_tail.endswith(")"):
                stripped_tail = stripped_tail[:-1].rstrip()
            ref_m = re.search(r",\s*([A-Za-z_]\w*)\s*$", stripped_tail)
            handler_ref = ref_m.group(1) if ref_m else ""
            fname = handler_ref or handler_name(text[m.end():end], f"{method} {route}")
            line = _line_of(text, m.start())
            fn_m = re.search(r"\bfunction\s+([A-Za-z_]\w*)", text[m.end():end])
            handler_line = _line_of(text, m.end() + fn_m.start()) if fn_m else line
            fact = _new_fact(
                file, language, framework, line=handler_line, end_line=_line_of(text, max(m.start(), end - 1)),
                function=fname, route=route, method=method, route_line=line,
                segment=segment, base_line=line, is_handler=True)
            if handler_ref:
                fact["_handlerRef"] = handler_ref
            facts.append(fact)
            captured_lines.add((fname, handler_line))
            captured_route_spans.append((m.start(), end))
        # NestJS decorators
        if framework == "nestjs":
            ctrl_matches = list(_NEST_CONTROLLER.finditer(text))
            for cm in ctrl_matches:
                prefix = cm.group(1)
                next_ctrl = next((c.start() for c in ctrl_matches if c.start() > cm.start()), len(text))
                for rm in _NEST_ROUTE.finditer(text, cm.end(), next_ctrl):
                    after = rm.end()
                    brace_end = _slice_braces(text, after, 4000)
                    seg_start = max(cm.end(), rm.start() - 500)
                    segment = text[seg_start:brace_end]
                    path = rm.group(2) or ""
                    route = (prefix.rstrip("/") + "/" + path.lstrip("/")) if prefix or path else "/"
                    if not route.startswith("/"):
                        route = "/" + route
                    method = rm.group(1).upper()
                    fname = handler_name(text[after:brace_end], f"{method} {route}")
                    line = _line_of(text, rm.start())
                    fact = _new_fact(
                        file, language, "nestjs", line=line, end_line=_line_of(text, max(rm.start(), brace_end - 1)),
                        function=fname, route=route, method=method, route_line=line,
                        segment=segment, base_line=_line_of(text, seg_start), is_handler=True)
                    # allowedRoles from @Roles annotation in segment
                    allowed = _allowed_roles(segment)
                    if allowed:
                        fact["allowedRoles"] = allowed
                    facts.append(fact)
                    captured_lines.add((fname, line))
                    captured_route_spans.append((rm.start(), brace_end))
    elif language == "java":
        framework = "spring"
        first_class = re.search(r"\bclass\s+[A-Za-z_]\w*", text)
        prefix_pos = None
        prefix = ""
        if first_class:
            for pm in _JAVA_CLASS_MAPPING.finditer(text[:first_class.start()]):
                prefix = pm.group(1).rstrip("/")
                prefix_pos = pm.start()
        search_start = first_class.start() if first_class else 0
        for m in _JAVA_METHOD.finditer(text, search_start):
            if m.group(1) == "Request" and prefix_pos is not None and m.start() == prefix_pos:
                continue
            args = m.group(2) or ""
            method = m.group(1).upper()
            method = "GET" if method == "REQUEST" else method
            path_m = re.search(r"[\"']([^\"']*)[\"']", args)
            path = path_m.group(1) if path_m else ""
            if m.group(1) == "Request":
                mm = re.search(r"method\s*=\s*(?:RequestMethod\.)?([A-Z]+)", args)
                if mm:
                    method = mm.group(1).upper()
            route = prefix + (("/" + path.lstrip("/")) if path else "")
            if not route:
                route = "/"
            # pre-annotation block since previous method or class header
            pre_start = max(search_start, m.start() - 700)
            after = m.end()
            end = _slice_braces(text, after, 4000)
            pre = text[pre_start:m.start()]
            seg_start = m.start()
            segment = text[seg_start:end]
            fname = handler_name(text[m.end():end], f"{method} {route}")
            line = _line_of(text, m.start())
            fact = _new_fact(
                file, "java", framework, line=line, end_line=_line_of(text, max(m.start(), end - 1)),
                function=fname, route=route, method=method, route_line=line,
                segment=segment, base_line=_line_of(text, seg_start), is_handler=True)
            # guard annotations live before @GetMapping
            pre_ev = _guard_evidence(_strip_comments(pre, "java"), _line_of(text, pre_start))
            if pre_ev:
                merged = {(e["type"], e["line"], e.get("snippet", "")): e for e in fact["guardEvidence"] + pre_ev}
                fact["guardEvidence"] = sorted(merged.values(), key=lambda e: (e["line"], e["type"]))
                fact["guards"] = _guards_from_evidence(fact["guardEvidence"])
                fact["ownershipChecks"] = "owner" in fact["guards"]
                fact["tenantChecks"] = "tenant" in fact["guards"]
                fact["roleChecks"] = "role" in fact["guards"]
                fact["authChecks"] = "auth" in fact["guards"]
            allowed = _allowed_roles(pre + "\n" + segment)
            if allowed:
                fact["allowedRoles"] = allowed
            facts.append(fact)
            captured_lines.add((fname, line))
            captured_route_spans.append((m.start(), end))
    elif language == "php":
        framework = "laravel"
        matches = list(_PHP_LARAVEL_GROUP.finditer(text)) + list(_PHP_LARAVEL_ROUTE.finditer(text))
        matches.sort(key=lambda m: m.start())
        spans_done: list[tuple[int, int]] = []
        for m in matches:
            if any(a <= m.start() < b for a, b in spans_done):
                continue
            if m.re is _PHP_LARAVEL_GROUP:
                middleware_text = m.group(1)
                method, route, handler = m.group(2).upper(), m.group(3), m.group(4)
                start = m.start()
                end = m.end()
                segment = f"Route::middleware({middleware_text})\n" + text[m.start():end]
            else:
                method, route, handler = m.group(1).upper(), m.group(2), m.group(3)
                start = m.start()
                end = m.end()
                segment = text[start:end]
            # clean handler reference (strip closing paren / chained middleware tail)
            handler_clean = re.sub(r"\)\s*(?:->.*)?$", "", handler.strip()).strip()
            fname = " ".join(handler_clean.split())[:80] or f"{method} {route}"
            line = _line_of(text, start)
            fact = _new_fact(
                file, "php", framework, line=line, end_line=_line_of(text, max(start, end - 1)),
                function=fname, route=route, method=method, route_line=line,
                segment=segment, base_line=line, is_handler=True)
            # if closure/controller method code follows in same file, include its body window
            allowed = _allowed_roles(segment)
            if allowed:
                fact["allowedRoles"] = allowed
            facts.append(fact)
            spans_done.append((start, end))
            captured_lines.add((fname, line))
            captured_route_spans.append((start, end))
        # Symfony attributes
        sym_spans: list[tuple[int, int]] = []
        for m in _PHP_SYMFONY_ATTR.finditer(text):
            if in_captured(m.start()):
                continue
            route = m.group(1)
            rest = m.group(2)
            method = "GET"
            mm = re.search(r"methods\s*:\s*\[?\s*['\"]([A-Z]+)", rest)
            if mm:
                method = mm.group(1).upper()
            after = m.end()
            end = _slice_braces(text, after, 4000)
            segment = text[m.start():end]
            fname = handler_name(text[m.end():end], f"{method} {route}")
            line = _line_of(text, m.start())
            fact = _new_fact(
                file, "php", "symfony", line=line, end_line=_line_of(text, max(m.start(), end - 1)),
                function=fname, route=route, method=method, route_line=line,
                segment=segment, base_line=line, is_handler=True)
            allowed = _allowed_roles(segment)
            if allowed:
                fact["allowedRoles"] = allowed
            facts.append(fact)
            sym_spans.append((m.start(), end))
            captured_lines.add((fname, line))
        captured_route_spans.extend(sym_spans)
    else:
        return facts

    # helper functions (non-route) - skip those already captured as route handlers
    helper_re = (r"function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(" if language in ("javascript", "typescript", "php")
                 else r"(?:public|private|protected)\s+[A-Za-z0-9_<>\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    seen_helpers: set[tuple[str, int]] = set()
    for hm in re.finditer(helper_re, text):
        if in_captured(hm.start()):
            continue
        name = hm.group(1)
        if not name or name in ("if", "for", "while", "function", "catch"):
            continue
        line = _line_of(text, hm.start())
        if any(name == cap[0] and abs(line - cap[1]) <= 2 for cap in captured_lines):
            continue
        if (name, line) in seen_helpers:
            continue
        seen_helpers.add((name, line))
        end = _slice_braces(text, hm.end(), 2500)
        segment = text[hm.start():end]
        fact = _new_fact(
            file, language, framework, line=line, end_line=_line_of(text, max(hm.start(), end - 1)),
            function=name, route="", method="", route_line=line, segment=segment,
            base_line=line, is_handler=False)
        allowed = _allowed_roles(segment)
        if allowed:
            fact["allowedRoles"] = allowed
        facts.append(fact)

    # Resolve named handler references to helper-function guard/validation/sink facts
    # in the same file (e.g. app.get('/x', auth, orderHandler)).
    route_facts = [f for f in facts if f.get("route")]
    helper_by_name: dict[str, dict[str, Any]] = {}
    for f in facts:
        if not f.get("route") and f.get("function"):
            helper_by_name.setdefault(str(f["function"]), f)
    for rf in route_facts:
        ref = str(rf.pop("_handlerRef", "") or "")
        if not ref:
            continue
        helper = helper_by_name.get(ref)
        if not helper:
            continue
        rf["function"] = ref
        rf["handlerFunction"] = ref
        rf["handlerLocation"] = helper.get("sourceLocation")
        merged_ev: dict[tuple[str, int, str], dict[str, Any]] = {}
        for ev in list(rf.get("guardEvidence") or []) + list(helper.get("guardEvidence") or []):
            merged_ev[(str(ev.get("type")), int(ev.get("line") or 0), str(ev.get("snippet") or ""))] = ev
        rf["guardEvidence"] = sorted(merged_ev.values(), key=lambda e: (e.get("line") or 0, e.get("type") or ""))
        rf["guards"] = _guards_from_evidence(rf["guardEvidence"])
        rf["ownershipChecks"] = "owner" in rf["guards"]
        rf["tenantChecks"] = "tenant" in rf["guards"]
        rf["roleChecks"] = "role" in rf["guards"]
        rf["authChecks"] = "auth" in rf["guards"]
        for field in ("validation", "sinks", "dbAccess", "models", "sensitiveData", "allowedRoles"):
            vals = list(rf.get(field) or [])
            for v in helper.get(field) or []:
                if v not in vals:
                    vals.append(v)
            if vals:
                rf[field] = vals
        conds: list[dict[str, Any]] = list(rf.get("workflowConditions") or [])
        seen_c = {(c.get("condition"), c.get("line")) for c in conds}
        for c in helper.get("workflowConditions") or []:
            if (c.get("condition"), c.get("line")) not in seen_c:
                conds.append(c); seen_c.add((c.get("condition"), c.get("line")))
        if conds:
            rf["workflowConditions"] = conds
        if helper.get("validationEvidence"):
            rf["validationEvidence"] = list(rf.get("validationEvidence") or []) + list(helper["validationEvidence"])
        if helper.get("sinkEvidence"):
            rf["sinkEvidence"] = list(rf.get("sinkEvidence") or []) + list(helper["sinkEvidence"])
    return facts


# --------------------------------------------------------------------------- persistence
def _merge_node_props(db: Database, target_id: str, node_key: str) -> dict[str, Any]:
    with db.session() as c:
        row = c.execute("SELECT properties_json FROM app_nodes WHERE target_id=? AND node_key=?",
                        (target_id, node_key)).fetchone()
    return dict(intelligence._jload(row["properties_json"], {}) if row else {})


def _operation_node(db: Database, target_id: str, method: str, route: str, *, source: str,
                    guards: list[str], file: str, line: int) -> str:
    method_u = method.upper()
    norm = discovery.normalize_path(route)
    op_key = intelligence._node_kind_key("operation", f"{method_u} {norm}")
    props = _merge_node_props(db, target_id, op_key)
    props.update({"method": method_u, "path": norm, "sourceRoute": route, "sourceFile": file,
                  "sourceLine": int(line), "sourceRouteObserved": True,
                  "securityRequired": bool(props.get("securityRequired")) or bool(set(guards) & {"auth", "role", "owner", "tenant"})})
    intelligence.upsert_node(db, target_id, op_key, "operation", f"{method_u} {norm}", props,
                             source=source, confidence="observed")
    return op_key


def _record_fact(db: Database, target_id: str, fact: dict[str, Any]) -> dict[str, Any]:
    file, line = str(fact["file"]), int(fact.get("line") or 0)
    language = str(fact.get("language") or "unknown")
    framework = str(fact.get("framework") or language)
    fkey = intelligence._node_kind_key("source_file", file)
    props_existing = _merge_node_props(db, target_id, fkey)
    props_existing.update({"language": language, "framework": framework})
    intelligence.upsert_node(db, target_id, fkey, "source_file", file, props_existing,
                             source="source", confidence="observed")

    fn_name = str(fact.get("function") or fact.get("route") or "handler")
    fn_key = intelligence._node_kind_key("source_function", f"{file}:{fn_name}@{line}")
    fn_props = {
        "file": file, "line": line, "endLine": fact.get("endLine") or line, "language": language,
        "framework": framework, "function": fn_name, "route": fact.get("route") or "",
        "method": fact.get("method") or "", "routeLine": fact.get("routeLine") or line,
        "isHandler": bool(fact.get("isHandler")), "guards": fact.get("guards") or [],
        "guardEvidence": fact.get("guardEvidence") or [], "allowedRoles": fact.get("allowedRoles") or [],
        "validation": fact.get("validation") or [], "validationEvidence": fact.get("validationEvidence") or [],
        "sinks": fact.get("sinks") or [], "sinkEvidence": fact.get("sinkEvidence") or [],
        "dbAccess": fact.get("dbAccess") or [], "models": fact.get("models") or [],
        "workflowConditions": fact.get("workflowConditions") or [],
        "inputs": fact.get("inputs") or [], "conditions": fact.get("conditions") or [],
        "sensitiveData": fact.get("sensitiveData") or [],
        "ownershipChecks": bool(fact.get("ownershipChecks")), "tenantChecks": bool(fact.get("tenantChecks")),
        "roleChecks": bool(fact.get("roleChecks")), "authChecks": bool(fact.get("authChecks")),
        "sourceLocation": f"{file}:{line}",
    }
    intelligence.upsert_node(db, target_id, fn_key, "source_function", fn_name, fn_props,
                             source="source", confidence="observed")
    intelligence.upsert_edge(db, target_id, fkey, fn_key, "defines",
                             properties={"line": line}, source="source", confidence="observed")

    route, method = str(fact.get("route") or ""), str(fact.get("method") or "")
    for g in fact.get("guards") or []:
        gk = intelligence._node_kind_key("guard", g)
        intelligence.upsert_node(db, target_id, gk, "guard", g, {"type": g}, source="source", confidence="observed")
        intelligence.upsert_edge(db, target_id, fn_key, gk, "guarded_by",
                                 properties={"file": file, "line": line, "scope": "function"},
                                 source="source", confidence="observed")

    for ve in fact.get("guardEvidence") or []:
        mw = str(ve.get("middleware") or "").strip()
        if mw:
            mk = intelligence._node_kind_key("middleware", mw)
            intelligence.upsert_node(db, target_id, mk, "middleware", mw,
                                     {"guardType": ve.get("type"), "file": file, "line": ve.get("line")},
                                     source="source", confidence="observed")
            intelligence.upsert_edge(db, target_id, fn_key, mk, "uses_middleware",
                                     properties={"line": ve.get("line")}, source="source", confidence="observed")
            gk = intelligence._node_kind_key("guard", str(ve.get("type")))
            intelligence.upsert_edge(db, target_id, mk, gk, "enforces_guard",
                                     source="source", confidence="inferred")

    for val in fact.get("validation") or []:
        vk = intelligence._node_kind_key("validator", val)
        intelligence.upsert_node(db, target_id, vk, "validator", val, {}, source="source", confidence="observed")
        intelligence.upsert_edge(db, target_id, fn_key, vk, "validates_with", source="source", confidence="observed")
    for sink in fact.get("sinks") or []:
        sk = intelligence._node_kind_key("sensitive_sink", sink)
        intelligence.upsert_node(db, target_id, sk, "sink", sink, {"kind": "sensitive"}, source="source", confidence="observed")
        intelligence.upsert_edge(db, target_id, fn_key, sk, "calls_sink", source="source", confidence="observed")
    for model in fact.get("models") or []:
        mk = intelligence._node_kind_key("data_model", model)
        intelligence.upsert_node(db, target_id, mk, "data_model", model, {}, source="source", confidence="inferred")
        intelligence.upsert_edge(db, target_id, fn_key, mk, "accesses_model", source="source", confidence="inferred")
    for sens in fact.get("sensitiveData") or []:
        sk = intelligence._node_kind_key("sensitive_data", sens)
        intelligence.upsert_node(db, target_id, sk, "sensitive_data", sens, {"field": sens},
                                 source="source", confidence="observed")
        intelligence.upsert_edge(db, target_id, fn_key, sk, "handles_sensitive_data", source="source", confidence="observed")

    new_fact = {**fact, "functionKey": fn_key, "fileKey": fkey}
    if not (route and method):
        return new_fact

    op_key = _operation_node(db, target_id, method, route, source="source",
                             guards=fact.get("guards") or [], file=file, line=line)
    # Merge source inputs/conditions into operation properties and persist condition/input graph nodes.
    op_props = _merge_node_props(db, target_id, op_key)
    src_inputs = conditions_mod.merge_inputs(op_props.get("inputs"), fact.get("inputs") or [])
    if src_inputs:
        op_props["inputs"] = src_inputs
    src_conditions = conditions_mod.merge_conditions(op_props.get("conditions"), fact.get("conditions") or [])
    if src_conditions:
        op_props["conditions"] = src_conditions
    if src_inputs or src_conditions:
        intelligence.upsert_node(db, target_id, op_key, "operation", f"{method.upper()} {discovery.normalize_path(route)}",
                                 op_props, source="source", confidence="observed")
        for _inp in fact.get("inputs") or []:
            conditions_mod.persist_input(db, target_id, _inp, operation_key=op_key)
        for _cnd in fact.get("conditions") or []:
            conditions_mod.persist_condition(db, target_id, _cnd, operation_key=op_key,
                                             source_entity_key=fn_key)
    intelligence.upsert_edge(db, target_id, fn_key, op_key, "handles_operation",
                             properties={"route": route, "method": method.upper(), "line": line},
                             source="source", confidence="observed")

    ctrl_key = intelligence._node_kind_key("controller", file)
    intelligence.upsert_node(db, target_id, ctrl_key, "controller", file,
                             {"language": language, "framework": framework}, source="source", confidence="observed")
    intelligence.upsert_edge(db, target_id, fkey, ctrl_key, "declares_controller", source="source", confidence="observed")
    intelligence.upsert_edge(db, target_id, ctrl_key, fn_key, "contains", source="source", confidence="observed")
    intelligence.upsert_edge(db, target_id, ctrl_key, op_key, "handles_operation",
                             properties={"function": fn_name, "line": line}, source="source", confidence="observed")

    for g in fact.get("guards") or []:
        gk = intelligence._node_kind_key("guard", g)
        intelligence.upsert_edge(db, target_id, op_key, gk, "guarded_by",
                                 properties={"file": file, "line": line}, source="source", confidence="observed")
    for ve in fact.get("guardEvidence") or []:
        mw = str(ve.get("middleware") or "").strip()
        if mw:
            mk = intelligence._node_kind_key("middleware", mw)
            intelligence.upsert_edge(db, target_id, op_key, mk, "uses_middleware",
                                     properties={"line": ve.get("line")}, source="source", confidence="observed")
    for val in fact.get("validation") or []:
        vk = intelligence._node_kind_key("validator", val)
        intelligence.upsert_edge(db, target_id, op_key, vk, "validates_input",
                                 properties={"file": file, "line": line}, source="source", confidence="observed")
    for cond in fact.get("workflowConditions") or []:
        text_c = str(cond.get("condition") or "")[:180]
        ck = intelligence._node_kind_key("condition", f"{file}:{cond.get('line')}:{text_c[:80]}")
        intelligence.upsert_node(db, target_id, ck, "condition", text_c,
                                 {"condition": text_c, "line": cond.get("line"), "file": file},
                                 source="source", confidence="observed")
        intelligence.upsert_edge(db, target_id, op_key, ck, "enforces_condition",
                                 properties={"line": cond.get("line")}, source="source", confidence="observed")
    for sens in fact.get("sensitiveData") or []:
        sk = intelligence._node_kind_key("sensitive_data", sens)
        intelligence.upsert_edge(db, target_id, fn_key, sk, "handles_sensitive_data", source="source", confidence="observed")
        intelligence.upsert_edge(db, target_id, op_key, sk, "handles_sensitive_data",
                                 properties={"file": file, "line": line}, source="source", confidence="observed")
    for sink in fact.get("sinks") or []:
        sk = intelligence._node_kind_key("sensitive_sink", sink)
        intelligence.upsert_edge(db, target_id, op_key, sk, "source_to_sink",
                                 properties={"file": file, "line": line}, source="source", confidence="observed")
    new_fact.update({"operationKey": op_key, "controllerKey": ctrl_key, "normalizedRoute": discovery.normalize_path(route)})
    return new_fact


def _detect_python_framework(text: str) -> str:
    low = text.lower()
    if "fastapi" in low or "apirouter" in low or "depends(" in low:
        return "fastapi"
    if "flask" in low or "blueprint" in low or "@app.route" in low:
        return "flask"
    if "django" in low or "urlpatterns" in low:
        return "django"
    return "python-web"


def analyze_source_files(db: Database, target_id: str, files: list[dict[str, Any]]) -> dict[str, Any]:
    """Analyze source files (path/content) and persist traceable graph nodes/edges/facts."""
    intelligence.ensure_schema(db)
    all_facts: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    frameworks: dict[str, int] = {}
    analyzed_files = 0
    for f in files:
        if not isinstance(f, dict):
            continue
        path = str(f.get("path") or "unknown")
        text = str(f.get("content") or "")
        lang = str(f.get("language") or "").lower()
        ext = Path(path).suffix.lower()
        if not lang:
            lang = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "typescript",
                    ".tsx": "typescript", ".java": "java", ".php": "php"}.get(ext, "unknown")
        if lang == "py":
            lang = "python"
        analyzed_files += 1
        try:
            if lang == "python":
                facts = _analyze_python(path, text, _detect_python_framework(text))
            elif lang in ("javascript", "typescript", "java", "php"):
                facts = _analyze_structural(path, text, lang)
            else:
                facts = []
                errors.append({"file": path, "reason": f"unsupported language '{lang}'"})
        except Exception as exc:  # parser failure is recorded, never silently treated as clean
            facts = []
            errors.append({"file": path, "reason": f"{type(exc).__name__}: {exc}"[:300]})
        for fact in facts:
            if fact.get("framework"):
                frameworks[str(fact["framework"])] = frameworks.get(str(fact["framework"]), 0) + 1
            all_facts.append(_record_fact(db, target_id, fact))
    intelligence.refresh_coverage(db, target_id)
    routes = [f for f in all_facts if f.get("route") and f.get("method")]
    stats = {
        "files": analyzed_files, "functions": len(all_facts), "routes": len(routes),
        "guardedRoutes": sum(1 for f in routes if f.get("guards")),
        "authGuardedRoutes": sum(1 for f in routes if f.get("authChecks")),
        "roleGuardedRoutes": sum(1 for f in routes if f.get("roleChecks")),
        "tenantGuardedRoutes": sum(1 for f in routes if f.get("tenantChecks")),
        "ownershipGuardedRoutes": sum(1 for f in routes if f.get("ownershipChecks")),
        "validatedRoutes": sum(1 for f in routes if f.get("validation")),
        "sinkRoutes": sum(1 for f in routes if f.get("sinks")),
        "sensitiveDataRoutes": sum(1 for f in routes if f.get("sensitiveData")),
        "workflowConditionRoutes": sum(1 for f in routes if f.get("workflowConditions")),
        "structuredInputCount": sum(len(f.get("inputs") or []) for f in routes),
        "structuredConditionCount": sum(len(f.get("conditions") or []) for f in routes),
        "conditionRoutes": sum(1 for f in routes if f.get("conditions")),
        "frameworks": frameworks, "errors": errors,
    }
    return {"targetId": target_id, "files": analyzed_files, "functions": len(all_facts),
            "routes": routes, "facts": all_facts, "stats": stats}


def correlate_source_analysis(db: Database, target_id: str, analysis: dict[str, Any]) -> dict[str, Any]:
    """Correlate analyzed source facts with runtime interactions and produce investigations
    for guard/runtime discrepancies and inventory gaps (deduplicated by operation)."""
    facts = analysis.get("facts") if isinstance(analysis, dict) else None
    if not facts:
        # allow passing persisted graph source facts when caller omitted raw analysis
        graph = intelligence.graph_payload(db, target_id)
        facts = [n["properties"] | {"file": n["properties"].get("file", ""), "line": n["properties"].get("line", 0)}
                 for n in graph["nodes"] if n["kind"] == "source_function" and (n["properties"] or {}).get("route")]
    facts_for_corr = [{**f, "source": "source_analysis"} for f in facts if f.get("route") and f.get("method")]
    corr = relationships.correlate_source_runtime(db, target_id, facts_for_corr)
    runtime_ints = discovery.list_interactions(db, target_id)
    runtime_ops = {f"{it['method']} {discovery.normalize_path(it['path'])}" for it in runtime_ints}
    source_ops = {f"{str(f['method']).upper()} {discovery.normalize_path(f['route'])}" for f in facts_for_corr}
    inventory_gaps = []
    for op in sorted(source_ops - runtime_ops):
        method, path = op.split(" ", 1)
        inv = intelligence.create_investigation(
            db, target_id, title=f"Source route without runtime observation: {op}", category="source_runtime",
            component=path, object_ref=path, weakness="Source defines route but no runtime interaction was observed",
            supporting_evidence=json.dumps({"operation": op, "inventory": "source_without_runtime"}),
            expected_secure="Runtime behavior matches documented source route",
            expected_vulnerable="Runtime guard/validation differs from source expectations",
            test_plan=f"Observe runtime {method} {path}", verification_criteria="Runtime evidence available",
            priority=50, confidence="low", info_gain=55, fingerprint=f"source-inventory|{op}",
            source="source-inventory")
        inventory_gaps.append({"type": "source_route_unobserved", "operation": op, "investigationId": inv["id"]})
    for op in sorted(runtime_ops - source_ops):
        method, path = op.split(" ", 1)
        inv = intelligence.create_investigation(
            db, target_id, title=f"Runtime route missing from source inventory: {op}", category="source_runtime",
            component=path, object_ref=path, weakness="Recorded runtime operation has no matching route in analyzed source",
            supporting_evidence=json.dumps({"operation": op, "inventory": "runtime_without_source",
                                            "sourceRoutes": len(source_ops), "runtimeOps": len(runtime_ops)}),
            expected_secure="Every runtime route corresponds to an audited source handler",
            expected_vulnerable="Undocumented runtime handler lacks source-visible guard",
            test_plan=f"Review runtime behavior for {method} {path} and locate source/controller",
            verification_criteria="Reachability/authorization proven against runtime",
            priority=65, confidence="low", info_gain=70, fingerprint=f"source-inventory|{op}",
            source="source-inventory")
        inventory_gaps.append({"type": "runtime_route_unmapped", "operation": op, "investigationId": inv["id"]})
    return {"correlation": corr, "inventoryGaps": inventory_gaps,
            "sourceRoutes": len(source_ops), "runtimeOps": len(runtime_ops),
            "matchedRoutes": len(source_ops & runtime_ops),
            "runtimeOnlyRoutes": len(runtime_ops - source_ops),
            "sourceOnlyRoutes": len(source_ops - runtime_ops)}


# --------------------------------------------------------------------------- combined investigations
def _parse_supporting(raw: str) -> dict[str, Any]:
    try:
        val = json.loads(raw or "")
        return val if isinstance(val, dict) else {"raw": str(val)}
    except Exception:
        return {"raw": str(raw or "")}


def _op_label(method: str, path: str) -> str:
    return f"{method.upper()} {discovery.normalize_path(path)}"


def _response_boundary_values(body: str) -> list[str]:
    try:
        obj = json.loads(body or "")
    except Exception:
        return []
    vals: list[str] = []

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                if str(k).lower() in {f.lower() for f in relationships.TENANT_FIELDS} and isinstance(v, (str, int)):
                    vals.append(str(v))
                elif isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(obj)
    return sorted(set(vals))


def build_combined_investigations(db: Database, target_id: str) -> dict[str, Any]:
    """Combine source, runtime, browser, identity, authorization, workflow and invariant
    evidence into deduplicated, traceable investigations. Never creates a hypothesis for an
    unknown policy alone; executable plans require a concrete observed contradiction."""
    intelligence.ensure_schema(db)
    graph = intelligence.graph_payload(db, target_id)
    nodes = {n["key"]: n for n in graph["nodes"]}
    profiles = {p["name"]: p for p in intelligence.list_identity_profiles(db, target_id)}
    interactions = discovery.list_interactions(db, target_id)
    invariants = intelligence.list_invariants(db, target_id)
    auth_model = relationships.build_authorization_model(db, target_id)

    # source facts/graph mapping
    source_by_op: dict[str, list[dict[str, Any]]] = {}
    for e in graph["edges"]:
        if e["relation"] != "handles_operation":
            continue
        fn = nodes.get(e["from"])
        op = nodes.get(e["to"])
        if not fn or not op or fn["kind"] not in ("source_function", "controller"):
            continue
        props = fn["properties"] or {}
        if fn["kind"] == "source_function" and props.get("route"):
            source_by_op.setdefault(op["key"], []).append(props)
    guards_by_op: dict[str, list[str]] = {}
    for e in graph["edges"]:
        if e["relation"] == "guarded_by":
            guards_by_op.setdefault(e["from"], []).append(str(e["to"]).split(":", 1)[-1])

    op_by_label: dict[str, str] = {}
    for n in graph["nodes"]:
        if n["kind"] == "operation":
            p = n["properties"] or {}
            if p.get("method") and p.get("path"):
                op_by_label[_op_label(str(p["method"]), str(p["path"]))] = n["key"]
    interactions_by_op: dict[str, list[dict[str, Any]]] = {}
    for it in interactions:
        key = _op_label(it["method"], it["path"])
        interactions_by_op.setdefault(key, []).append(it)

    # ensure base source/runtime discrepancy hypotheses exist (fingerprint-deduped)
    facts_for_base = []
    for op_key, props_list in source_by_op.items():
        op = nodes.get(op_key, {})
        op_props = op.get("properties") or {}
        for sp in props_list:
            facts_for_base.append({
                "file": sp.get("file"), "line": sp.get("line"),
                "route": sp.get("route") or op_props.get("path"),
                "method": sp.get("method") or op_props.get("method"),
                "guards": sp.get("guards") or [], "allowedRoles": sp.get("allowedRoles") or [],
                "validation": sp.get("validation") or [], "sinks": sp.get("sinks") or [],
                "sensitiveData": sp.get("sensitiveData") or [], "source": "source_analysis"})
    if facts_for_base:
        relationships.correlate_source_runtime(db, target_id, facts_for_base)

    policies = auth_model.get("operationPolicies") or {}
    documented_resources = auth_model.get("resources") or {}
    invs = intelligence.list_investigations(db, target_id)

    def evidence_for(op_key: str, op_label: str) -> dict[str, Any]:
        ops = nodes.get(op_key, {})
        op_props = ops.get("properties") or {}
        src_list = source_by_op.get(op_key, [])
        src = src_list[0] if src_list else {}
        ints = interactions_by_op.get(op_label, [])
        browser_ints = [it for it in ints if (it.get("source") == "browser" or it.get("sequence_id"))]
        workflow = {}
        if op_props.get("workflow") or op_props.get("fromState") or op_props.get("toState"):
            workflow = {"name": op_props.get("workflow") or "", "fromState": op_props.get("fromState") or "",
                        "toState": op_props.get("toState") or "", "allowedRoles": op_props.get("allowedRoles") or [],
                        "preconditions": op_props.get("preconditions") or []}
        return {
            "operation": op_label,
            "source": {"file": src.get("file"), "line": src.get("line"), "guards": src.get("guards") or [],
                       "allowedRoles": src.get("allowedRoles") or [], "validation": src.get("validation") or [],
                       "sinks": src.get("sinks") or [], "sensitiveData": src.get("sensitiveData") or [],
                       "workflowConditions": src.get("workflowConditions") or []} if src else {},
            "runtime": [{"interactionId": it["id"], "identity": it.get("identity") or "anonymous",
                         "status": it.get("status"), "source": it.get("source") or "observation",
                         "path": it.get("path")} for it in ints[:8]],
            "browser": [{"interactionId": it["id"], "sequenceId": it.get("sequence_id") or "",
                         "uiAction": it.get("ui_action") or "", "uiState": it.get("ui_state") or "",
                         "routeUrl": it.get("route_url") or ""} for it in browser_ints[:6]],
            "identity": [{"profile": it.get("identity"), "role": (profiles.get(it.get("identity")) or {}).get("role", ""),
                          "tenant": (profiles.get(it.get("identity")) or {}).get("tenant", "")}
                         for it in ints if it.get("identity")][:4],
            "authorization": {"policyKnown": op_label in policies,
                              "allowedRoles": (op_props.get("allowedRoles") or []),
                              "guards": sorted(set(guards_by_op.get(op_key, [])))},
            "workflow": workflow,
            "invariants": [i["id"] for i in invariants if op_label.lower().replace(" ", "") in (str(i.get("scope") or "") + str(i.get("statement") or "")).lower().replace(" ", "")][:3],
        }

    combined: list[dict[str, Any]] = []
    enriched_ids: set[str] = set()

    def sources_present(ev: dict[str, Any]) -> list[str]:
        out = []
        if ev.get("source"): out.append("source")
        if ev.get("runtime"): out.append("runtime")
        if ev.get("browser"): out.append("browser")
        if ev.get("identity"): out.append("identity")
        if (ev.get("authorization") or {}).get("policyKnown") or (ev.get("authorization") or {}).get("guards"):
            out.append("authorization")
        if ev.get("workflow"): out.append("workflow")
        if ev.get("invariants"): out.append("invariant")
        return out

    # 1) Enrich source/runtime discrepancy investigations with all available evidence sources.
    invs = intelligence.list_investigations(db, target_id)
    for inv in invs:
        if inv["category"] != "source_runtime" or "discrepancy" not in inv["title"].lower():
            continue
        obj = str(inv.get("objectRef") or inv.get("component") or "")
        method = "GET"
        for cand_method in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            if inv["title"].startswith(f"Source/runtime discrepancy") and f"{cand_method} " in inv["title"]:
                method = cand_method
                break
        # locate matching operation by object_ref + title
        op_key = None
        for label, key in op_by_label.items():
            m, p = label.split(" ", 1)
            if m == method and (p == discovery.normalize_path(obj) or p in inv["title"] or str(nodes[key]["properties"].get("sourceRoute", "")) in inv["title"] or p in (inv.get("component") or "")):
                if label in inv["title"] or p == discovery.normalize_path(obj):
                    op_key = key
                    break
        if not op_key:
            continue
        label = f"{method} {(nodes[op_key]['properties'] or {}).get('path')}"
        ev = evidence_for(op_key, label)
        srcs = sources_present(ev)
        if len(srcs) >= 2:
            ok = relationships.enrich_investigation_evidence(db, inv["id"], srcs, ev)
            enriched_ids.add(inv["id"])
            combined.append({"type": "source_runtime", "investigationId": inv["id"], "operation": label,
                             "evidenceSources": srcs, "enriched": ok})

    # 2) Documented tenant/ownership policy contradicted by observed cross-tenant runtime response.
    for label, policy in policies.items():
        if not isinstance(policy, dict):
            continue
        tenant_scoped = bool(policy.get("tenantScoped"))
        ownership_req = str(policy.get("ownership") or policy.get("ownershipRequired") or "").lower()
        if not tenant_scoped and ownership_req not in ("owner", "ownership"):
            continue
        op_key = op_by_label.get(label)
        if not op_key:
            continue
        props = nodes[op_key]["properties"] or {}
        method, path = label.split(" ", 1)
        op_source = source_by_op.get(op_key, [])
        source_guards = set(op_source[0].get("guards") or []) if op_source else set()
        for it in interactions_by_op.get(label, []):
            if not (it.get("status") and 200 <= int(it["status"]) < 300):
                continue
            ident = it.get("identity") or ""
            prof = profiles.get(ident) or {}
            tenant = str(prof.get("tenant") or "")
            if not ident or not tenant:
                continue
            boundary_vals = _response_boundary_values(it.get("response_excerpt") or "")
            if not boundary_vals or tenant in boundary_vals:
                continue
            kind = "tenant" if tenant_scoped else "ownership"
            if kind == "tenant" and not any(v != tenant for v in boundary_vals):
                continue
            ev = evidence_for(op_key, label)
            ev["authorization"].update({"policyKnown": True, "tenantScoped": tenant_scoped,
                                        "ownership": ownership_req, "documentedSource": "authorization-policy"})
            ev["boundary"] = {"callerTenant": tenant, "observedValues": boundary_vals, "kind": kind}
            ev["sourcePolicyGap"] = bool(source_guards) and not (source_guards & {"tenant", "owner"})
            srcs = sources_present(ev)
            if ev["sourcePolicyGap"]:
                srcs.append("source_policy_gap")
            fp = f"combined-policy-boundary|{method}|{discovery.normalize_path(path)}|{kind}"
            impact = ({"type": "tenant_boundary_violation", "callerTenant": tenant,
                       "fields": list(relationships.TENANT_FIELDS)}
                      if kind == "tenant" else
                      {"type": "ownership_boundary_violation", "callerOwner": ident,
                       "fields": ["owner", "ownerId", "owner_id", "user", "userId"]})
            inv = intelligence.create_investigation(
                db, target_id,
                title=f"Combined policy/runtime {kind} boundary violation on {label} by {ident}",
                category="authorization", component=path, identity=ident, object_ref=path,
                weakness=(f"Documented {kind} policy requires isolation for {label}, but response for identity "
                          f"'{ident}' (tenant={tenant}) contained boundary values {boundary_vals}"
                          + ("; source handler lacks tenant/owner guard" if ev["sourcePolicyGap"] else "")),
                supporting_evidence=json.dumps({"evidenceSources": srcs, "combinedEvidence": ev})[:3900],
                expected_secure=f"Caller tenant {tenant} cannot read/modify another tenant's resource",
                expected_vulnerable="Response exposes a resource belonging to another tenant",
                test_plan=f"Replay {it['path']} as identity {ident} and compare tenant boundary",
                verification_criteria="Observed response persists on replay and contains foreign boundary value",
                priority=88, confidence="high", info_gain=85,
                fingerprint=fp, source="combined-evidence", plan_source="auto",
                plan={"kind": "http_sequence", "replay": True, "timeoutSeconds": 10,
                      "impact": impact,
                      "steps": [{"name": "action", "identity": ident, "method": method, "path": it["path"],
                                 "expect_secure": {"status_in": [401, 403, 404]}}]})
            relationships.enrich_investigation_evidence(db, inv["id"], srcs, ev)
            combined.append({"type": f"{kind}_boundary", "investigationId": inv["id"], "operation": label,
                             "identity": ident, "evidenceSources": srcs})

    # 3) Enrich workflow/business-logic investigations with source + browser evidence when available.
    invs = intelligence.list_investigations(db, target_id)
    for inv in invs:
        if inv["category"] != "business_logic":
            continue
        title = inv["title"]
        matched_key = None
        for label, key in op_by_label.items():
            if label in title:
                matched_key = key
                label_hit = label
                break
        if not matched_key:
            continue
        props = nodes[matched_key]["properties"] or {}
        if not (props.get("workflow") or props.get("fromState") or props.get("toState")):
            continue
        ev = evidence_for(matched_key, label_hit)
        if not ev.get("source"):
            continue
        srcs = sources_present(ev)
        if len(srcs) >= 3:
            relationships.enrich_investigation_evidence(db, inv["id"], srcs, ev)
            enriched_ids.add(inv["id"])
            combined.append({"type": "workflow_evidence", "investigationId": inv["id"],
                             "operation": label_hit, "evidenceSources": srcs})

    # dedupe summary entries from repeated observations of the same contradiction
    unique: dict[tuple[Any, ...], dict[str, Any]] = {}
    for item in combined:
        key = (item.get("type"), item.get("investigationId"), item.get("operation"))
        if key not in unique:
            unique[key] = item
        else:
            merged = sorted(set(unique[key].get("evidenceSources") or []) | set(item.get("evidenceSources") or []))
            unique[key]["evidenceSources"] = merged
    items = list(unique.values())
    unique_inv_ids = {c.get("investigationId") for c in items}
    created_types = {"tenant_boundary", "ownership_boundary", "source_runtime"}
    return {"targetId": target_id, "combined": items, "count": len(items),
            "enriched": len(unique_inv_ids),
            "created": len({c.get("investigationId") for c in items if c.get("type") in created_types}),
            "evidenceSourcesUnion": sorted({s for c in items for s in (c.get("evidenceSources") or [])})}
