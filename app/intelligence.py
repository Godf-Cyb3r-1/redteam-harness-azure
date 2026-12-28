"""Phase 2 discovery intelligence: identity profiles, application graph, structured
investigations, relationship-aware coverage and independent verification records.

Additive SQLite tables (created lazily with CREATE TABLE IF NOT EXISTS) so existing
production data and APIs remain untouched until these capabilities are used.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
from typing import Any

from .db import Database, now_iso

_OPS = ("get", "post", "put", "patch", "delete", "head", "options")
_WRITE_METHODS = {"post", "put", "patch", "delete"}
_AUTH_HINTS = ("auth", "login", "token", "session", "oauth", "key", "security")
_SCHEMA_READY: set[str] = set()
_SCHEMA_LOCK = threading.Lock()


def _jdump(value: Any) -> str:
    return json.dumps(value if value is not None else {}, ensure_ascii=False, default=str)


def _jload(raw: Any, default: Any) -> Any:
    try:
        out = json.loads(raw) if raw else default
    except Exception:
        return default
    return out if isinstance(out, type(default)) else default


def ensure_schema(db: Database) -> None:
    key = str(getattr(db, "path", "default"))
    if key in _SCHEMA_READY:
        return
    with _SCHEMA_LOCK:
        if key in _SCHEMA_READY:
            return
        _ensure_schema_uncached(db)
        _SCHEMA_READY.add(key)


def _ensure_schema_uncached(db: Database) -> None:
    with db.session() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS identity_profiles (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              target_id TEXT NOT NULL,
              name TEXT NOT NULL,
              role TEXT NOT NULL DEFAULT '',
              tenant TEXT NOT NULL DEFAULT '',
              headers_json TEXT NOT NULL DEFAULT '{}',
              cookies_json TEXT NOT NULL DEFAULT '{}',
              notes TEXT NOT NULL DEFAULT '',
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              UNIQUE(target_id, name)
            );
            CREATE INDEX IF NOT EXISTS idx_identity_profiles_target ON identity_profiles(target_id);

            CREATE TABLE IF NOT EXISTS app_nodes (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              target_id TEXT NOT NULL,
              node_key TEXT NOT NULL,
              kind TEXT NOT NULL,
              name TEXT NOT NULL DEFAULT '',
              properties_json TEXT NOT NULL DEFAULT '{}',
              source TEXT NOT NULL DEFAULT 'manual',
              confidence TEXT NOT NULL DEFAULT 'observed',
              evidence_action_id INTEGER,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              UNIQUE(target_id, node_key)
            );
            CREATE INDEX IF NOT EXISTS idx_app_nodes_target_kind ON app_nodes(target_id, kind);

            CREATE TABLE IF NOT EXISTS app_edges (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              target_id TEXT NOT NULL,
              src_key TEXT NOT NULL,
              dst_key TEXT NOT NULL,
              relation TEXT NOT NULL,
              properties_json TEXT NOT NULL DEFAULT '{}',
              source TEXT NOT NULL DEFAULT 'manual',
              confidence TEXT NOT NULL DEFAULT 'observed',
              evidence_action_id INTEGER,
              created_at TEXT NOT NULL,
              UNIQUE(target_id, src_key, dst_key, relation)
            );
            CREATE INDEX IF NOT EXISTS idx_app_edges_target ON app_edges(target_id, src_key);

            CREATE TABLE IF NOT EXISTS investigations (
              id TEXT PRIMARY KEY,
              target_id TEXT NOT NULL,
              fingerprint TEXT NOT NULL,
              title TEXT NOT NULL,
              category TEXT NOT NULL,
              component TEXT NOT NULL DEFAULT '',
              identity TEXT NOT NULL DEFAULT '',
              object_ref TEXT NOT NULL DEFAULT '',
              weakness TEXT NOT NULL DEFAULT '',
              supporting_evidence TEXT NOT NULL DEFAULT '',
              assumptions_json TEXT NOT NULL DEFAULT '[]',
              expected_secure TEXT NOT NULL DEFAULT '',
              expected_vulnerable TEXT NOT NULL DEFAULT '',
              test_plan TEXT NOT NULL DEFAULT '',
              verification_criteria TEXT NOT NULL DEFAULT '',
              priority INTEGER NOT NULL DEFAULT 50,
              confidence TEXT NOT NULL DEFAULT 'low',
              info_gain INTEGER NOT NULL DEFAULT 50,
              status TEXT NOT NULL DEFAULT 'open',
              history_json TEXT NOT NULL DEFAULT '[]',
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              UNIQUE(target_id, fingerprint)
            );
            CREATE INDEX IF NOT EXISTS idx_investigations_target ON investigations(target_id, status, priority);

            CREATE TABLE IF NOT EXISTS verification_records (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              target_id TEXT NOT NULL,
              investigation_id TEXT NOT NULL,
              expected_behavior TEXT NOT NULL DEFAULT '',
              actual_behavior TEXT NOT NULL DEFAULT '',
              assertion_passed INTEGER,
              reproducible INTEGER NOT NULL DEFAULT 0,
              artifact_hash TEXT NOT NULL DEFAULT '',
              status TEXT NOT NULL,
              reason TEXT NOT NULL DEFAULT '',
              evidence_json TEXT NOT NULL DEFAULT '{}',
              created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_verification_inv ON verification_records(investigation_id);

            CREATE TABLE IF NOT EXISTS coverage_cells (
              target_id TEXT NOT NULL,
              dimension TEXT NOT NULL,
              entity_key TEXT NOT NULL,
              status TEXT NOT NULL DEFAULT 'discovered',
              detail TEXT NOT NULL DEFAULT '',
              updated_at TEXT NOT NULL,
              PRIMARY KEY(target_id, dimension, entity_key)
            );
            """
        )


def _target_id_b64(value: Any) -> str:
    return str(value or "").strip()


# ------------------------------------------------------------------ identity profiles
def add_identity_profile(db: Database, target_id: str, name: str, *, role: str = "",
                         tenant: str = "", headers: dict[str, str] | None = None,
                         cookies: dict[str, str] | None = None, notes: str = "") -> dict[str, Any]:
    ensure_schema(db)
    tid, nm = _target_id_b64(target_id), str(name or "").strip()[:120]
    if not tid or not nm:
        raise ValueError("target_id and name are required")
    headers = {str(k): str(v) for k, v in (headers or {}).items()}
    cookies = {str(k): str(v) for k, v in (cookies or {}).items()}
    ts = now_iso()
    with db.session() as c:
        c.execute(
            """INSERT INTO identity_profiles(target_id,name,role,tenant,headers_json,cookies_json,notes,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?)
               ON CONFLICT(target_id,name) DO UPDATE SET role=excluded.role, tenant=excluded.tenant,
                 headers_json=excluded.headers_json, cookies_json=excluded.cookies_json,
                 notes=excluded.notes, updated_at=excluded.updated_at""",
            (tid, nm, str(role or "")[:80], str(tenant or "")[:120], _jdump(headers), _jdump(cookies),
             str(notes or "")[:1000], ts, ts),
        )
        row = c.execute("SELECT * FROM identity_profiles WHERE target_id=? AND name=?", (tid, nm)).fetchone()
    return _profile_row(row)


def list_identity_profiles(db: Database, target_id: str) -> list[dict[str, Any]]:
    ensure_schema(db)
    with db.session() as c:
        rows = c.execute("SELECT * FROM identity_profiles WHERE target_id=? ORDER BY id", (target_id,)).fetchall()
    return [_profile_row(r) for r in rows]


def delete_identity_profile(db: Database, target_id: str, name: str) -> bool:
    ensure_schema(db)
    with db.session() as c:
        cur = c.execute("DELETE FROM identity_profiles WHERE target_id=? AND name=?", (target_id, name))
        return bool(cur.rowcount)


def _profile_row(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"], "targetId": row["target_id"], "name": row["name"], "role": row["role"],
        "tenant": row["tenant"], "headers": _jload(row["headers_json"], {}),
        "cookies": _jload(row["cookies_json"], {}), "notes": row["notes"],
        "createdAt": row["created_at"], "updatedAt": row["updated_at"],
    }


# ------------------------------------------------------------------ application graph
def upsert_node(db: Database, target_id: str, node_key: str, kind: str, name: str = "",
                properties: dict[str, Any] | None = None, *, source: str = "manual",
                confidence: str = "observed", evidence_action_id: int | None = None) -> None:
    ensure_schema(db)
    ts = now_iso()
    with db.session() as c:
        c.execute(
            """INSERT INTO app_nodes(target_id,node_key,kind,name,properties_json,source,confidence,evidence_action_id,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(target_id,node_key) DO UPDATE SET kind=excluded.kind, name=excluded.name,
                 properties_json=excluded.properties_json, source=excluded.source,
                 confidence=excluded.confidence, evidence_action_id=COALESCE(excluded.evidence_action_id, app_nodes.evidence_action_id),
                 updated_at=excluded.updated_at""",
            (target_id, node_key[:300], kind[:40], str(name or "")[:300], _jdump(properties or {}),
             str(source or "manual")[:60], str(confidence or "observed")[:30], evidence_action_id, ts, ts),
        )


def upsert_edge(db: Database, target_id: str, src_key: str, dst_key: str, relation: str,
                properties: dict[str, Any] | None = None, *, source: str = "manual",
                confidence: str = "observed", evidence_action_id: int | None = None) -> None:
    ensure_schema(db)
    ts = now_iso()
    with db.session() as c:
        c.execute(
            """INSERT INTO app_edges(target_id,src_key,dst_key,relation,properties_json,source,confidence,evidence_action_id,created_at)
               VALUES(?,?,?,?,?,?,?,?,?)
               ON CONFLICT(target_id,src_key,dst_key,relation) DO UPDATE SET properties_json=excluded.properties_json,
                 source=excluded.source, confidence=excluded.confidence,
                 evidence_action_id=COALESCE(excluded.evidence_action_id, app_edges.evidence_action_id)""",
            (target_id, src_key[:300], dst_key[:300], relation[:60], _jdump(properties or {}),
             str(source or "manual")[:60], str(confidence or "observed")[:30], evidence_action_id, ts),
        )


def _node_kind_key(kind: str, name: str) -> str:
    return f"{kind}:{re.sub(r'[^a-zA-Z0-9_.:/-]+', '_', name)[:280]}"


def ingest_openapi(db: Database, target_id: str, spec: dict[str, Any], *, source: str = "openapi",
                   evidence_action_id: int | None = None) -> dict[str, Any]:
    """Deterministically ingest an OpenAPI document into graph nodes/edges."""
    ensure_schema(db)
    spec = spec if isinstance(spec, dict) else {}
    info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
    comp_name = str(info.get("title") or target_id)
    comp_key = _node_kind_key("component", comp_name)
    upsert_node(db, target_id, comp_key, "component", comp_name,
                {"version": str(info.get("version") or ""), "openapi": str(spec.get("openapi") or "")},
                source=source, confidence="observed", evidence_action_id=evidence_action_id)
    schemes = ((spec.get("components") or {}).get("securitySchemes") or {}) if isinstance(spec.get("components"), dict) else {}
    auth_nodes: list[str] = []
    if isinstance(schemes, dict):
        for name, sch in schemes.items():
            if not isinstance(sch, dict):
                continue
            key = _node_kind_key("auth", str(name))
            auth_nodes.append(key)
            upsert_node(db, target_id, key, "auth", str(name),
                        {"type": sch.get("type"), "scheme": sch.get("scheme"), "in": sch.get("in")},
                        source=source, confidence="observed", evidence_action_id=evidence_action_id)
            upsert_edge(db, target_id, comp_key, key, "uses_auth", source=source, confidence="observed",
                        evidence_action_id=evidence_action_id)
    ops: list[str] = []
    resources: set[str] = set()
    paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        segs = [s for s in str(path).split("/") if s and not s.startswith("{")]
        resource_name = segs[-1] if segs else "/"
        if resource_name in ("api", "v1", "v2", "v3"):
            resource_name = segs[-2] if len(segs) > 1 else resource_name
        resource_key = _node_kind_key("resource", resource_name)
        if resource_key not in resources:
            resources.add(resource_key)
            upsert_node(db, target_id, resource_key, "resource", resource_name,
                        {"path": str(path)}, source=source, confidence="inferred",
                        evidence_action_id=evidence_action_id)
        for method, op in path_item.items():
            m = str(method).lower()
            if m not in _OPS or not isinstance(op, dict):
                continue
            op_key = _node_kind_key("operation", f"{m.upper()} {path}")
            params = []
            for p in [*(path_item.get("parameters") or []), *(op.get("parameters") or [])]:
                if isinstance(p, dict) and p.get("name"):
                    params.append({"name": p.get("name"), "in": p.get("in"), "required": bool(p.get("required"))})
            body_fields: list[str] = []
            rb = op.get("requestBody") if isinstance(op.get("requestBody"), dict) else {}
            try:
                schema = rb.get("content", {}).get("application/json", {}).get("schema", {})
                if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                    body_fields = list(schema["properties"].keys())[:40]
            except Exception:
                body_fields = []
            sec = op.get("security", spec.get("security"))
            props = {
                "method": m.upper(), "path": str(path), "operationId": str(op.get("operationId") or ""),
                "parameters": params, "bodyFields": body_fields,
                "securityRequired": bool(sec), "security": sec if isinstance(sec, list) else [],
                "responses": sorted([str(k) for k in (op.get("responses") or {}).keys()]) if isinstance(op.get("responses"), dict) else [],
                "workflow": bool(str(op.get("x-workflow") or path).lower().count("workflow")),
                "stateChange": m in _WRITE_METHODS,
            }
            upsert_node(db, target_id, op_key, "operation", f"{m.upper()} {path}", props,
                        source=source, confidence="observed", evidence_action_id=evidence_action_id)
            upsert_edge(db, target_id, comp_key, op_key, "exposes_operation", source=source,
                        confidence="observed", evidence_action_id=evidence_action_id)
            upsert_edge(db, target_id, op_key, resource_key, "operates_on", source=source,
                        confidence="inferred", evidence_action_id=evidence_action_id)
            if "{" in str(path):
                upsert_edge(db, target_id, op_key, resource_key, "addresses_object", source=source,
                            confidence="inferred", evidence_action_id=evidence_action_id)
            for auth_key in auth_nodes:
                if props["securityRequired"]:
                    upsert_edge(db, target_id, op_key, auth_key, "requires_auth", source=source,
                                confidence="inferred", evidence_action_id=evidence_action_id)
            ops.append(op_key)
    refresh_coverage(db, target_id)
    return {"component": comp_key, "operations": len(ops), "resources": len(resources), "authNodes": len(auth_nodes)}


def graph_payload(db: Database, target_id: str) -> dict[str, Any]:
    ensure_schema(db)
    with db.session() as c:
        nodes = c.execute("SELECT * FROM app_nodes WHERE target_id=? ORDER BY kind,node_key", (target_id,)).fetchall()
        edges = c.execute("SELECT * FROM app_edges WHERE target_id=? ORDER BY src_key,relation", (target_id,)).fetchall()
    return {
        "targetId": target_id,
        "nodes": [{"key": n["node_key"], "kind": n["kind"], "name": n["name"],
                   "properties": _jload(n["properties_json"], {}), "source": n["source"],
                   "confidence": n["confidence"], "evidenceActionId": n["evidence_action_id"],
                   "updatedAt": n["updated_at"]} for n in nodes],
        "edges": [{"from": e["src_key"], "to": e["dst_key"], "relation": e["relation"],
                   "properties": _jload(e["properties_json"], {}), "source": e["source"],
                   "confidence": e["confidence"], "evidenceActionId": e["evidence_action_id"]}
                  for e in edges],
        "coverage": coverage_summary(db, target_id),
    }


# ------------------------------------------------------------------ structured investigations
def _inv_id(target_id: str, fingerprint: str) -> str:
    h = hashlib.sha256(f"{target_id}:{fingerprint}".encode()).hexdigest()[:12]
    return f"inv-{h}"


def _upsert_investigation(db: Database, target_id: str, *, title: str, category: str,
                          component: str, identity: str, object_ref: str, weakness: str,
                          supporting_evidence: str, expected_secure: str, expected_vulnerable: str,
                          test_plan: str, verification_criteria: str, assumptions: list[str] | None = None,
                          priority: int = 50, confidence: str = "low", info_gain: int = 50,
                          fingerprint: str | None = None, source: str = "generator") -> dict[str, Any]:
    fp = fingerprint or hashlib.sha256(
        f"{category}|{component}|{identity}|{object_ref}|{weakness}".encode()
    ).hexdigest()[:24]
    inv_id = _inv_id(target_id, fp)
    ts = now_iso()
    with db.session() as c:
        existing = c.execute("SELECT * FROM investigations WHERE target_id=? AND fingerprint=?", (target_id, fp)).fetchone()
        if existing:
            return _inv_row(existing)
        c.execute(
            """INSERT INTO investigations(id,target_id,fingerprint,title,category,component,identity,object_ref,
               weakness,supporting_evidence,assumptions_json,expected_secure,expected_vulnerable,test_plan,
               verification_criteria,priority,confidence,info_gain,status,history_json,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (inv_id, target_id, fp, title[:400], category[:60], component[:300], identity[:200], object_ref[:300],
             weakness[:1000], supporting_evidence[:2000], _jdump(assumptions or []), expected_secure[:1000],
             expected_vulnerable[:1000], test_plan[:2000], verification_criteria[:1000], int(priority),
             confidence[:30], int(info_gain), "open", _jdump([{"at": ts, "event": "created", "source": source}]),
             ts, ts),
        )
        row = c.execute("SELECT * FROM investigations WHERE id=?", (inv_id,)).fetchone()
    return _inv_row(row)


def _inv_row(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"], "targetId": row["target_id"], "fingerprint": row["fingerprint"],
        "title": row["title"], "category": row["category"], "component": row["component"],
        "identity": row["identity"], "objectRef": row["object_ref"], "weakness": row["weakness"],
        "supportingEvidence": row["supporting_evidence"],
        "assumptions": _jload(row["assumptions_json"], []),
        "expectedSecure": row["expected_secure"], "expectedVulnerable": row["expected_vulnerable"],
        "testPlan": row["test_plan"], "verificationCriteria": row["verification_criteria"],
        "priority": row["priority"], "confidence": row["confidence"], "infoGain": row["info_gain"],
        "status": row["status"], "history": _jload(row["history_json"], []),
        "createdAt": row["created_at"], "updatedAt": row["updated_at"],
    }


def list_investigations(db: Database, target_id: str, *, status: str | None = None) -> list[dict[str, Any]]:
    ensure_schema(db)
    with db.session() as c:
        if status:
            rows = c.execute("SELECT * FROM investigations WHERE target_id=? AND status=? ORDER BY priority DESC, id",
                             (target_id, status)).fetchall()
        else:
            rows = c.execute("SELECT * FROM investigations WHERE target_id=? ORDER BY priority DESC, id",
                             (target_id,)).fetchall()
    return [_inv_row(r) for r in rows]


def generate_investigations(db: Database, target_id: str) -> list[dict[str, Any]]:
    """Deterministic, graph-driven hypothesis generation (Authorization, differential,
    business-logic/state, invariant and cross-component)."""
    graph = graph_payload(db, target_id)
    nodes = {n["key"]: n for n in graph["nodes"]}
    profiles = list_identity_profiles(db, target_id)
    edges_from = {}
    for e in graph["edges"]:
        edges_from.setdefault(e["from"], []).append(e)
    ops = [n for n in graph["nodes"] if n["kind"] == "operation"]
    generated: list[dict[str, Any]] = []
    seen_fp: set[str] = set()

    def add(**kwargs):
        fp = hashlib.sha256(
            f"{kwargs['title']}|{kwargs['category']}|{kwargs['component']}|{kwargs.get('identity','')}|"
            f"{kwargs.get('object_ref','')}|{kwargs['weakness']}".encode()
        ).hexdigest()[:24]
        if fp in seen_fp:
            return None
        seen_fp.add(fp)
        inv = _upsert_investigation(db, target_id, fingerprint=fp, **kwargs)
        generated.append(inv)
        return inv

    # 1) Object/operation authorization + IDOR + write business-logic/state hypotheses.
    for op in ops:
        props = op["properties"] or {}
        method = str(props.get("method") or "").upper()
        path = str(props.get("path") or "")
        params = props.get("parameters") or []
        body_fields = props.get("bodyFields") or []
        comp = next((e["to"] for e in graph["edges"] if e["from"] == op["key"] and e["relation"] == "exposes_operation"), "")
        resources = [e["to"] for e in edges_from.get(op["key"], []) if e["relation"] == "operates_on"]
        resource = resources[0] if resources else ""
        has_object = any((p.get("in") == "path") for p in params if isinstance(p, dict)) or "{" in path
        component_label = nodes.get(comp, {}).get("name") or comp or target_id
        evidence = f"Graph operation {method} {path} on component {component_label}"
        if method in ("GET", "POST", "PUT", "PATCH", "DELETE") and has_object:
            add(title=f"Object authorization bypass on {method} {path}", category="authorization",
                component=component_label, identity="(any authenticated identity / cross-tenant)",
                object_ref=resource or path, weakness="Operation accepts an object identifier; ownership/tenant/role enforcement must be checked.",
                supporting_evidence=evidence,
                expected_secure="A caller without ownership/role/tenant rights is denied or sees no protected data.",
                expected_vulnerable="A foreign or lower-privileged identity can read/modify/act on another tenant's/owner's object.",
                test_plan=f"Execute {method} {path} with two identities (different users/roles/tenants) and swap IDs/body fields; compare responses and state.",
                verification_criteria="HTTP status/body/state differs for unauthorized identity in a way that demonstrates protected access or change.",
                assumptions=["Path parameter identifies an ownership- or tenant-scoped object", "A valid identity/session can be supplied by the operator"],
                priority=85 if props.get("securityRequired") else 70, confidence="medium", info_gain=80)
        if method.lower() in _WRITE_METHODS:
            add(title=f"Business-logic/state-transition bypass on {method} {path}", category="business_logic",
                component=component_label, identity="(role/state matrix)",
                object_ref=resource or path,
                weakness="Write operation may omit a precondition, role check, quantity/amount validation or state transition guard.",
                supporting_evidence=evidence + f"; body fields={body_fields}",
                expected_secure="Invalid values/quantities and out-of-order transitions are rejected; role/state preconditions are enforced.",
                expected_vulnerable="Negative/manipulated values, mass-assigned fields or skipped workflow states alter protected business outcome.",
                test_plan=f"Send baseline valid {method} {path}; mutate body fields ({', '.join(body_fields[:8]) or 'schema fields'}), methods, content types and repeat/sequence requests; compare state and responses.",
                verification_criteria="A malformed/unauthorized request succeeds (2xx/state change) where 4xx/denial is required.",
                assumptions=["Endpoint mutates business state or accepts user-controlled values"],
                priority=75, confidence="medium", info_gain=75)
        # auth differential: securityRequired mismatch for same path
        if props.get("securityRequired") is False:
            add(title=f"Unauthenticated access differential on {method} {path}", category="differential",
                component=component_label, identity="anonymous", object_ref=resource or path,
                weakness="Operation declares no authentication requirement while sibling operations on the same resource do.",
                supporting_evidence=evidence + " (OpenAPI security=false/absent)",
                expected_secure="Protected resource data/action is not available without required authentication.",
                expected_vulnerable="Anonymous request returns protected data or performs a privileged action.",
                test_plan=f"Call {method} {path} anonymously and compare with an authenticated call and sibling protected operations.",
                verification_criteria="Anonymous call succeeds with protected data/state change.",
                assumptions=["OpenAPI security declaration reflects intended auth policy"],
                priority=65, confidence="low", info_gain=65)

    # 2) Identity/role/tenant matrix hypotheses from profiles for sensitive operations.
    for prof in profiles[:12]:
        for op in ops:
            props = op["properties"] or {}
            method = str(props.get("method") or "").upper()
            path = str(props.get("path") or "")
            if not (props.get("securityRequired") or method.lower() in _WRITE_METHODS):
                continue
            comp = next((e["to"] for e in graph["edges"] if e["from"] == op["key"] and e["relation"] == "exposes_operation"), "")
            component_label = nodes.get(comp, {}).get("name") or comp or target_id
            add(title=f"Role/tenant enforcement for {prof['name']} on {method} {path}",
                category="authorization", component=component_label,
                identity=f"{prof['name']} (role={prof['role'] or '?'}, tenant={prof['tenant'] or '?'})",
                object_ref=path,
                weakness=f"Identity context '{prof['name']}' may exceed its intended role/tenant permissions.",
                supporting_evidence=f"Profile role={prof['role']} tenant={prof['tenant']}; {method} {path}",
                expected_secure="Identity can only perform operations allowed by its role and tenant scope.",
                expected_vulnerable="Identity accesses another tenant's resource or executes a higher-privileged operation.",
                test_plan=f"Replay {method} {path} with profile '{prof['name']}' and compare against other role/tenant profiles.",
                verification_criteria="Cross-role or cross-tenant action/data succeeds unexpectedly.",
                assumptions=["Identity profile supplied by operator is authorized testing identity"],
                priority=80, confidence="medium", info_gain=70)

    # 3) Cross-component relationship hypothesis when an operation touches multiple resources/components.
    resource_ops: dict[str, list[dict[str, Any]]] = {}
    for op in ops:
        for e in edges_from.get(op["key"], []):
            if e["relation"] == "operates_on":
                resource_ops.setdefault(e["to"], []).append(op)
    for res, rops in resource_ops.items():
        methods = {str((o["properties"] or {}).get("method") or "").upper() for o in rops}
        if "GET" in methods and any(m.lower() in _WRITE_METHODS for m in methods):
            add(title=f"Cross-interface authorization consistency on {res.split(':',1)[-1]}",
                category="chain", component="multiple operations", identity="(role matrix)",
                object_ref=res,
                weakness="The same resource is exposed through multiple read/write operations; enforcement may differ across interfaces.",
                supporting_evidence=f"Resource {res} used by methods {sorted(methods)}",
                expected_secure="All operations enforce equivalent ownership/tenant/role policy for the shared resource.",
                expected_vulnerable="A weaker-protected operation (read or write) exposes or mutates the same object accessible via another interface.",
                test_plan="Compare authorization outcomes across every operation bound to this resource using the same identities/object IDs.",
                verification_criteria="Consistent identity obtains a resource/action via one interface that another interface denies.",
                assumptions=["Operations share the same underlying data object"],
                priority=70, confidence="medium", info_gain=70)
    refresh_coverage(db, target_id)
    return generated


# ------------------------------------------------------------------ verification
def verify_investigation(db: Database, investigation_id: str, *, expected_behavior: str,
                         actual_behavior: str, assertion_passed: bool | None = None,
                         reproducible: bool = False, artifact_hash: str = "",
                         evidence: dict[str, Any] | None = None, notes: str = "") -> dict[str, Any]:
    """Deterministic status classification from assertions, reproducibility and artifact hash.
    Never confirms from an LLM/claim alone: confirmed requires passed assertion + reproducibility
    + an evidence artifact hash."""
    ensure_schema(db)
    with db.session() as c:
        inv = c.execute("SELECT * FROM investigations WHERE id=?", (investigation_id,)).fetchone()
    if inv is None:
        raise ValueError(f"Investigation '{investigation_id}' not found")
    exp = str(expected_behavior or "").strip()
    act = str(actual_behavior or "").strip()
    if assertion_passed is None:
        assertion_passed = bool(exp and act and exp == act)
    hash_ok = bool(str(artifact_hash or "").strip())
    if assertion_passed is False or (exp and act and not assertion_passed):
        status = "rejected"
        reason = notes or "Observed behavior did not satisfy the expected vulnerable behavior assertion."
    elif assertion_passed and reproducible and hash_ok:
        status = "confirmed"
        reason = notes or "Independent reproduction passed deterministic assertion with evidence artifact hash."
    elif assertion_passed:
        status = "probable"
        reason = notes or "Assertion passed but reproduction or evidence artifact hash is missing."
    else:
        status = "inconclusive"
        reason = notes or "Insufficient evidence/assertion result to classify."
    ts = now_iso()
    with db.session() as c:
        c.execute(
            """INSERT INTO verification_records(target_id,investigation_id,expected_behavior,actual_behavior,
               assertion_passed,reproducible,artifact_hash,status,reason,evidence_json,created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (inv["target_id"], investigation_id, exp[:1500], act[:1500],
             None if assertion_passed is None else (1 if assertion_passed else 0),
             1 if reproducible else 0, str(artifact_hash or "")[:128], status, str(reason)[:1500],
             _jdump(evidence or {}), ts),
        )
        history = _jload(inv["history_json"], [])
        history.append({"at": ts, "event": f"verification:{status}", "reason": reason[:400]})
        c.execute("UPDATE investigations SET status=?, history_json=?, updated_at=? WHERE id=?",
                  (status, _jdump(history[-100:]), ts, investigation_id))
    refresh_coverage(db, inv["target_id"])
    return {"investigationId": investigation_id, "targetId": inv["target_id"], "status": status,
            "reason": reason, "assertionPassed": assertion_passed, "reproducible": bool(reproducible),
            "artifactHash": str(artifact_hash or ""), "verifiedAt": ts}


def verification_history(db: Database, investigation_id: str) -> list[dict[str, Any]]:
    ensure_schema(db)
    with db.session() as c:
        rows = c.execute("SELECT * FROM verification_records WHERE investigation_id=? ORDER BY id", (investigation_id,)).fetchall()
    return [{"id": r["id"], "expected": r["expected_behavior"], "actual": r["actual_behavior"],
             "assertionPassed": None if r["assertion_passed"] is None else bool(r["assertion_passed"]),
             "reproducible": bool(r["reproducible"]), "artifactHash": r["artifact_hash"],
             "status": r["status"], "reason": r["reason"], "evidence": _jload(r["evidence_json"], {}),
             "createdAt": r["created_at"]} for r in rows]


# ------------------------------------------------------------------ coverage intelligence
def refresh_coverage(db: Database, target_id: str) -> None:
    ensure_schema(db)
    ts = now_iso()
    with db.session() as c:
        nodes = c.execute("SELECT node_key,kind FROM app_nodes WHERE target_id=?", (target_id,)).fetchall()
        ops = c.execute("SELECT node_key,properties_json FROM app_nodes WHERE target_id=? AND kind='operation'", (target_id,)).fetchall()
        invs = c.execute("SELECT status,category FROM investigations WHERE target_id=?", (target_id,)).fetchall()
        profiles = c.execute("SELECT name,role,tenant FROM identity_profiles WHERE target_id=?", (target_id,)).fetchall()
        rows: dict[tuple[str, str], tuple[str, str]] = {}
        for n in nodes:
            if n["kind"] in ("operation", "resource", "component", "auth", "workflow", "object"):
                dim = {"operation": "operations", "resource": "resources", "component": "components",
                       "auth": "auth", "workflow": "workflows", "object": "objects"}.get(n["kind"], n["kind"])
                rows[(dim, n["node_key"])] = ("mapped", "graph node")
        for p in profiles:
            rows[("identities", p["name"])] = ("mapped", f"role={p['role']} tenant={p['tenant']}")
            if p["role"]:
                rows[("roles", p["role"])] = ("mapped", f"profile {p['name']}")
            if p["tenant"]:
                rows[("tenants", p["tenant"])] = ("mapped", f"profile {p['name']}")
        for inv in invs:
            status = inv["status"]
            cov = {"open": "mapped", "confirmed": "verified", "probable": "tested",
                   "inconclusive": "tested", "rejected": "tested"}.get(status, "mapped")
            rows[("hypotheses", inv["category"] or "uncategorized")] = (cov, f"status={status}")
            rows[("investigations", inv["category"] or "uncategorized")] = (cov, f"status={status}")
        # invariants covered by category generators
        cats = {i["category"] for i in invs}
        for cat in cats:
            rows[("invariants", cat)] = ("tested" if any(i["status"] in ("confirmed", "probable", "rejected") and i["category"] == cat for i in invs) else "mapped", "generated")
        for (dim, key), (status, detail) in rows.items():
            c.execute(
                """INSERT INTO coverage_cells(target_id,dimension,entity_key,status,detail,updated_at)
                   VALUES(?,?,?,?,?,?)
                   ON CONFLICT(target_id,dimension,entity_key) DO UPDATE SET status=excluded.status,
                     detail=excluded.detail, updated_at=excluded.updated_at""",
                (target_id, dim, key[:300], status, detail[:500], ts),
            )


def coverage_summary(db: Database, target_id: str) -> dict[str, Any]:
    ensure_schema(db)
    with db.session() as c:
        rows = c.execute("SELECT dimension,status,count(*) n FROM coverage_cells WHERE target_id=? GROUP BY dimension,status",
                         (target_id,)).fetchall()
    dims: dict[str, dict[str, int]] = {}
    for r in rows:
        dims.setdefault(r["dimension"], {})[r["status"]] = int(r["n"])
    return {"targetId": target_id, "dimensions": dims,
            "note": "Relationship/workflow/invariant coverage is tracked separately from asset counts."}


# ------------------------------------------------------------------ prompt context
def context_brief(db: Database, target_id: str) -> dict[str, Any]:
    """Compact context packet for agents (no raw secrets except declared testing profiles)."""
    ensure_schema(db)
    graph = graph_payload(db, target_id)
    invs = list_investigations(db, target_id)
    profiles = list_identity_profiles(db, target_id)
    return {
        "identityProfiles": [
            {"name": p["name"], "role": p["role"], "tenant": p["tenant"],
             "headers": p["headers"], "cookies": p["cookies"]}
            for p in profiles[:20]
        ],
        "graphSummary": {
            "nodes": len(graph["nodes"]),
            "edges": len(graph["edges"]),
            "operations": [{"method": n["properties"].get("method"), "path": n["properties"].get("path"),
                            "securityRequired": n["properties"].get("securityRequired")}
                           for n in graph["nodes"] if n["kind"] == "operation"][:60],
            "resources": [n["name"] for n in graph["nodes"] if n["kind"] == "resource"][:40],
        },
        "topInvestigations": [
            {k: inv.get(k) for k in ("id", "title", "category", "status", "priority", "expectedSecure",
                                     "expectedVulnerable", "testPlan", "verificationCriteria")}
            for inv in invs if inv["status"] in ("open", "inconclusive", "probable")
        ][:25],
        "coverage": coverage_summary(db, target_id),
    }
