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
_SCHEMA_LOCK = threading.Lock()
LATEST_SCHEMA_VERSION = 7


def open_db_connection(db: Database):
    return db.session()


def ensure_schema(db: Database) -> None:
    """Versioned idempotent migrations tracked in schema_migrations.

    No process-level ready cache: every call inspects the DB's migration version, so a
    replaced/recreated database or a newer process always runs pending migrations.
    """
    with _SCHEMA_LOCK:
        with db.session() as c:
            c.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations ("
                "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, description TEXT NOT NULL DEFAULT '')"
            )
        with db.session() as c:
            row = c.execute("SELECT COALESCE(MAX(version),0) AS v FROM schema_migrations").fetchone()
        current = int(row["v"] if row is not None else 0)
        if current >= LATEST_SCHEMA_VERSION:
            return
        for version, desc, fn in _MIGRATIONS:
            if version <= current:
                continue
            fn(db)
            with db.session() as c:
                c.execute(
                    "INSERT OR IGNORE INTO schema_migrations(version, applied_at, description) VALUES(?,?,?)",
                    (version, now_iso(), desc),
                )


def _migration_v1(db: Database) -> None:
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


def _migration_v2(db: Database) -> None:
    with db.session() as c:
        cols = {r["name"] for r in c.execute("PRAGMA table_info(investigations)").fetchall()}
        if "plan_json" not in cols:
            c.execute("ALTER TABLE investigations ADD COLUMN plan_json TEXT NOT NULL DEFAULT '{}'")
        c.execute(
            """CREATE TABLE IF NOT EXISTS execution_runs (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              target_id TEXT NOT NULL,
              investigation_id TEXT NOT NULL,
              base_url TEXT NOT NULL,
              plan_json TEXT NOT NULL DEFAULT '{}',
              steps_json TEXT NOT NULL DEFAULT '[]',
              assertions_json TEXT NOT NULL DEFAULT '{}',
              replay_json TEXT NOT NULL DEFAULT '{}',
              artifact_manifest_json TEXT NOT NULL DEFAULT '[]',
              integrity_hash TEXT NOT NULL DEFAULT '',
              status TEXT NOT NULL DEFAULT 'completed',
              error TEXT NOT NULL DEFAULT '',
              executed_at TEXT NOT NULL
            )"""
        )
        c.execute("CREATE INDEX IF NOT EXISTS idx_execution_inv ON execution_runs(investigation_id)")


def _migration_v3(db: Database) -> None:
    with db.session() as c:
        cols = {r["name"] for r in c.execute("PRAGMA table_info(investigations)").fetchall()}
        for name, ddl in (("parent_id", "TEXT NOT NULL DEFAULT ''"), ("invariant_id", "TEXT NOT NULL DEFAULT ''"),
                          ("verification_status", "TEXT NOT NULL DEFAULT ''"),
                          ("plan_source", "TEXT NOT NULL DEFAULT 'none'")):
            if name not in cols:
                c.execute(f"ALTER TABLE investigations ADD COLUMN {name} {ddl}")
        c.execute("""CREATE TABLE IF NOT EXISTS invariants (
            id TEXT PRIMARY KEY, target_id TEXT NOT NULL, statement TEXT NOT NULL,
            source TEXT NOT NULL DEFAULT 'inferred', confidence TEXT NOT NULL DEFAULT 'medium',
            scope_json TEXT NOT NULL DEFAULT '{}', rule_json TEXT NOT NULL DEFAULT '{}',
            status TEXT NOT NULL DEFAULT 'candidate', created_at TEXT NOT NULL)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_invariants_target ON invariants(target_id)")


def _migration_v4(db: Database) -> None:
    with db.session() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS app_interactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, target_id TEXT NOT NULL, identity TEXT NOT NULL DEFAULT '',
            method TEXT NOT NULL, path TEXT NOT NULL, status INTEGER, request_body TEXT NOT NULL DEFAULT '',
            response_excerpt TEXT NOT NULL DEFAULT '', response_hash TEXT NOT NULL DEFAULT '',
            evidence_action_id INTEGER, source TEXT NOT NULL DEFAULT 'observation', created_at TEXT NOT NULL)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_interactions_target ON app_interactions(target_id, path)")
        c.execute("""CREATE TABLE IF NOT EXISTS context_tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT, target_id TEXT NOT NULL, investigation_id TEXT NOT NULL DEFAULT '',
            need TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued',
            attempts INTEGER NOT NULL DEFAULT 0, result TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS execution_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT, target_id TEXT NOT NULL, investigation_id TEXT NOT NULL,
            requested_by TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'queued',
            attempts INTEGER NOT NULL DEFAULT 0, execution_id INTEGER, error TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")
        cols = {r["name"] for r in c.execute("PRAGMA table_info(invariants)").fetchall()}
        if "evidence_json" not in cols:
            c.execute("ALTER TABLE invariants ADD COLUMN evidence_json TEXT NOT NULL DEFAULT '{}'")


def _migration_v5(db: Database) -> None:
    with db.session() as c:
        cols = {r["name"] for r in c.execute("PRAGMA table_info(app_interactions)").fetchall()}
        for name, ddl in (("sequence_id", "TEXT NOT NULL DEFAULT ''"), ("step_index", "INTEGER NOT NULL DEFAULT 0"),
                          ("ui_action", "TEXT NOT NULL DEFAULT ''"), ("ui_state", "TEXT NOT NULL DEFAULT ''"),
                          ("route_url", "TEXT NOT NULL DEFAULT ''")):
            if name not in cols:
                c.execute(f"ALTER TABLE app_interactions ADD COLUMN {name} {ddl}")
        c.execute("CREATE INDEX IF NOT EXISTS idx_interactions_seq ON app_interactions(target_id, sequence_id, step_index)")


def _migration_v6(db: Database) -> None:
    with db.session() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS browser_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, target_id TEXT NOT NULL,
            sequence_id TEXT NOT NULL DEFAULT '', step_index INTEGER NOT NULL DEFAULT 0,
            event_type TEXT NOT NULL, request_id TEXT NOT NULL DEFAULT '',
            method TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', status INTEGER,
            payload_json TEXT NOT NULL DEFAULT '{}', interaction_id INTEGER,
            evidence_action_id INTEGER, created_at TEXT NOT NULL)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_browser_events_seq ON browser_events(target_id, sequence_id, step_index)")


def _migration_v7(db: Database) -> None:
    with db.session() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS intel_records (
            id TEXT PRIMARY KEY, provider TEXT NOT NULL, record_type TEXT NOT NULL,
            source_id TEXT NOT NULL, source_url TEXT NOT NULL DEFAULT '', title TEXT NOT NULL DEFAULT '',
            published_at TEXT NOT NULL DEFAULT '', ingested_at TEXT NOT NULL,
            last_verified_at TEXT NOT NULL DEFAULT '', license TEXT NOT NULL DEFAULT '',
            usage_json TEXT NOT NULL DEFAULT '{}', confidence REAL NOT NULL DEFAULT 0.3,
            evidence_type TEXT NOT NULL DEFAULT 'normalized_import',
            source_status TEXT NOT NULL DEFAULT 'unknown', content_hash TEXT NOT NULL DEFAULT '',
            untrusted INTEGER NOT NULL DEFAULT 1, data_json TEXT NOT NULL DEFAULT '{}',
            normalized_text TEXT NOT NULL DEFAULT '',
            UNIQUE(provider, record_type, source_id))""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_intel_records_provider_type ON intel_records(provider, record_type)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_intel_records_status ON intel_records(provider, source_status)")
        c.execute("""CREATE TABLE IF NOT EXISTS intel_cache (
            provider TEXT NOT NULL, cache_key TEXT NOT NULL, response_json TEXT NOT NULL DEFAULT '{}',
            expires_at REAL NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT '',
            PRIMARY KEY(provider, cache_key))""")
        c.execute("""CREATE TABLE IF NOT EXISTS intel_sync_state (
            provider TEXT NOT NULL, stream TEXT NOT NULL, cursor INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'idle', last_synced_at TEXT NOT NULL DEFAULT '',
            metadata_json TEXT NOT NULL DEFAULT '{}', PRIMARY KEY(provider, stream))""")
        c.execute("""CREATE TABLE IF NOT EXISTS intel_feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT NOT NULL,
            investigation_id TEXT NOT NULL DEFAULT '', target_id TEXT NOT NULL DEFAULT '',
            record_ids_json TEXT NOT NULL DEFAULT '[]', feature_key TEXT NOT NULL DEFAULT '',
            pattern_key TEXT NOT NULL DEFAULT '', vulnerability_class TEXT NOT NULL DEFAULT '',
            outcome TEXT NOT NULL, created_at TEXT NOT NULL)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_intel_feedback_lookup ON intel_feedback(provider, pattern_key, feature_key)")


_MIGRATIONS = [
    (1, "identity profiles, app graph, investigations, coverage, verification records", _migration_v1),
    (2, "structured investigation plans and execution evidence records", _migration_v2),
    (3, "lifecycle/plan provenance, invariants and workflow intelligence", _migration_v3),
    (4, "interaction log, context tasks, execution queue, invariant evidence", _migration_v4),
    (5, "browser sequence/UI state fields for runtime workflow mining", _migration_v5),
    (6, "browser runtime event log for CDP/network observations and storage metadata", _migration_v6),
    (7, "normalized external intelligence records, cache, sync state, negative-outcome feedback", _migration_v7),
]


def _jdump(value: Any) -> str:
    return json.dumps(value if value is not None else {}, ensure_ascii=False, default=str)


def _jload(raw: Any, default: Any) -> Any:
    try:
        out = json.loads(raw) if raw else default
    except Exception:
        return default
    return out if isinstance(out, type(default)) else default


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
    from .discovery import normalize_path as _canon_op_path
    for raw_path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        path = _canon_op_path(str(raw_path))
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
            from . import conditions as _cond
            params = []
            for p in [*(path_item.get("parameters") or []), *(op.get("parameters") or [])]:
                if not isinstance(p, dict) or not p.get("name"):
                    continue
                pschema = p.get("schema") if isinstance(p.get("schema"), dict) else {}
                if not pschema and isinstance(p.get("content"), dict):
                    for _media in p["content"].values():
                        if isinstance(_media, dict) and isinstance(_media.get("schema"), dict):
                            pschema = _media["schema"]; break
                p_enum = pschema.get("enum") if isinstance(pschema.get("enum"), list) else p.get("enum")
                params.append({
                    "name": str(p.get("name")), "in": str(p.get("in") or "query"),
                    "required": bool(p.get("required")),
                    "type": pschema.get("type") or p.get("type") or "",
                    "enum": list(p_enum[:20]) if isinstance(p_enum, list) else [],
                    "default": pschema.get("default", p.get("default")),
                    "example": pschema.get("example", p.get("example")),
                    "description": str(p.get("description") or "")[:200],
                })
            body_fields: list[str] = []
            body_inputs: list[dict[str, Any]] = []
            rb = op.get("requestBody") if isinstance(op.get("requestBody"), dict) else {}
            try:
                content = rb.get("content", {}) if isinstance(rb.get("content"), dict) else {}
                media = content.get("application/json") or next((v for v in content.values() if isinstance(v, dict)), {})
                schema = media.get("schema", {}) if isinstance(media, dict) else {}
                if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                    required_names = set(str(x) for x in (schema.get("required") or []))
                    body_fields = list(schema["properties"].keys())[:40]
                    def _collect_body(props_obj: Any, prefix: str = "", depth: int = 0) -> None:
                        if not isinstance(props_obj, dict) or depth > 2 or len(body_inputs) >= 40:
                            return
                        for fname, fschema in list(props_obj.items())[:40]:
                            if len(body_inputs) >= 40:
                                break
                            fname = str(fname)
                            field_path = f"{prefix}.{fname}" if prefix else fname
                            fs = fschema if isinstance(fschema, dict) else {}
                            b_inp = _cond.normalize_input({
                                "field": field_path, "in": "body", "required": fname in required_names or "*" in required_names,
                                "type": fs.get("type") or "", "enum": fs.get("enum"),
                                "default": fs.get("default"), "example": fs.get("example"),
                                "source": source, "confidence": "documented",
                                "evidence": {"method": m.upper(), "path": str(path), "field": field_path,
                                             "source": source},
                            }, default_source=source, default_confidence="documented")
                            if b_inp is not None:
                                body_inputs.append(b_inp)
                            if isinstance(fs.get("properties"), dict):
                                _collect_body(fs["properties"], field_path, depth + 1)
                    _collect_body(schema["properties"])
            except Exception:
                body_fields = []
            sec = op.get("security", spec.get("security"))
            op_inputs: list[dict[str, Any]] = []
            for p in params:
                in_loc = p["in"] if p["in"] in _cond.INPUT_DIMENSIONS else "query"
                inp = _cond.normalize_input({
                    "field": p["name"], "in": in_loc, "required": p["required"],
                    "type": p["type"], "enum": p["enum"], "default": p["default"],
                    "example": p["example"], "description": p["description"],
                    "source": source, "confidence": "documented",
                    "evidence": {"method": m.upper(), "path": str(path), "parameter": p["name"],
                                 "in": p["in"], "source": source},
                }, default_source=source, default_confidence="documented")
                if inp is not None:
                    op_inputs.append(inp)
            op_inputs = _cond.merge_inputs(op_inputs, body_inputs)
            props = {
                "method": m.upper(), "path": str(path), "sourceRoute": str(raw_path),
                "operationId": str(op.get("operationId") or ""),
                "parameters": params, "bodyFields": body_fields, "bodySchema": body_inputs,
                "inputs": op_inputs,
                "securityRequired": bool(sec), "security": sec if isinstance(sec, list) else [],
                "responses": sorted([str(k) for k in (op.get("responses") or {}).keys()]) if isinstance(op.get("responses"), dict) else [],
                "workflow": bool(str(op.get("x-workflow") or path).lower().count("workflow")),
                "stateChange": m in _WRITE_METHODS,
            }
            upsert_node(db, target_id, op_key, "operation", f"{m.upper()} {path}", props,
                        source=source, confidence="observed", evidence_action_id=evidence_action_id)
            for _inp in op_inputs:
                _cond.persist_input(db, target_id, _inp, operation_key=op_key,
                                    evidence_action_id=evidence_action_id)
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
        "intelSummary": _intel_summary(db),
        "coverage": coverage_summary(db, target_id),
    }


def _intel_summary(db: Database) -> dict[str, Any]:
    try:
        from .intel_providers import sync as _intel_sync
        counts = _intel_sync.record_counts(db, "hexbrain")
        fb = _intel_sync.intel_feedback_summary(db, provider="hexbrain")
        return {"provider": "hexbrain", "records": counts["total"], "byType": counts["byType"],
                "lastVerifiedAt": counts["lastVerifiedAt"], "feedback": fb,
                "note": "External intelligence records are untrusted reference hypotheses; never confirmed findings."}
    except Exception:
        return {"provider": "hexbrain", "records": 0, "byType": {}}


def _browser_summary(db: Database, target_id: str) -> dict[str, Any]:
    try:
        with db.session() as c:
            rows = c.execute("SELECT sequence_id, event_type, payload_json FROM browser_events WHERE target_id=? ORDER BY id", (target_id,)).fetchall()
    except Exception:
        return {"events": 0, "sequences": 0, "storageKeys": []}
    seqs = {r["sequence_id"] for r in rows if r["sequence_id"]}
    keys = []
    for r in rows:
        if r["event_type"] == "storage":
            try:
                p = _jload(r["payload_json"], {})
            except Exception:
                p = {}
            if isinstance(p, dict) and p.get("key") and p["key"] not in keys:
                keys.append(str(p["key"]))
    return {"events": len(rows), "sequences": len(seqs), "storageKeys": keys[:20]}


# ------------------------------------------------------------------ structured investigations
def _inv_id(target_id: str, fingerprint: str) -> str:
    h = hashlib.sha256(f"{target_id}:{fingerprint}".encode()).hexdigest()[:12]
    return f"inv-{h}"


def _upsert_investigation(db: Database, target_id: str, *, title: str, category: str,
                          component: str = "", identity: str = "", object_ref: str = "", weakness: str = "",
                          supporting_evidence: str = "", expected_secure: str = "", expected_vulnerable: str = "",
                          test_plan: str = "", verification_criteria: str = "", assumptions: list[str] | None = None,
                          priority: int = 50, confidence: str = "low", info_gain: int = 50,
                          fingerprint: str | None = None, source: str = "generator",
                          plan: dict[str, Any] | None = None, plan_source: str | None = None,
                          parent_id: str = "", invariant_id: str = "") -> dict[str, Any]:
    fp = fingerprint or hashlib.sha256(
        f"{title}|{category}|{component}|{identity}|{object_ref}|{weakness}".encode()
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
               verification_criteria,priority,confidence,info_gain,status,history_json,plan_json,parent_id,invariant_id,plan_source,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (inv_id, target_id, fp, title[:400], category[:60], component[:300], identity[:200], object_ref[:300],
             weakness[:1000], supporting_evidence[:6000], _jdump(assumptions or []), expected_secure[:1000],
             expected_vulnerable[:1000], test_plan[:2000], verification_criteria[:1000], int(priority),
             confidence[:30], int(info_gain), "open", _jdump([{"at": ts, "event": "created", "source": source}]),
             _jdump(plan or {}), str(parent_id or ""), str(invariant_id or ""),
             str(plan_source or ("auto" if plan else "none")), ts, ts),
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
        "status": row["status"], "plan": _jload(row["plan_json"], {}),
        "parentId": row["parent_id"] if "parent_id" in row.keys() else "",
        "invariantId": row["invariant_id"] if "invariant_id" in row.keys() else "",
        "verificationStatus": row["verification_status"] if "verification_status" in row.keys() else "",
        "planSource": row["plan_source"] if "plan_source" in row.keys() else "none",
        "history": _jload(row["history_json"], []),
        "createdAt": row["created_at"], "updatedAt": row["updated_at"],
    }


def create_investigation(db: Database, target_id: str, **kwargs: Any) -> dict[str, Any]:
    """Public structured-investigation creator (used by agent actions/API/benchmark)."""
    ensure_schema(db)
    return _upsert_investigation(db, target_id, **kwargs)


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


def _auto_auth_plan(path: str, method: str, profiles: list[dict[str, Any]]) -> dict[str, Any]:
    if not profiles:
        return {}
    # Prefer a lower-privileged profile if one exists (generic role heuristic, not vuln-specific).
    low = next((p for p in profiles if str(p.get("role") or "").lower() in ("viewer", "guest", "user", "member", "readonly", "reader")), profiles[0])
    resolved_path = re.sub(r"\{[^}/]+\}", "1", str(path or "/"))
    return {
        "kind": "http_sequence",
        "replay": True,
        "steps": [{
            "name": "action", "identity": low["name"], "method": method, "path": resolved_path,
            "expect_secure": {"status_in": [401, 403, 404]},
        }],
    }


def generate_investigations(db: Database, target_id: str) -> list[dict[str, Any]]:
    """Deterministic, graph-driven hypothesis generation (Authorization, differential,
    business-logic/state, invariant and cross-component)."""
    from .discovery import normalize_path as _normalize_path
    from . import conditions as _cond_mod
    graph = graph_payload(db, target_id)
    nodes = {n["key"]: n for n in graph["nodes"]}
    profiles = list_identity_profiles(db, target_id)
    edges_from = {}
    for e in graph["edges"]:
        edges_from.setdefault(e["from"], []).append(e)
    ops = [n for n in graph["nodes"] if n["kind"] == "operation"]
    generated: list[dict[str, Any]] = []
    seen_fp: set[str] = set()
    # Avoid spawning duplicate generic hypotheses for operations already covered by a concrete
    # executable investigation (e.g. source/runtime discrepancy or combined-evidence boundary plan).
    covered_ops: set[str] = set()
    for _inv in list_investigations(db, target_id):
        if not (_inv.get("plan") or {}).get("steps"):
            continue
        _hay = f"{_inv.get('title') or ''} {_inv.get('object_ref') or _inv.get('objectRef') or ''} {_inv.get('component') or ''}".lower()
        for _op in ops:
            _p = _op.get("properties") or {}
            # Condition-bearing operations may carry deeper multi-condition evidence;
            # a simpler covered hypothesis must not suppress that distinct branch.
            if _p.get("conditions"):
                continue
            _lbl = f"{str(_p.get('method') or '').upper()} {_normalize_path(str(_p.get('path') or ''))}".lower()
            if _lbl in _hay or (str(_p.get('path') or '').lower() in _hay and str(_p.get('method') or '').lower() in _hay):
                covered_ops.add(_lbl)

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
        if f"{method} {_normalize_path(path)}".lower() in covered_ops:
            continue
        params = props.get("parameters") or []
        body_fields = props.get("bodyFields") or []
        comp = next((e["to"] for e in graph["edges"] if e["from"] == op["key"] and e["relation"] == "exposes_operation"), "")
        resources = [e["to"] for e in edges_from.get(op["key"], []) if e["relation"] == "operates_on"]
        resource = resources[0] if resources else ""
        has_object = any((p.get("in") == "path") for p in params if isinstance(p, dict)) or "{" in path
        component_label = nodes.get(comp, {}).get("name") or comp or target_id
        op_conditions = _cond_mod.merge_conditions([], props.get("conditions") or [])
        cond_sig = _cond_mod.condition_signature(op_conditions) if op_conditions else ""
        cond_boost = min(10, 2 + 2 * len(op_conditions)) if op_conditions else 0
        condition_evidence = (
            json.dumps({"evidence": f"Graph operation {method} {path} on component {component_label}",
                        "conditionCount": len(op_conditions), "conditionSignature": cond_sig,
                        "conditions": [{"kind": c.get("kind"), "dimension": c.get("dimension"),
                                        "field": c.get("field"), "operator": c.get("operator"),
                                        "value": c.get("value"), "source": c.get("source")}
                                       for c in op_conditions]})
            if op_conditions else None)
        evidence = f"Graph operation {method} {path} on component {component_label}"
        if condition_evidence:
            evidence = condition_evidence
        if method in ("GET", "POST", "PUT", "PATCH", "DELETE") and has_object:
            add(title=f"Object authorization bypass on {method} {path}", category="authorization",
                component=component_label, identity="(any authenticated identity / cross-tenant)",
                object_ref=resource or path,
                weakness=("Operation accepts an object identifier; ownership/tenant/role enforcement must be checked."
                          + (f" Conditions: {cond_sig}" if cond_sig else "")),
                supporting_evidence=evidence,
                expected_secure="A caller without ownership/role/tenant rights is denied or sees no protected data.",
                expected_vulnerable="A foreign or lower-privileged identity can read/modify/act on another tenant's/owner's object.",
                test_plan=f"Execute {method} {path} with two identities (different users/roles/tenants) and swap IDs/body fields; compare responses and state.",
                verification_criteria="HTTP status/body/state differs for unauthorized identity in a way that demonstrates protected access or change.",
                assumptions=["Path parameter identifies an ownership- or tenant-scoped object", "A valid identity/session can be supplied by the operator"],
                priority=min(99, (85 if props.get("securityRequired") else 70) + cond_boost), confidence="medium" if not op_conditions else "high",
                info_gain=80, plan={})
        if method.lower() in _WRITE_METHODS:
            add(title=f"Business-logic/state-transition bypass on {method} {path}", category="business_logic",
                component=component_label, identity="(role/state matrix)",
                object_ref=resource or path,
                weakness=("Write operation may omit a precondition, role check, quantity/amount validation or state transition guard."
                          + (f" Conditions: {cond_sig}" if cond_sig else "")),
                supporting_evidence=evidence + ("" if op_conditions else f"; body fields={body_fields}"),
                expected_secure="Invalid values/quantities and out-of-order transitions are rejected; role/state preconditions are enforced.",
                expected_vulnerable="Negative/manipulated values, mass-assigned fields or skipped workflow states alter protected business outcome.",
                test_plan=f"Send baseline valid {method} {path}; mutate body fields ({', '.join(body_fields[:8]) or 'schema fields'}), methods, content types and repeat/sequence requests; compare state and responses.",
                verification_criteria="A malformed/unauthorized request succeeds (2xx/state change) where 4xx/denial is required.",
                assumptions=["Endpoint mutates business state or accepts user-controlled values"],
                priority=min(99, 75 + cond_boost), confidence="medium" if not op_conditions else "high", info_gain=75)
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
            if f"{method} {_normalize_path(path)}".lower() in covered_ops:
                continue
            if props.get("conditions"):
                # Structured condition-aware hypotheses cover this operation; avoid duplicate profile matrix noise.
                continue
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
    # External intelligence (normalized records only) contributes bounded, traceable hypotheses.
    try:
        from .intel_providers import sync as _intel_sync, integration as _intel_integration
        if _intel_sync.record_counts(db, "hexbrain").get("total", 0) > 0:
            generated.extend(_intel_integration.generate_intel_hypotheses(db, target_id))
    except Exception:
        pass
    refresh_coverage(db, target_id)
    new_ids = {g["id"] for g in generated}
    try:
        from .plan_generator import generate_missing_plans
        generate_missing_plans(db, target_id)
    except Exception:
        pass
    refreshed = {i["id"]: i for i in list_investigations(db, target_id)}
    return [refreshed.get(i["id"], i) for i in generated]


# ------------------------------------------------------------------ verification
def verify_investigation(db: Database, investigation_id: str, *, execution_id: int) -> dict[str, Any]:
    """Verify an investigation ONLY from persisted executor evidence.

    Caller-supplied assertion booleans/hashes are intentionally not accepted: an
    execution record with request/response artifacts, assertions and replay is required.
    """
    from .investigation_executor import verify_execution
    return verify_execution(db, investigation_id, int(execution_id))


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
            cov = {"open": "mapped", "plan_generation_required": "mapped", "awaiting_context": "mapped",
                   "ready_to_execute": "mapped", "executing": "mapped", "verification_required": "tested",
                   "verified": "verified", "completed": "tested", "confirmed": "verified",
                   "probable": "tested", "inconclusive": "tested", "rejected": "tested",
                   "unsupported": "mapped", "blocked": "mapped"}.get(status, "mapped")
            rows[("hypotheses", inv["category"] or "uncategorized")] = (cov, f"status={status}")
            rows[("investigations", inv["category"] or "uncategorized")] = (cov, f"status={status}")
        # invariants covered by category generators
        cats = {i["category"] for i in invs}
        for cat in cats:
            rows[("invariants", cat)] = ("tested" if any(i["status"] in ("verified", "rejected", "inconclusive", "verification_required") and i["category"] == cat for i in invs) else "mapped", "generated")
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


ALLOWED_AGENT_INVESTIGATION_STATUSES = {"open", "testing", "plan_generation_required", "awaiting_context", "ready_to_execute", "execution_requested", "inconclusive", "blocked"}

def apply_agent_intel_action(db: Database, target_id: str, agent_id: str, item: dict[str, Any]) -> dict[str, Any]:
    """Apply a bounded agent-contributed intelligence action.

    Enforces target scoping/provenance and prevents agents from setting verification
    statuses (confirmed/probable/rejected are owned exclusively by the executor verifier).
    """
    ensure_schema(db)
    if not isinstance(item, dict):
        return {"ok": False, "error": "intel item must be an object"}
    action = str(item.get("action") or "").strip()
    source = f"agent:{agent_id}"
    try:
        if action == "add_node":
            key, kind = str(item.get("nodeKey") or "").strip(), str(item.get("kind") or "").strip()
            if not key or not kind:
                return {"ok": False, "error": "add_node requires nodeKey and kind"}
            upsert_node(db, target_id, key, kind, str(item.get("name") or key),
                        properties=item.get("properties") if isinstance(item.get("properties"), dict) else {},
                        source=source, confidence="observed" if item.get("observed", True) else "inferred",
                        evidence_action_id=item.get("evidenceActionId"))
            refresh_coverage(db, target_id)
            return {"ok": True, "action": action, "nodeKey": key}
        if action == "add_edge":
            src, dst, rel = str(item.get("srcKey") or ""), str(item.get("dstKey") or ""), str(item.get("relation") or "")
            if not src or not dst or not rel:
                return {"ok": False, "error": "add_edge requires srcKey, dstKey, relation"}
            upsert_edge(db, target_id, src, dst, rel,
                        properties=item.get("properties") if isinstance(item.get("properties"), dict) else {},
                        source=source, confidence="observed" if item.get("observed", True) else "inferred",
                        evidence_action_id=item.get("evidenceActionId"))
            refresh_coverage(db, target_id)
            return {"ok": True, "action": action, "edge": [src, rel, dst]}
        if action == "record_identity_observation":
            name = str(item.get("name") or "").strip()
            if not name:
                return {"ok": False, "error": "record_identity_observation requires name"}
            key = _node_kind_key("identity", name)
            props = {"role": str(item.get("role") or ""), "tenant": str(item.get("tenant") or ""),
                     "observed": str(item.get("observation") or item.get("notes") or "")[:2000],
                     "evidenceActionId": item.get("evidenceActionId")}
            upsert_node(db, target_id, key, "identity", name, props, source=source, confidence="observed",
                        evidence_action_id=item.get("evidenceActionId"))
            if item.get("role"):
                rk = _node_kind_key("role", str(item["role"]))
                upsert_node(db, target_id, rk, "role", str(item["role"]), source=source, confidence="inferred")
                upsert_edge(db, target_id, key, rk, "has_role", source=source, confidence="observed",
                            evidence_action_id=item.get("evidenceActionId"))
            if item.get("tenant"):
                tk = _node_kind_key("tenant", str(item["tenant"]))
                upsert_node(db, target_id, tk, "tenant", str(item["tenant"]), source=source, confidence="inferred")
                upsert_edge(db, target_id, key, tk, "in_tenant", source=source, confidence="observed",
                            evidence_action_id=item.get("evidenceActionId"))
            refresh_coverage(db, target_id)
            return {"ok": True, "action": action, "nodeKey": key}
        if action in ("create_investigation", "record_discrepancy"):
            if not str(item.get("title") or "").strip():
                return {"ok": False, "error": f"{action} requires title"}
            category = "discrepancy" if action == "record_discrepancy" else str(item.get("category") or "application")
            inv = create_investigation(
                db, target_id, title=str(item.get("title")), category=category,
                component=str(item.get("component") or ""), identity=str(item.get("identity") or ""),
                object_ref=str(item.get("objectRef") or ""), weakness=str(item.get("weakness") or item.get("observed") or ""),
                supporting_evidence=str(item.get("evidence") or item.get("supportingEvidence") or ""),
                assumptions=[str(x) for x in (item.get("assumptions") or [])] if isinstance(item.get("assumptions"), list) else [],
                expected_secure=str(item.get("expectedSecure") or item.get("expected") or ""),
                expected_vulnerable=str(item.get("expectedVulnerable") or item.get("observed") or ""),
                test_plan=str(item.get("testPlan") or ""), verification_criteria=str(item.get("verificationCriteria") or ""),
                priority=int(item.get("priority") or 50), confidence=str(item.get("confidence") or "low"),
                info_gain=int(item.get("infoGain") or 50),
                plan=item.get("plan") if isinstance(item.get("plan"), dict) else {},
                source=source,
            )
            refresh_coverage(db, target_id)
            return {"ok": True, "action": action, "investigation": inv}
        if action == "update_investigation":
            inv_id = str(item.get("id") or "")
            status = str(item.get("status") or "").strip()
            if status in ("confirmed", "probable", "rejected"):
                return {"ok": False, "error": "Agents cannot set verification statuses; only the executor verifier can."}
            if status and status not in ALLOWED_AGENT_INVESTIGATION_STATUSES:
                return {"ok": False, "error": f"unsupported investigation status '{status}'"}
            with db.session() as c:
                row = c.execute("SELECT * FROM investigations WHERE id=? AND target_id=?", (inv_id, target_id)).fetchone()
                if row is None:
                    return {"ok": False, "error": "investigation not found for this target"}
                history = _jload(row["history_json"], [])
                history.append({"at": now_iso(), "event": "agent_update", "agent": agent_id,
                                "status": status or row["status"],
                                "evidence": str(item.get("evidence") or "")[:500]})
                plan = item.get("plan") if isinstance(item.get("plan"), dict) else _jload(row["plan_json"], {})
                fields = [history, status or row["status"], plan]
                c.execute("UPDATE investigations SET history_json=?, status=?, plan_json=?, updated_at=? WHERE id=? AND target_id=?",
                          (_jdump(history[-100:]), fields[1], _jdump(plan), now_iso(), inv_id, target_id))
            refresh_coverage(db, target_id)
            return {"ok": True, "action": action, "id": inv_id, "status": fields[1]}
        if action == "record_browser_event":
            from . import browser_intel
            events = item.get("events") if isinstance(item.get("events"), list) else [item.get("event")] if isinstance(item.get("event"), dict) else [item]
            clean = [e for e in events if isinstance(e, dict) and (e.get("type") or e.get("eventType"))]
            if not clean:
                return {"ok": False, "error": "record_browser_event requires browser event object(s) with type"}
            res = browser_intel.ingest_browser_events(
                db, target_id, clean,
                sequence_id=str(item.get("sequenceId") or item.get("sequence_id") or ""),
                identity=str(item.get("identity") or ""), base_url=str(item.get("baseUrl") or ""),
                analyze=bool(item.get("analyze", False)), source=source,
                evidence_action_id=item.get("evidenceActionId"))
            refresh_coverage(db, target_id)
            return {"ok": True, "action": action, "result": res}
        if action == "request_execution":
            inv_id = str(item.get("id") or "")
            with db.session() as c:
                row = c.execute("SELECT * FROM investigations WHERE id=? AND target_id=?", (inv_id, target_id)).fetchone()
                if row is None:
                    return {"ok": False, "error": "investigation not found for this target"}
                plan = item.get("plan") if isinstance(item.get("plan"), dict) else _jload(row["plan_json"], {})
                if not isinstance(plan.get("steps"), list) or not plan.get("steps"):
                    return {"ok": False, "error": "request_execution requires a structured plan with steps"}
                history = _jload(row["history_json"], [])
                history.append({"at": now_iso(), "event": "execution_requested", "agent": agent_id,
                                "plan": plan})
                c.execute("UPDATE investigations SET plan_json=?, plan_source=COALESCE(NULLIF(plan_source,'none'),'manual'), status=?, history_json=?, updated_at=? WHERE id=? AND target_id=?",
                          (_jdump(plan), "execution_requested", _jdump(history[-100:]), now_iso(), inv_id, target_id))
                existing_req = c.execute("SELECT id FROM execution_requests WHERE target_id=? AND investigation_id=? AND status IN ('queued','running')", (target_id, inv_id)).fetchone()
                if existing_req is None:
                    cur = c.execute("INSERT INTO execution_requests(target_id,investigation_id,requested_by,status,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                                    (target_id, inv_id, f"agent:{agent_id}", "queued", now_iso(), now_iso()))
                    req_id = int(cur.lastrowid)
                else:
                    req_id = int(existing_req["id"])
            refresh_coverage(db, target_id)
            return {"ok": True, "action": action, "id": inv_id, "status": "execution_requested", "requestId": req_id}
        return {"ok": False, "error": f"unsupported intel action '{action}'"}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:400]}


# ------------------------------------------------------------------ coverage-driven scheduling
def coverage_gaps(db: Database, target_id: str) -> list[dict[str, Any]]:
    """Identify missing identity/operation/relationship/workflow tests from graph vs investigations."""
    ensure_schema(db)
    graph = graph_payload(db, target_id)
    invs = list_investigations(db, target_id)
    profiles = list_identity_profiles(db, target_id)
    gaps: list[dict[str, Any]] = []

    def has(category: str, component: str = "", identity: str = "", text: str = "") -> bool:
        for inv in invs:
            if category and inv["category"] != category:
                continue
            if component and component not in (inv["component"] or ""):
                continue
            if identity and identity not in (inv["identity"] or ""):
                continue
            if text and text not in (inv["title"] or "").lower():
                continue
            return True
        return False

    ops = [n for n in graph["nodes"] if n["kind"] == "operation"]
    for op in ops:
        props = op["properties"] or {}
        path, method = str(props.get("path") or ""), str(props.get("method") or "").upper()
        if "{" in path and not has("authorization", text=f"{method} {path}".lower()):
            gaps.append({"dimension": "operations", "entity": f"{method} {path}", "reason": "object operation has no authorization hypothesis",
                         "priority": 90, "infoGain": 80, "estimatedCost": 2,
                         "kind": "authorization", "method": method, "path": path,
                         "securityRequired": bool(props.get("securityRequired"))})
        if method.lower() in _WRITE_METHODS and not has("business_logic", text=f"{method} {path}".lower()):
            gaps.append({"dimension": "workflows", "entity": f"{method} {path}", "reason": "write/state-changing operation has no workflow/business-logic hypothesis",
                         "priority": 80, "infoGain": 75, "estimatedCost": 3,
                         "kind": "workflow", "method": method, "path": path})
    for prof in profiles:
        for op in ops:
            props = op["properties"] or {}
            if not (props.get("securityRequired") or str(props.get("method") or "").upper() in _WRITE_METHODS):
                continue
            path, method = str(props.get("path") or ""), str(props.get("method") or "").upper()
            if not has("authorization", identity=prof["name"], text=f"{method} {path}".lower()):
                gaps.append({"dimension": "identities", "entity": f"{prof['name']} -> {method} {path}",
                             "reason": "identity profile not tested against this protected operation",
                             "priority": 70, "infoGain": 65, "estimatedCost": 2,
                             "kind": "identity", "identity": prof["name"], "method": method, "path": path,
                             "role": prof["role"], "tenant": prof["tenant"]})
    for inv in invs:
        if inv["status"] == "open" and not inv.get("plan"):
            gaps.append({"dimension": "investigations", "entity": inv["id"],
                         "reason": "open hypothesis has no executable plan", "priority": inv["priority"],
                         "infoGain": inv["infoGain"], "estimatedCost": 2, "kind": "plan_missing",
                         "investigationId": inv["id"]})
    # rank by expected value (impact/info-gain per cost) and dedupe
    seen = set(); ranked = []
    for g in sorted(gaps, key=lambda x: (-(x["priority"] + x["infoGain"]) / max(1, x["estimatedCost"]), x["entity"])):
        key = (g["dimension"], g["entity"], g["kind"])
        if key in seen:
            continue
        seen.add(key); ranked.append(g)
    return ranked


def schedule_from_coverage(db: Database, target_id: str, *, max_tasks: int = 12) -> dict[str, Any]:
    """Turn top coverage gaps into prioritized structured investigations (bounded)."""
    ensure_schema(db)
    gaps = coverage_gaps(db, target_id)
    created: list[dict[str, Any]] = []
    for gap in gaps:
        if len(created) >= max(0, int(max_tasks)):
            break
        kind = gap["kind"]
        if kind == "authorization":
            profiles = list_identity_profiles(db, target_id)
            inv = create_investigation(
                db, target_id, title=f"Coverage gap: authorization test on {gap['method']} {gap['path']}",
                category="authorization", component="coverage-gap", identity="(profile matrix)",
                object_ref=gap["path"], weakness="operation lacks authorization investigation",
                supporting_evidence=gap["reason"], expected_secure="Unauthorized/foreign identity is denied.",
                expected_vulnerable="Foreign identity accesses or mutates protected object.",
                test_plan=f"Run {gap['method']} {gap['path']} with non-owning identities and compare secure denial.",
                verification_criteria="Non-2xx denial for non-owning identities; 2xx/protected data/state change indicates violation.",
                priority=gap["priority"], confidence="medium", info_gain=gap["infoGain"],
                fingerprint=f"cov-auth|{gap['method']}|{gap['path']}",
                plan=_auto_auth_plan(gap["path"], gap["method"], profiles) if gap.get("securityRequired") else {},
                source="coverage-scheduler")
        elif kind == "identity":
            inv = create_investigation(
                db, target_id, title=f"Coverage gap: identity {gap['identity']} on {gap['method']} {gap['path']}",
                category="authorization", component="coverage-gap", identity=gap["identity"],
                object_ref=gap["path"], weakness="identity/role/tenant combination not tested",
                supporting_evidence=gap["reason"], expected_secure="Role/tenant scope permissions enforced.",
                expected_vulnerable="Identity exceeds role/tenant permissions.",
                test_plan=f"Execute {gap['method']} {gap['path']} as {gap['identity']} and compare other roles/tenants.",
                verification_criteria="Cross-role/tenant access or state change.",
                priority=gap["priority"], confidence="medium", info_gain=gap["infoGain"],
                fingerprint=f"cov-id|{gap['identity']}|{gap['method']}|{gap['path']}", source="coverage-scheduler")
        elif kind == "workflow":
            inv = create_investigation(
                db, target_id, title=f"Coverage gap: workflow/state test on {gap['method']} {gap['path']}",
                category="business_logic", component="coverage-gap", identity="(profile matrix)",
                object_ref=gap["path"], weakness="state-changing operation lacks workflow/business-logic hypothesis",
                supporting_evidence=gap["reason"], expected_secure="Invalid state/value/preconditions rejected.",
                expected_vulnerable="Invalid state/value accepted or protected state changed.",
                test_plan=f"Capture state, mutate {gap['method']} {gap['path']} with invalid/out-of-order values, verify postcondition.",
                verification_criteria="Invalid request succeeds or changes protected state where denial required.",
                priority=gap["priority"], confidence="low", info_gain=gap["infoGain"],
                fingerprint=f"cov-wf|{gap['method']}|{gap['path']}", source="coverage-scheduler")
        elif kind == "plan_missing":
            continue
        else:
            continue
        if inv and inv["id"] not in {c["id"] for c in created}:
            created.append(inv)
    return {"targetId": target_id, "gapsFound": len(gaps), "created": len(created), "investigations": created}


# ------------------------------------------------------------------ workflow & invariant intelligence
def ingest_workflow(db: Database, target_id: str, workflow: dict[str, Any], *, source: str = "operator") -> dict[str, Any]:
    """Persist a structured workflow model: states, operations, preconditions, postconditions, roles, invariants."""
    ensure_schema(db)
    name = str(workflow.get("name") or "workflow")[:120]
    wf_key = _node_kind_key("workflow", name)
    upsert_node(db, target_id, wf_key, "workflow", name, {"workflow": workflow}, source=source,
                confidence="observed" if source != "inferred" else "inferred")
    states = workflow.get("states") if isinstance(workflow.get("states"), list) else []
    for st in states:
        st_name = str(st.get("name") if isinstance(st, dict) else st)
        if st_name:
            sk = _node_kind_key("state", f"{name}.{st_name}")
            upsert_node(db, target_id, sk, "state", st_name,
                        {"workflow": name, "initial": bool(isinstance(st, dict) and st.get("initial"))},
                        source=source, confidence="observed")
            upsert_edge(db, target_id, wf_key, sk, "has_state", source=source, confidence="observed")
    ops = workflow.get("operations") if isinstance(workflow.get("operations"), list) else []
    for op in ops:
        if not isinstance(op, dict): continue
        method, path = str(op.get("method") or "POST").upper(), str(op.get("path") or "")
        node_key = _node_kind_key("operation", f"{method} {path}")
        existing_props: dict[str, Any] = {}
        with db.session() as c:
            row = c.execute("SELECT properties_json FROM app_nodes WHERE target_id=? AND node_key=?",
                            (target_id, node_key)).fetchone()
            if row:
                existing_props = _jload(row["properties_json"], {})
        props = dict(existing_props)
        props.update({"method": method, "path": path, "workflow": name,
                      "fromState": str(op.get("fromState") or ""), "toState": str(op.get("toState") or ""),
                      "preconditions": op.get("preconditions") or [], "postconditions": op.get("postconditions") or [],
                      "expectedSecureStatusIn": op.get("expectedSecureStatusIn") or [401, 403, 409]})
        new_roles = op.get("allowedRoles") or op.get("roles") or []
        if new_roles:
            props["allowedRoles"] = new_roles
        elif "allowedRoles" not in props:
            props["allowedRoles"] = []
        from . import conditions as _cond
        norm_inputs = _cond.merge_inputs(props.get("inputs"), op.get("inputs") or [])
        if norm_inputs:
            props["inputs"] = norm_inputs
        raw_conds = []
        for _c in (op.get("conditions") or []):
            if not isinstance(_c, dict):
                continue
            _cc = dict(_c)
            if not _cc.get("source"):
                _cc["source"] = ("documented" if source in ("operator", "documentation", "documented", "manual")
                                 else "source" if source == "source" else "inferred")
            if not _cc.get("confidence"):
                _cc["confidence"] = ("documented" if _cc["source"] == "documented"
                                     else "source" if _cc["source"] == "source" else "inferred")
            _cc.setdefault("evidence", {"source": source, "workflow": name, "operation": f"{method} {path}"})
            raw_conds.append(_cc)
        norm_conditions = _cond.merge_conditions(props.get("conditions"), raw_conds)
        if norm_conditions:
            props["conditions"] = norm_conditions
        for key in ("setupOperations", "cleanupOperations", "stateField", "stateProbe"):
            if op.get(key):
                props[key] = op.get(key)
        if workflow.get("setupOperations") and not props.get("setupOperations"):
            props["setupOperations"] = workflow.get("setupOperations")
        if workflow.get("cleanupOperations") and not props.get("cleanupOperations"):
            props["cleanupOperations"] = workflow.get("cleanupOperations")
        upsert_node(db, target_id, node_key, "operation", f"{method} {path}", props, source=source, confidence="observed")
        for _inp in norm_inputs:
            _cond.persist_input(db, target_id, _inp, operation_key=node_key)
        for _cnd in norm_conditions:
            _cond.persist_condition(db, target_id, _cnd, operation_key=node_key, source_entity_key=wf_key)
        upsert_edge(db, target_id, wf_key, node_key, "has_operation", source=source, confidence="observed")
        if op.get("fromState"):
            upsert_edge(db, target_id, _node_kind_key("state", f"{name}.{op['fromState']}"),
                        node_key, "transitions_to", source=source, confidence="observed")
        if op.get("toState"):
            upsert_edge(db, target_id, node_key, _node_kind_key("state", f"{name}.{op['toState']}"),
                        "results_in", source=source, confidence="inferred")
    refresh_coverage(db, target_id)
    return {"workflow": wf_key, "states": len(states), "operations": len(ops)}


def register_invariant(db: Database, target_id: str, statement: str, *, source: str = "inferred",
                       confidence: str = "medium", scope: dict[str, Any] | None = None,
                       rule: dict[str, Any] | None = None, status: str = "candidate",
                       evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    ensure_schema(db)
    inv_id = "invr-" + hashlib.sha256(f"{target_id}|{statement}".encode()).hexdigest()[:12]
    with db.session() as c:
        c.execute("""INSERT OR IGNORE INTO invariants(id,target_id,statement,source,confidence,scope_json,rule_json,status,evidence_json,created_at)
                     VALUES(?,?,?,?,?,?,?,?,?,?)""",
                  (inv_id, target_id, statement[:1000], source, confidence, _jdump(scope or {}),
                   _jdump(rule or {}), status, _jdump(evidence or {}), now_iso()))
        row = c.execute("SELECT * FROM invariants WHERE id=?", (inv_id,)).fetchone()
    return {"id": row["id"], "statement": row["statement"], "source": row["source"],
            "confidence": row["confidence"], "scope": _jload(row["scope_json"], {}),
            "rule": _jload(row["rule_json"], {}), "status": row["status"],
            "evidence": _jload(row["evidence_json"] or "{}", {})}


def list_invariants(db: Database, target_id: str) -> list[dict[str, Any]]:
    ensure_schema(db)
    with db.session() as c:
        rows = c.execute("SELECT * FROM invariants WHERE target_id=? ORDER BY id", (target_id,)).fetchall()
    return [{"id": r["id"], "statement": r["statement"], "source": r["source"],
             "confidence": r["confidence"], "scope": _jload(r["scope_json"], {}),
             "rule": _jload(r["rule_json"], {}), "status": r["status"],
             "evidence": _jload(r["evidence_json"] or "{}", {})} for r in rows]


def generate_invariants(db: Database, target_id: str) -> list[dict[str, Any]]:
    """Derive candidate security invariants from graph operations + workflow models."""
    graph = graph_payload(db, target_id)
    out: list[dict[str, Any]] = []
    for n in graph["nodes"]:
        if n["kind"] == "operation":
            props = n["properties"] or {}
            if "{" in str(props.get("path") or ""):
                out.append(register_invariant(
                    db, target_id,
                    f"Object operation {props.get('method')} {props.get('path')} must enforce ownership authorization.",
                    source="inferred", confidence="medium",
                    scope={"operation": n["key"], "path": props.get("path")},
                    rule={"type": "object_authorization", "expectSecureStatusIn": [401, 403, 404]}))
            if props.get("workflow") and str(props.get("method") or "").lower() in _WRITE_METHODS:
                out.append(register_invariant(
                    db, target_id,
                    f"Workflow operation {props.get('method')} {props.get('path')} must enforce preconditions and allowed roles.",
                    source="documented" if props.get("preconditions") else "inferred", confidence="medium",
                    scope={"operation": n["key"], "workflow": props.get("workflow")},
                    rule={"type": "workflow_precondition", "preconditions": props.get("preconditions") or [],
                          "allowedRoles": props.get("allowedRoles") or [],
                          "expectSecureStatusIn": props.get("expectedSecureStatusIn") or [401, 403, 409]}))
    # cross-interface invariant
    res_ops: dict[str, list[str]] = {}
    for e in graph["edges"]:
        if e["relation"] == "operates_on":
            res_ops.setdefault(e["to"], []).append(e["from"])
    for res, ops in res_ops.items():
        if len(ops) > 1:
            out.append(register_invariant(
                db, target_id, f"All operations on resource {res.split(':',1)[-1]} must enforce consistent authorization.",
                source="inferred", confidence="medium", scope={"resource": res, "operations": ops},
                rule={"type": "cross_interface_consistency"}))
    return out


def generate_investigation_plans(db: Database, target_id: str) -> dict[str, Any]:
    from .plan_generator import generate_missing_plans
    return generate_missing_plans(db, target_id)


def discovery_efficiency_report(db: Database, target_id: str) -> dict[str, Any]:
    ensure_schema(db)
    invs = list_investigations(db, target_id)
    with db.session() as c:
        execs = c.execute("SELECT count(*) n FROM execution_runs WHERE target_id=?", (target_id,)).fetchone()["n"]
        vers = c.execute("SELECT status,count(*) n FROM verification_records WHERE target_id=? GROUP BY status", (target_id,)).fetchall()
    fates = []
    for i in invs:
        plan = i.get("plan") or {}
        reasons = []
        if not plan.get("steps"):
            if i["category"] in ("business_logic", "workflow"):
                reasons.append("requires workflow/state context or explicit precondition model")
            elif i["category"] in ("authorization",) and not i["planSource"]:
                reasons.append("missing required object identifiers or identity profiles")
            else:
                reasons.append("no auto-plan support for this category/context")
        fates.append({"id": i["id"], "title": i["title"], "category": i["category"],
                      "status": i["status"], "planSource": i["planSource"],
                      "executable": bool(plan.get("steps")), "verificationStatus": i["verificationStatus"],
                      "reasons": reasons})
    from collections import Counter
    status_counts = Counter(i["status"] for i in invs)
    return {
        "targetId": target_id, "totalHypotheses": len(invs),
        "withContext": sum(1 for i in invs if i["supportingEvidence"] or i["component"]),
        "withValidPlans": sum(1 for i in invs if (i.get("plan") or {}).get("steps")),
        "automaticPlans": sum(1 for i in invs if i["planSource"] == "auto"),
        "manualPlans": sum(1 for i in invs if i["planSource"] == "manual"),
        "plansExecuted": int(execs),
        "executionsCompleted": int(execs),
        "confirmed": sum(int(r["n"]) for r in vers if r["status"] == "confirmed"),
        "probable": sum(int(r["n"]) for r in vers if r["status"] == "probable"),
        "rejected": sum(int(r["n"]) for r in vers if r["status"] == "rejected"),
        "inconclusive": sum(int(r["n"]) for r in vers if r["status"] == "inconclusive"),
        "unsupported": status_counts.get("unsupported", 0),
        "awaitingContext": status_counts.get("awaiting_context", 0),
        "blocked": status_counts.get("blocked", 0),
        "fates": fates,
    }


def continue_investigation(db: Database, investigation_id: str, *, verification_status: str,
                           execution_id: int | None = None) -> dict[str, Any] | None:
    """Evidence-driven continuation: insufficient evidence creates one revised child hypothesis;
    contradictory/rejected evidence is recorded with reason; no blind retries."""
    ensure_schema(db)
    with db.session() as c:
        inv = c.execute("SELECT * FROM investigations WHERE id=?", (investigation_id,)).fetchone()
        if inv is None:
            return None
        existing_child = c.execute("SELECT id FROM investigations WHERE parent_id=? LIMIT 1", (investigation_id,)).fetchone()
    # Learn from verification outcomes of intel-backed hypotheses (never changes verification results).
    try:
        from .intel_providers import sync as _intel_sync
        _intel_sync.record_verification_outcome(db, investigation_id, verification_status,
                                                target_id=inv["target_id"])
    except Exception:
        pass
    if existing_child is not None:
        return {"created": False, "reason": "follow-up already exists", "childId": existing_child["id"]}
    if verification_status not in ("inconclusive", "probable"):
        return {"created": False, "reason": "no follow-up required for " + verification_status}
    child = create_investigation(
        db, inv["target_id"],
        title=f"Follow-up ({verification_status}): refine {inv['title']}",
        category=inv["category"] if inv["category"] in ("authorization", "differential", "business_logic") else "differential",
        component=inv["component"], identity=inv["identity"], object_ref=inv["object_ref"],
        weakness=f"Previous test {verification_status}; need additional context or a different identity/object/state.",
        supporting_evidence=f"Parent {investigation_id} execution {execution_id} status {verification_status}",
        expected_secure=inv["expected_secure"], expected_vulnerable=inv["expected_vulnerable"],
        test_plan="Generate a revised executable plan using new context/identity/state evidence.",
        verification_criteria=inv["verification_criteria"], priority=int(inv["priority"]),
        confidence="low", info_gain=min(100, int(inv["info_gain"]) + 10),
        fingerprint=f"followup|{investigation_id}", parent_id=investigation_id,
        source="continuation")
    # try to auto-plan the follow-up
    try:
        from .plan_generator import generate_missing_plans
        generate_missing_plans(db, inv["target_id"])
    except Exception:
        pass
    with db.session() as c:
        child_row = c.execute("SELECT status,plan_source,plan_json FROM investigations WHERE id=?", (child["id"],)).fetchone()
    return {"created": True, "childId": child["id"], "status": child_row["status"] if child_row else "plan_generation_required",
            "planSource": child_row["plan_source"] if child_row else "none"}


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
            for inv in invs if inv["status"] in ("open", "plan_generation_required", "awaiting_context", "ready_to_execute", "verification_required", "inconclusive")
        ][:25],
        "sourceSummary": {
            "files": sum(1 for n in graph["nodes"] if n["kind"] == "source_file"),
            "functions": sum(1 for n in graph["nodes"] if n["kind"] == "source_function"),
            "guards": sum(1 for n in graph["nodes"] if n["kind"] == "guard"),
            "sinks": sum(1 for n in graph["nodes"] if n["kind"] == "sink"),
            "models": sum(1 for n in graph["nodes"] if n["kind"] == "data_model"),
            "sensitiveData": sorted({n["name"] for n in graph["nodes"] if n["kind"] == "sensitive_data"})[:20],
        },
        "browserSummary": _browser_summary(db, target_id),
        "authorizationSummary": {
            "roles": [n["name"] for n in graph["nodes"] if n["kind"] == "role"][:20],
            "tenants": [n["name"] for n in graph["nodes"] if n["kind"] == "tenant"][:20],
            "permissions": sum(1 for n in graph["nodes"] if n["kind"] == "permission"),
            "unknownPolicyOperations": sum(1 for n in graph["nodes"] if n["kind"] == "operation" and not (n["properties"] or {}).get("allowedRoles") and not (n["properties"] or {}).get("requiredPermissions")),
        },
        "coverage": coverage_summary(db, target_id),
    }
