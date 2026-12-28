"""Milestone 4: automatic workflow mining, context acquisition tasks, behavior
correlation, invariant validation, and bounded execution-request queue."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from . import intelligence
from .db import Database, now_iso

STATE_KEYS = ("status", "state", "stage", "phase", "workflowState", "lifecycle")
UUID_RE = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


def _jdump(v: Any) -> str:
    return json.dumps(v if v is not None else {}, ensure_ascii=False, default=str)


def _jload(raw: Any, default: Any) -> Any:
    try:
        return json.loads(raw) if raw else default
    except Exception:
        return default


def normalize_path(path: str) -> str:
    """Canonical operation path: concrete ids and framework param syntaxes -> {id}."""
    p = str(path or "/").split("?")[0].split("#")[0].rstrip("/") or "/"
    p = re.sub(r"\{[^}/]+\}", "{id}", p)
    p = re.sub(r"/:[A-Za-z_][A-Za-z0-9_]*\??", "/{id}", p)
    p = re.sub(r"/<(?:(?:int|string|uuid|path|float):)?[A-Za-z_][A-Za-z0-9_]*>", "/{id}", p)
    p = re.sub(r"/\[[A-Za-z_][A-Za-z0-9_]*\]", "/{id}", p)
    p = re.sub(r"/(" + UUID_RE + r"|\d+)(?=/|$)", "/{id}", p)
    return p


def record_interaction(db: Database, target_id: str, *, method: str, path: str, status: int | None,
                       identity: str = "", request_body: Any = None, response_excerpt: str = "",
                       evidence_action_id: int | None = None, source: str = "observation",
                       sequence_id: str = "", step_index: int = 0, ui_action: str = "",
                       ui_state: str = "", route_url: str = "") -> dict[str, Any]:
    intelligence.ensure_schema(db)
    text = str(response_excerpt or "")[:8000]
    digest = hashlib.sha256(text.encode()).hexdigest()
    with db.session() as c:
        cur = c.execute(
            """INSERT INTO app_interactions(target_id,identity,method,path,status,request_body,response_excerpt,
               response_hash,evidence_action_id,source,sequence_id,step_index,ui_action,ui_state,route_url,created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (target_id, str(identity or "")[:120], str(method or "GET").upper(), str(path or "/")[:500],
             status, _jdump(request_body) if request_body is not None else "", text, digest,
             evidence_action_id, source[:40], str(sequence_id or "")[:80], int(step_index or 0),
             str(ui_action or "")[:200], str(ui_state or "")[:200], str(route_url or "")[:500], now_iso()),
        )
        rid = int(cur.lastrowid)
        row = c.execute("SELECT * FROM app_interactions WHERE id=?", (rid,)).fetchone()
    # record observed endpoint in graph as evidence provenance
    op_key = intelligence._node_kind_key("operation", f"{row['method']} {normalize_path(row['path'])}")
    with db.session() as c:
        existing_row = c.execute("SELECT properties_json FROM app_nodes WHERE target_id=? AND node_key=?",
                                 (target_id, op_key)).fetchone()
    props = dict(intelligence._jload(existing_row["properties_json"], {}) if existing_row else {})
    props.update({"method": row["method"], "path": normalize_path(row["path"]), "observed": True,
                  "observedSuccess": bool(status and 200 <= int(status) < 300)})
    if identity:
        props.setdefault("securityRequired", True)
    props.setdefault("securityRequired", False)
    intelligence.upsert_node(db, target_id, op_key, "operation", f"{row['method']} {normalize_path(row['path'])}",
                             props, source=f"interaction:{source}", confidence="observed",
                             evidence_action_id=evidence_action_id)
    return {"id": rid, "targetId": target_id, "identity": row["identity"], "method": row["method"],
            "path": row["path"], "normalizedPath": normalize_path(row["path"]), "status": row["status"],
            "responseHash": digest, "evidenceActionId": evidence_action_id}


def list_interactions(db: Database, target_id: str) -> list[dict[str, Any]]:
    intelligence.ensure_schema(db)
    with db.session() as c:
        rows = c.execute("SELECT * FROM app_interactions WHERE target_id=? ORDER BY id", (target_id,)).fetchall()
    return [dict(r) for r in rows]


def _state_value(excerpt: str) -> tuple[str, str] | None:
    try:
        obj = json.loads(excerpt)
    except Exception:
        return None
    if isinstance(obj, dict):
        for k in STATE_KEYS:
            if k in obj and isinstance(obj[k], (str, int, float, bool)):
                return k, str(obj[k])
        for v in obj.values():
            if isinstance(v, dict):
                for k in STATE_KEYS:
                    if k in v and isinstance(v[k], (str, int, float, bool)):
                        return k, str(v[k])
    return None


def mine_workflows(db: Database, target_id: str, *, source: str = "mined:interactions") -> dict[str, Any]:
    """Mine stateful workflow candidates from recorded GET state probes + state-changing interactions."""
    intelligence.ensure_schema(db)
    interactions = list_interactions(db, target_id)
    profiles = {p["name"]: p for p in intelligence.list_identity_profiles(db, target_id)}
    # Group interactions by concrete/normalized paths
    by_norm: dict[str, list[dict[str, Any]]] = {}
    for it in interactions:
        by_norm.setdefault(normalize_path(it["path"]), []).append(it)
    mined: list[dict[str, Any]] = []
    for probe_path, items in by_norm.items():
        # A state probe is a GET path showing state values across interactions
        state_obs: list[tuple[int, str, str, str]] = []  # (global id, concrete path, state_key, value)
        for it in items:
            if it["method"] != "GET":
                continue
            sv = _state_value(it["response_excerpt"])
            if sv:
                state_obs.append((it["id"], it["path"], sv[0], sv[1]))
        states = sorted({s[3] for s in state_obs})
        if len(states) < 2:
            continue
        # Find state-changing operations on subpaths of the concrete/base path
        transitions: dict[str, dict[str, Any]] = {}
        for it in interactions:
            if it["method"] == "GET":
                continue
            norm = normalize_path(it["path"])
            if not norm.startswith(probe_path.rstrip("/")):
                continue
            npath = norm.split("?")[0]
            # derive concrete base path by removing trailing action segment(s)
            base_norm = probe_path
            base_concrete = re.sub(r"\{id\}", "", base_norm)
            # match state probes on the same concrete prefix before/after this interaction
            concrete_prefix = it["path"].rsplit("/", 1)[0] if it["path"].count("/") >= 3 else it["path"]
            before = [s for s in state_obs if s[0] < it["id"] and s[1] == concrete_prefix]
            after = [s for s in state_obs if s[0] > it["id"] and s[1] == concrete_prefix]
            if not before or not after:
                continue
            b, a = before[-1], after[0]
            if b[3] == a[3]:
                continue
            key = f"{it['method']} {norm}"
            rec = transitions.setdefault(key, {"method": it["method"], "path": norm, "fromState": b[3],
                                               "toState": a[3], "observations": [], "identities": set()})
            rec["observations"].append({"beforeInteraction": b[0], "actionInteraction": it["id"],
                                        "afterInteraction": a[0], "stateKey": b[2], "status": it["status"]})
            rec["identities"].add(it.get("identity") or "anonymous")
        if not transitions:
            continue
        wf_name = re.sub(r"[^a-zA-Z0-9]+", "_", probe_path).strip("_") or "workflow"
        ops = []
        for rec in transitions.values():
            roles = []
            for ident in rec["identities"]:
                p = profiles.get(ident)
                if p and p.get("role"):
                    roles.append(p["role"])
            # NOTE: observed successful role is not assumed to be the allowed policy; mark inferred.
            ops.append({"method": rec["method"], "path": rec["path"],
                        "fromState": rec["fromState"], "toState": rec["toState"],
                        "allowedRoles": [], "observedRoles": sorted(set(roles)),
                        "expectedSecureStatusIn": [401, 403, 409],
                        "preconditions": [f"object state must be '{rec['fromState']}' before transition"],
                        "postconditions": [f"object state becomes '{rec['toState']}'"],
                        "evidence": rec["observations"]})
        wf = {
            "name": f"mined_{wf_name}",
            "states": [{"name": s} for s in states],
            "stateProbe": {"method": "GET", "path": probe_path},
            "operations": ops,
            "provenance": {"source": source, "confidence": "inferred",
                           "evidenceInteractions": sorted({o["actionInteraction"] for op in ops for o in op["evidence"]})},
        }
        intelligence.ingest_workflow(db, target_id, wf, source=source)
        # register inferred invariant with provenance, not validated
        intelligence.register_invariant(
            db, target_id,
            f"Mined workflow {wf['name']}: state-changing operations must enforce preconditions and allowed roles.",
            source="inferred", confidence="low",
            scope={"workflow": wf["name"], "probe": probe_path},
            rule={"type": "workflow_precondition", "expectedSecureStatusIn": [401, 403, 409]},
            evidence={"provenance": source, "interactions": wf["provenance"]["evidenceInteractions"]})
        mined.append(wf)
        # record inferred transition edges in graph
        for op in ops:
            ok = intelligence._node_kind_key("operation", f"{op['method']} {op['path']}")
            intelligence.upsert_edge(db, target_id, intelligence._node_kind_key("state", f"{wf['name']}.{op['fromState']}"),
                                     ok, "transition_observed", properties={"evidence": op["evidence"]},
                                     source=source, confidence="inferred")
    intelligence.refresh_coverage(db, target_id)
    return {"targetId": target_id, "workflowsMined": len(mined), "workflows": mined}


def identify_context_gaps(db: Database, target_id: str) -> list[dict[str, Any]]:
    """Create bounded context-discovery tasks for awaiting/plan-required hypotheses."""
    intelligence.ensure_schema(db)
    invs = intelligence.list_investigations(db, target_id)
    tasks: list[dict[str, Any]] = []
    for inv in invs:
        if (inv.get("plan") or {}).get("steps"):
            continue
        if inv["status"] in ("verified", "rejected", "blocked", "unsupported"):
            continue
        hist = inv.get("history") or []
        last_reason = ""
        for h in reversed(hist):
            if isinstance(h, dict) and h.get("reason"):
                last_reason = str(h["reason"]); break
        text = f"{last_reason} {inv['category']} {inv.get("objectRef", inv.get("object_ref", ""))} {inv['title']}".lower()
        if "missing object identifiers" in text or "path params" in text:
            kind, need = "object_ids", "discover object/path identifiers from recorded responses"
        elif any(w in text for w in ("workflow", "state model", "precondition")):
            kind, need = "workflow_mining", "mine workflow/state transitions from recorded interactions"
        elif "identity profiles" in text or "allowed-permission" in text or "role/tenant" in text:
            kind, need = "identity_policy", "discover identity/role/tenant access policy from recorded interactions"
        else:
            kind, need = "workflow_mining", "discover missing application context from recorded observations"
        with db.session() as c:
            existing = c.execute("SELECT id,status FROM context_tasks WHERE target_id=? AND investigation_id=? AND kind=? ORDER BY id DESC LIMIT 1",
                                 (target_id, inv["id"], kind)).fetchone()
            if existing and existing["status"] in ("queued", "resolved", "unavailable"):
                continue
            cur = c.execute("""INSERT INTO context_tasks(target_id,investigation_id,need,kind,status,created_at,updated_at)
                               VALUES(?,?,?,?,?,?,?)""",
                            (target_id, inv["id"], need, kind, "queued", now_iso(), now_iso()))
            tasks.append({"id": int(cur.lastrowid), "investigationId": inv["id"], "kind": kind, "need": need})
    return tasks


def execute_context_tasks(db: Database, target_id: str, *, max_tasks: int = 8) -> dict[str, Any]:
    """Execute bounded context-discovery tasks, update graph, re-evaluate hypotheses/plans."""
    intelligence.ensure_schema(db)
    identify_context_gaps(db, target_id)
    executed = 0; resolved = 0; unavailable = 0; details = []
    for _ in range(max(0, int(max_tasks))):
        with db.session() as c:
            task = c.execute("SELECT * FROM context_tasks WHERE target_id=? AND status='queued' ORDER BY id LIMIT 1",
                             (target_id,)).fetchone()
        if task is None:
            break
        executed += 1
        tid_task = task["id"]; kind = task["kind"]
        outcome = "unavailable"; detail = ""
        with db.session() as c:
            c.execute("UPDATE context_tasks SET status='running', attempts=attempts+1, updated_at=? WHERE id=?",
                      (now_iso(), tid_task))
        if kind == "workflow_mining":
            mined = mine_workflows(db, target_id)
            if mined["workflowsMined"] > 0:
                outcome = "resolved"; detail = f"mined {mined['workflowsMined']} workflow(s)"
            else:
                detail = "no workflow state transitions observed in recorded interactions"
        elif kind == "object_ids":
            ids: dict[str, str] = {}
            for it in list_interactions(db, target_id):
                for m in re.finditer(r'"id"\s*:\s*"?([A-Za-z0-9_.-]{1,40})"?', it["response_excerpt"]):
                    ids.setdefault("id", m.group(1))
                for m in re.finditer(r'"(?:uuid|key|token_id|order_id|project_id)"\s*:\s*"?([A-Za-z0-9_.-]{1,60})"?',
                                     it["response_excerpt"], re.I):
                    ids.setdefault("id", m.group(1))
            if ids:
                intelligence.upsert_node(db, target_id, "object:discovered", "object", "discovered",
                                         {"sampleIds": ids}, source="context-task", confidence="observed")
                outcome = "resolved"; detail = f"discovered object ids: {ids}"
            else:
                detail = "no object identifiers present in recorded responses"
        elif kind == "identity_policy":
            # Successfully observed roles are NOT automatically declared allowed; need explicit policy evidence.
            detail = "role/tenant allowed-permission policy cannot be inferred safely from success responses alone"
        with db.session() as c:
            c.execute("UPDATE context_tasks SET status=?, result=?, updated_at=? WHERE id=?",
                      (outcome, detail, now_iso(), tid_task))
        resolved += 1 if outcome == "resolved" else 0
        unavailable += 1 if outcome == "unavailable" else 0
        details.append({"taskId": tid_task, "kind": kind, "status": outcome, "detail": detail})
    # Attach normalized external-intelligence references to blocked hypotheses when available;
    # this never changes verification requirements or forces unsupported plans.
    intel_context = {"enriched": 0}
    try:
        from .intel_providers import sync as _intel_sync, integration as _intel_integration
        if _intel_sync.record_counts(db, "hexbrain").get("total", 0) > 0:
            intel_context = _intel_integration.enrich_context_from_intel(db, target_id)
    except Exception:
        pass
    plans = intelligence.generate_investigation_plans(db, target_id)
    return {"targetId": target_id, "tasksExecuted": executed, "resolved": resolved,
            "unavailable": unavailable, "details": details, "planGeneration": plans,
            "intelContext": intel_context}


def correlate_behavior(db: Database, target_id: str) -> dict[str, Any]:
    """Correlate interactions with documented operations/identities; emit discrepancy hypotheses."""
    intelligence.ensure_schema(db)
    interactions = list_interactions(db, target_id)
    graph = intelligence.graph_payload(db, target_id)
    ops = {(n["properties"] or {}).get("method", "") + " " + (n["properties"] or {}).get("path", ""):
           n for n in graph["nodes"] if n["kind"] == "operation"}
    findings: list[dict[str, Any]] = []
    # 1) documented securityRequired vs anonymous 2xx interaction
    anon = [it for it in interactions if not it["identity"] and it["method"] != "GET" or (not it["identity"] and it["status"] and 200 <= int(it["status"]) < 300)]
    for it in interactions:
        norm = f"{it['method']} {normalize_path(it['path'])}"
        op = ops.get(norm)
        if op and not it["identity"] and it["status"] and 200 <= int(it["status"]) < 300 and (op["properties"] or {}).get("securityRequired"):
            inv = intelligence.create_investigation(
                db, target_id, title=f"Frontend/API auth discrepancy on {norm}", category="discrepancy",
                component=op["key"], identity="anonymous", object_ref=it["path"],
                weakness="Operation documented as authenticated returned 2xx to anonymous interaction",
                supporting_evidence=f"interaction {it['id']} status {it['status']} for //{it['path']}",
                expected_secure="Anonymous request denied (401/403)", expected_vulnerable="Anonymous 2xx response",
                test_plan=f"Replay anonymous {norm} and compare to documented security", verification_criteria="Anonymous 2xx with protected data/action",
                priority=80, confidence="medium", info_gain=75, source="behavior-correlation",
                plan={"replay": True, "steps": [{"name": "action", "method": it["method"],
                                                 "path": it["path"], "expect_secure": {"status_in": [401, 403]}}]},
                plan_source="auto")
            findings.append({"type": "auth_discrepancy", "investigationId": inv["id"]})
    # 2) same operation different status class across identities -> differential hypothesis
    grouped: dict[tuple[str, str], dict[str, set[int]]] = {}
    for it in interactions:
        if it["status"] is None: continue
        key = (it["method"], normalize_path(it["path"]))
        grouped.setdefault(key, {}).setdefault(it["identity"] or "anonymous", set()).add(int(it["status"]))
    for (method, path), by_ident in grouped.items():
        classes = {}
        for ident, sts in by_ident.items():
            classes[ident] = {s // 100 for s in sts}
        if len(classes) >= 2 and len({frozenset(v) for v in classes.values()}) > 1:
            inv = intelligence.create_investigation(
                db, target_id, title=f"Identity differential behavior on {method} {path}", category="differential",
                component=ops.get(f"{method} {path}", {}).get("key", "") if ops.get(f"{method} {path}") else "",
                identity=", ".join(sorted(by_ident)),
                object_ref=path, weakness="Different auth/success classes observed across identities",
                supporting_evidence=f"observed status classes: {json.dumps({k: sorted(v) for k, v in by_ident.items()})}",
                expected_secure="Consistent authorization policy across identities", expected_vulnerable="Lower-privileged identity receives same success as privileged",
                test_plan="Compare responses across both identities with structured plan", verification_criteria="Privilege mismatch",
                priority=75, confidence="low", info_gain=70, source="behavior-correlation")
            findings.append({"type": "identity_differential", "investigationId": inv["id"]})
    intelligence.refresh_coverage(db, target_id)
    return {"targetId": target_id, "findings": findings, "count": len(findings)}


def validate_invariant(db: Database, invariant_id: str, *, passed: bool, evidence: dict[str, Any],
                       artifact_hash: str = "") -> dict[str, Any]:
    """Validate/refute an invariant with evidence; source/provenance preserved."""
    intelligence.ensure_schema(db)
    if not isinstance(evidence, dict) or not (evidence.get("executionId") or evidence.get("actionId") or evidence.get("interactions")):
        raise ValueError("Invariant validation requires executionId/actionId/interactions evidence")
    if passed and not str(artifact_hash or evidence.get("artifactHash") or "").strip():
        raise ValueError("Validated invariant requires an evidence artifact hash")
    status = "validated" if passed else "refuted"
    with db.session() as c:
        row = c.execute("SELECT * FROM invariants WHERE id=?", (invariant_id,)).fetchone()
        if row is None:
            raise ValueError("Invariant not found")
        c.execute("UPDATE invariants SET status=?, evidence_json=? WHERE id=?",
                  (status, _jdump({"validation": evidence, "artifactHash": artifact_hash}), invariant_id))
        out = c.execute("SELECT * FROM invariants WHERE id=?", (invariant_id,)).fetchone()
    return {"id": out["id"], "status": out["status"], "source": out["source"],
            "confidence": out["confidence"], "rule": _jload(out["rule_json"], {})}


def enqueue_execution(db: Database, target_id: str, investigation_id: str, *, requested_by: str = "operator") -> dict[str, Any]:
    intelligence.ensure_schema(db)
    with db.session() as c:
        inv = c.execute("SELECT * FROM investigations WHERE id=? AND target_id=?", (investigation_id, target_id)).fetchone()
        if inv is None:
            raise ValueError("Investigation not found for target")
        if not _jload(inv["plan_json"], {}).get("steps"):
            raise ValueError("Investigation has no executable plan")
        if inv["status"] in ("verified", "rejected", "unsupported", "blocked"):
            raise ValueError(f"Investigation is in terminal/non-executable status '{inv['status']}'")
        existing = c.execute("SELECT * FROM execution_requests WHERE target_id=? AND investigation_id=? AND status IN ('queued','running')",
                             (target_id, investigation_id)).fetchone()
        if existing is not None:
            return {"requestId": existing["id"], "status": existing["status"], "duplicate": True}
        cur = c.execute("INSERT INTO execution_requests(target_id,investigation_id,requested_by,status,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                        (target_id, investigation_id, requested_by[:120], "queued", now_iso(), now_iso()))
        rid = int(cur.lastrowid)
        c.execute("UPDATE investigations SET status='execution_requested', updated_at=? WHERE id=? AND target_id=?",
                  (now_iso(), investigation_id, target_id))
    return {"requestId": rid, "status": "queued", "duplicate": False}


def process_execution_queue(db: Database, base_url: str, *, target_id: str | None = None,
                            max_tasks: int = 3, timeout_seconds: float = 10) -> dict[str, Any]:
    """Bounded FIFO execution queue: executes + independently verifies queued requests.
    Failed attempts are not automatically retried (retry suppression)."""
    from .investigation_executor import execute_investigation, verify_execution
    intelligence.ensure_schema(db)
    done = []
    for _ in range(max(0, int(max_tasks))):
        with db.session() as c:
            if target_id:
                row = c.execute("SELECT * FROM execution_requests WHERE status='queued' AND target_id=? ORDER BY id LIMIT 1", (target_id,)).fetchone()
            else:
                row = c.execute("SELECT * FROM execution_requests WHERE status='queued' ORDER BY id LIMIT 1").fetchone()
            if row is None:
                break
            c.execute("UPDATE execution_requests SET status='running', attempts=attempts+1, updated_at=? WHERE id=?",
                      (now_iso(), row["id"]))
        req_id = row["id"]; inv_id = row["investigation_id"]
        try:
            res = execute_investigation(db, inv_id, base_url=base_url, timeout_seconds=timeout_seconds)
            ver = verify_execution(db, inv_id, res["executionId"])
            with db.session() as c:
                c.execute("UPDATE execution_requests SET status='completed', execution_id=?, updated_at=? WHERE id=?",
                          (res["executionId"], now_iso(), req_id))
            done.append({"requestId": req_id, "investigationId": inv_id, "status": "completed",
                         "executionId": res["executionId"], "verification": ver["status"],
                         "continuation": ver.get("continuation")})
        except Exception as exc:
            with db.session() as c:
                c.execute("UPDATE execution_requests SET status='failed', error=?, updated_at=? WHERE id=?",
                          (f"{type(exc).__name__}: {exc}"[:500], now_iso(), req_id))
            done.append({"requestId": req_id, "investigationId": inv_id, "status": "failed",
                         "error": f"{type(exc).__name__}: {exc}"[:300]})
    return {"processed": len(done), "results": done}


def context_report(db: Database, target_id: str) -> dict[str, Any]:
    intelligence.ensure_schema(db)
    with db.session() as c:
        tasks = [dict(r) for r in c.execute("SELECT * FROM context_tasks WHERE target_id=? ORDER BY id", (target_id,)).fetchall()]
        reqs = [dict(r) for r in c.execute("SELECT * FROM execution_requests WHERE target_id=? ORDER BY id", (target_id,)).fetchall()]
    intel_support = {}
    try:
        from .intel_providers import sync as _intel_sync, integration as _intel_integration
        counts = _intel_sync.record_counts(db, "hexbrain")
        if counts.get("total", 0) > 0:
            ret = _intel_integration.retrieve_relevant_intel(db, target_id, provider="hexbrain")
            intel_support = {"records": counts["total"], "featuresMatched": len(ret["features"]),
                             "technologiesMatched": len(ret["technologies"]),
                             "protectionsMatched": len(ret["protections"])}
    except Exception:
        intel_support = {}
    return {"tasks": tasks, "executionRequests": reqs,
            "counts": {"tasksTotal": len(tasks), "tasksResolved": sum(1 for t in tasks if t["status"] == "resolved"),
                       "tasksUnavailable": sum(1 for t in tasks if t["status"] == "unavailable"),
                       "queueTotal": len(reqs), "queueQueued": sum(1 for r in reqs if r["status"] == "queued"),
                       "queueCompleted": sum(1 for r in reqs if r["status"] == "completed"),
                       "queueFailed": sum(1 for r in reqs if r["status"] == "failed")},
            "intelSupport": intel_support}
