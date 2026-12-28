from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from app import browser_intel, conditions, discovery, intelligence, relationships, source_intel
from app.db import Database
from app.investigation_executor import (
    _eval_expect,
    _json_path_get,
    execute_investigation,
    verify_execution,
)


def _logical_conditions(conds):
    return [(c.get("kind"), c.get("dimension"), c.get("in"), c.get("field"), c.get("operator"), c.get("value"))
            for c in (conds or [])]


def test_structured_condition_model_inputs_provenance_and_persistence(tmp_path):
    norm = conditions.normalize_condition({
        "kind": "input", "dimension": "query", "field": "legacy", "operator": "eq", "value": "true",
        "source": "documented", "confidence": "documented",
        "evidence": {"file": "docs/policy.yaml", "line": 12, "snippet": "legacy=true"},
    })
    assert norm is not None and norm["in"] == "query" and norm["source"] == "documented"
    assert norm["evidence"]["file"] == "docs/policy.yaml" and norm["evidence"]["line"] == 12
    # Sensitive values and invalid/unknown structures are rejected rather than guessed.
    assert conditions.normalize_condition({
        "kind": "input", "dimension": "header", "field": "authorization", "operator": "eq",
        "value": "Bearer secret", "source": "documented"}) is None
    assert conditions.normalize_condition({"kind": "input", "dimension": "query", "field": "x",
                                           "operator": "weird", "value": 1}) is None
    assert conditions.normalize_condition({"kind": "input", "dimension": "query", "field": "x",
                                           "operator": "eq", "source": "documented"}) is None
    inp = conditions.normalize_input({
        "field": "legacy", "in": "query", "required": False, "type": "string",
        "enum": ["true", "false"], "default": "false", "source": "openapi", "confidence": "documented",
        "evidence": {"path": "/api/claims/{id}/settle"},
    })
    assert inp is not None and inp["enum"] == ["true", "false"] and inp["default"] == "false"
    assert conditions.normalize_input({"field": "password", "in": "body", "value": "plain",
                                       "source": "observed"}) is None

    db = Database(tmp_path / "model.db")
    intelligence.ensure_schema(db)
    tid = "t1"
    op_key = intelligence._node_kind_key("operation", "POST /api/claims/{id}/settle")
    intelligence.upsert_node(db, tid, op_key, "operation", "POST /api/claims/{id}/settle",
                             {"method": "POST", "path": "/api/claims/{id}/settle", "securityRequired": True})
    attached = conditions.persist_operation_model(
        db, tid, op_key,
        inputs=[inp, inp],
        conditions=[norm, dict(norm), conditions.normalize_condition({
            "kind": "state", "dimension": "state", "field": "status", "operator": "eq",
            "value": "approved", "source": "source", "confidence": "source",
            "evidence": {"file": "app.py", "line": 8}}),
            conditions.normalize_condition({
                "kind": "identity", "dimension": "role", "field": "role", "operator": "in",
                "value": ["billing", "admin"], "source": "source", "confidence": "source",
                "evidence": {"file": "app.py", "line": 9}})],
    )
    assert len(attached["inputs"]) == 1 and len(attached["conditions"]) == 3
    graph = intelligence.graph_payload(db, tid)
    cond_nodes = [n for n in graph["nodes"] if n["kind"] == "condition"]
    input_nodes = [n for n in graph["nodes"] if n["kind"] == "input"]
    assert len(cond_nodes) == 3 and len(input_nodes) == 1
    edges = {(e["from"], e["to"], e["relation"]) for e in graph["edges"]}
    assert any(e[0] == op_key and e[2] == "requires_condition" for e in edges)
    assert any(e[0] == op_key and e[2] == "accepts_input" for e in edges)
    assert any(n["properties"].get("evidence", {}).get("file") == "docs/policy.yaml" for n in cond_nodes)
    # Signature is stable across provenance/evidence changes and changes with logic.
    sig1 = conditions.condition_signature([norm])
    norm2 = dict(norm); norm2["evidence"] = {"file": "other.yaml", "line": 99}
    assert sig1 == conditions.condition_signature([norm2])
    changed = dict(norm); changed["value"] = "false"
    assert sig1 != conditions.condition_signature([changed])


def test_openapi_extracts_query_header_enum_and_nested_body_inputs(tmp_path):
    db = Database(tmp_path / "openapi.db")
    intelligence.ensure_schema(db)
    spec = {
        "openapi": "3.0.3", "info": {"title": "Claims API", "version": "1"},
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "security": [{"bearer": []}],
        "paths": {
            "/api/claims/{claim_id}/settle": {
                "post": {
                    "parameters": [
                        {"name": "claim_id", "in": "path", "required": True, "schema": {"type": "string"}},
                        {"name": "legacy", "in": "query", "required": False,
                         "schema": {"type": "string", "enum": ["true", "false"], "default": "false"},
                         "example": "true"},
                        {"name": "X-Tenant-Mode", "in": "header", "required": False,
                         "schema": {"type": "string", "enum": ["strict", "legacy"]}},
                    ],
                    "requestBody": {"content": {"application/json": {"schema": {
                        "type": "object", "required": ["amount"],
                        "properties": {
                            "amount": {"type": "number", "example": 10},
                            "status": {"type": "string", "enum": ["approved", "settled"]},
                            "payer": {"type": "object", "properties": {
                                "tenant_id": {"type": "string"}}},
                        },
                    }}}},
                    "responses": {"200": {}, "403": {}},
                }
            }
        },
    }
    intelligence.ingest_openapi(db, "t1", spec)
    graph = intelligence.graph_payload(db, "t1")
    op = next(n for n in graph["nodes"] if n["kind"] == "operation" and n["properties"].get("method") == "POST")
    props = op["properties"]
    params = {p["name"]: p for p in props["parameters"]}
    assert params["legacy"]["in"] == "query" and params["legacy"]["enum"] == ["true", "false"]
    assert params["legacy"]["default"] == "false" and params["legacy"]["example"] == "true"
    assert params["X-Tenant-Mode"]["in"] == "header" and params["X-Tenant-Mode"]["enum"] == ["strict", "legacy"]
    assert "amount" in props["bodyFields"] and "payer" in props["bodyFields"]
    inputs = {(i["dimension"], i["field"]): i for i in props["inputs"]}
    assert inputs[("query", "legacy")]["enum"] == ["true", "false"]
    assert inputs[("header", "X-Tenant-Mode")]["enum"] == ["strict", "legacy"]
    assert inputs[("body", "amount")]["required"] is True
    assert inputs[("body", "status")]["enum"] == ["approved", "settled"]
    assert ("body", "payer.tenant_id") in inputs
    assert all(i["source"] == "openapi" and i["confidence"] == "documented" for i in props["inputs"])
    input_nodes = [n for n in graph["nodes"] if n["kind"] == "input"]
    assert len(input_nodes) == len(props["inputs"])
    assert any(e["relation"] == "accepts_input" and e["from"] == op["key"] for e in graph["edges"])


def test_source_ast_and_bounded_structural_condition_extraction(tmp_path):
    db = Database(tmp_path / "source.db")
    intelligence.ensure_schema(db)
    py = '''from fastapi import FastAPI, Query, Header
app = FastAPI()

@app.post("/api/claims/{claim_id}/settle")
async def settle(claim_id: str, legacy: str = Query(default="", enum=["true", "false"]),
                 x_region: str = Header(default="")):
    payload = await request.json()
    claim = CLAIMS.get(claim_id)
    if legacy == "true" and claim.get("status") == "approved" and user["role"] in ["billing", "admin", "clinician"] and payload.get("billing_code") == "legacy":
        return {"ok": True}
'''
    js = ("app.post('/api/orders/:id/approve', (req, res) => { const legacy = req.query.legacy; "
          "if (legacy === 'true' && body.status === 'approved') { res.json({ok: true}); } });")
    java = ('@RequestMapping("/api") class C { @PostMapping("/settle") '
            'public void settle(@RequestParam("legacy") String legacy, @RequestHeader("X-Region") String region) '
            '{ if (legacy.equals("true")) { repo.save(); } } }')
    php = ("<?php Route::post('/api/orders/{id}/approve', function() { "
           "if ($request->query('legacy') == 'true') { return 'ok'; } });")
    res = source_intel.analyze_source_files(db, "t1", [
        {"path": "claims.py", "content": py, "language": "python"},
        {"path": "orders.js", "content": js, "language": "javascript"},
        {"path": "Settle.java", "content": java, "language": "java"},
        {"path": "routes.php", "content": php, "language": "php"},
    ])
    assert res["stats"]["errors"] == []
    by_file = {}
    for fact in res["facts"]:
        if fact.get("route"):
            by_file.setdefault(fact["file"], []).append(fact)
    py_facts = by_file["claims.py"]
    assert py_facts and py_facts[0]["method"] == "POST"
    py_conds = _logical_conditions(py_facts[0]["conditions"])
    assert ("input", "query", "query", "legacy", "eq", "true") in py_conds
    assert ("state", "state", None, "status", "eq", "approved") in py_conds
    assert ("identity", "role", None, "role", "in", ["billing", "admin", "clinician"]) in py_conds
    assert ("input", "body", "body", "billing_code", "eq", "legacy") in py_conds
    # Source inputs include FastAPI Query/Header metadata and implied body input.
    py_inputs = {(i["dimension"], i["field"]): i for i in py_facts[0]["inputs"]}
    assert py_inputs[("query", "legacy")]["enum"] == ["true", "false"]
    assert ("header", "x_region") in py_inputs
    assert ("body", "billing_code") in py_inputs
    assert all(c["source"] == "source" and c["confidence"] == "source" for c in py_facts[0]["conditions"])
    assert all(c["evidence"].get("file") == "claims.py" and c["evidence"].get("line", 0) >= 1
               for c in py_facts[0]["conditions"])
    js_facts = by_file["orders.js"]
    js_conds = _logical_conditions(js_facts[0]["conditions"])
    assert ("input", "query", "query", "legacy", "eq", "true") in js_conds
    assert ("state", "state", None, "status", "eq", "approved") in js_conds
    java_facts = by_file["Settle.java"]
    java_conds = _logical_conditions(java_facts[0]["conditions"])
    assert ("input", "query", "query", "legacy", "eq", "true") in java_conds
    java_inputs = {(i["dimension"], i["field"]) for i in java_facts[0]["inputs"]}
    assert ("header", "X-Region") in java_inputs
    php_facts = by_file["routes.php"]
    php_conds = _logical_conditions(php_facts[0]["conditions"])
    assert ("input", "query", "query", "legacy", "eq", "true") in php_conds

    # Operation graph nodes carry structured conditions/inputs and persisted condition nodes.
    graph = intelligence.graph_payload(db, "t1")
    op = next(n for n in graph["nodes"] if n["kind"] == "operation"
              and n["properties"].get("method") == "POST"
              and n["properties"].get("path") == "/api/claims/{id}/settle")
    assert len(op["properties"]["conditions"]) >= 4
    assert any(n["kind"] == "condition" for n in graph["nodes"])
    assert any(n["kind"] == "input" for n in graph["nodes"])


def test_runtime_browser_input_state_and_object_observation(tmp_path):
    db = Database(tmp_path / "observe.db")
    intelligence.ensure_schema(db)
    tid = "t1"
    discovery.record_interaction(
        db, tid, method="POST", path="/api/claims/2/settle?legacy=true", status=200, identity="alice",
        request_body={"amount": 25, "billing_code": "legacy", "password": "hunter2", "payer": {"tenant_id": "globex"}},
        response_excerpt=json.dumps({"id": "2", "org": "globex", "owner": "carol",
                                     "status": "approved", "claim": {"status": "approved"}}),
        evidence_action_id=1,
    )
    graph = intelligence.graph_payload(db, tid)
    op = next(n for n in graph["nodes"] if n["kind"] == "operation")
    props = op["properties"]
    inputs = {(i["dimension"], i["field"]): i for i in props.get("inputs") or []}
    assert inputs[("query", "legacy")]["source"] == "observed"
    assert inputs[("query", "legacy")]["observedValues"] == ["true"]
    assert inputs[("body", "amount")]["observedValues"] == [25]
    assert inputs[("body", "billing_code")]["observedValues"] == ["legacy"]
    assert ("body", "payer.tenant_id") in inputs
    assert ("body", "password") not in inputs
    assert "hunter2" not in json.dumps(props)
    assert any(s["field"] == "status" and s["value"] == "approved" for s in props.get("observedState") or [])
    obj_nodes = [n for n in graph["nodes"] if n["kind"] == "observed_object"]
    assert len(obj_nodes) == 1
    sample = obj_nodes[0]["properties"]["samples"][0]
    assert sample["id"] == "2" and sample["tenant"] == "globex" and sample["owner"] == "carol"
    assert sample["state"].get("status") == "approved"
    assert obj_nodes[0]["properties"]["resource"] == "claims"

    # Browser observer path: query, postData JSON and response state/boundary flow into observations.
    obs = browser_intel.BrowserObserver(db, tid, "seq-1", identity="alice", base_url="http://app.test")
    obs.emit({"type": "navigation", "url": "http://app.test/claims/3", "state": "detail"})
    obs.emit({"type": "ui_action", "action": "settle_claim", "selector": "#settle"})
    obs.emit({"type": "network", "requestId": "r1", "method": "POST",
              "url": "http://app.test/api/claims/3/settle?legacy=true",
              "postData": json.dumps({"billing_code": "legacy"}),
              "status": 200, "body": json.dumps({"id": "3", "org": "globex", "status": "settled"})})
    obs.finalize(analyze=False)
    graph2 = intelligence.graph_payload(db, tid)
    obs_ops = [n for n in graph2["nodes"] if n["kind"] == "operation"
               and n["properties"].get("path") == "/api/claims/{id}/settle"]
    assert len(obs_ops) == 1
    binputs = {(i["dimension"], i["field"]) for i in obs_ops[0]["properties"].get("inputs") or []}
    assert ("query", "legacy") in binputs and ("body", "billing_code") in binputs
    states = {(s["field"], s["value"]) for s in obs_ops[0]["properties"].get("observedState") or []}
    assert ("status", "settled") in states
    obj3 = next(n for n in graph2["nodes"] if n["kind"] == "observed_object"
                and n["properties"].get("primarySampleId") == "3")
    assert obj3["properties"]["samples"][0]["tenant"] == "globex"
    assert obj3["properties"]["samples"][0]["state"].get("status") == "settled"


class _ClaimsServer:
    """Tiny local fixture for M8 execution/verifier tests only (not an engine rule)."""

    def __init__(self, mode: str = "vulnerable", claims: dict[str, dict] | None = None):
        self.mode = mode
        self.requests: list[tuple[str, str, str]] = []
        self.lock = threading.Lock()
        self.tokens = {
            "alice": {"name": "alice", "role": "viewer", "org": "acme"},
            "bob": {"name": "bob", "role": "billing", "org": "acme"},
            "carol": {"name": "carol", "role": "admin", "org": "globex"},
        }
        self.claims = claims if claims is not None else {
            "2": {"id": "2", "org": "globex", "owner": "carol", "status": "approved", "amount": 500},
            "3": {"id": "3", "org": "globex", "owner": "carol", "status": "approved", "amount": 700},
        }
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code: int, obj: dict):
                raw = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _user(self):
                auth = self.headers.get("Authorization", "")
                if not auth.startswith("Bearer "):
                    return None
                return parent.tokens.get(auth[7:])

            def do_GET(self):
                path = urlsplit(self.path).path
                with parent.lock:
                    parent.requests.append(("GET", self.path, self.headers.get("Authorization", "")))
                user = self._user()
                if not user:
                    return self._send(401, {"error": "auth required"})
                if path.startswith("/api/claims/"):
                    cid = path.strip("/").split("/")[-1]
                    claim = parent.claims.get(cid)
                    if not claim:
                        return self._send(404, {"error": "not found"})
                    return self._send(200, claim)
                return self._send(404, {"error": "not found"})

            def do_POST(self):
                u = urlsplit(self.path)
                path = u.path
                query = parse_qs(u.query)
                length = int(self.headers.get("Content-Length", "0") or 0)
                if length:
                    self.rfile.read(length)
                with parent.lock:
                    parent.requests.append(("POST", self.path, self.headers.get("Authorization", "")))
                user = self._user()
                if not user:
                    return self._send(401, {"error": "auth required"})
                if not (path.startswith("/api/claims/") and path.endswith("/settle")):
                    return self._send(404, {"error": "not found"})
                cid = path.strip("/").split("/")[2]
                claim = parent.claims.get(cid)
                if not claim:
                    return self._send(404, {"error": "not found"})
                legacy = (query.get("legacy") or [""])[0]
                if parent.mode == "noop":
                    return self._send(200, {"ok": True})
                if legacy != "true":
                    return self._send(403, {"error": "legacy flag required"})
                if parent.mode == "secure":
                    if user["role"] not in ("billing", "admin") or user["org"] != claim["org"]:
                        return self._send(403, {"error": "forbidden"})
                else:  # vulnerable: role checked, cross-tenant boundary missing
                    if user["role"] not in ("billing", "admin"):
                        return self._send(403, {"error": "forbidden"})
                if claim.get("status") != "approved":
                    return self._send(409, {"error": "invalid state"})
                claim["status"] = "settled"
                claim["settledBy"] = user["name"]
                return self._send(200, claim)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _setup_condition_graph(tmp_path, name: str, *, observed_claims=None,
                           workflow_conditions=None, include_get_op: bool = True):
    db = Database(tmp_path / f"{name}.db")
    intelligence.ensure_schema(db)
    tid = "t1"
    for n, role, tenant in (("alice", "viewer", "acme"), ("bob", "billing", "acme"),
                            ("carol", "admin", "globex")):
        intelligence.add_identity_profile(db, tid, n, role=role, tenant=tenant,
                                         headers={"Authorization": f"Bearer {n}"})
    spec = {
        "openapi": "3.0.3", "info": {"title": "Claims", "version": "1"},
        "paths": {
            "/api/claims/{id}/settle": {"post": {
                "parameters": [{"name": "id", "in": "path", "required": True},
                               {"name": "legacy", "in": "query", "schema": {"type": "string", "enum": ["true", "false"]}}],
                "responses": {"200": {}, "403": {}, "409": {}}}},
        },
    }
    if include_get_op:
        spec["paths"]["/api/claims/{id}"] = {"get": {
            "parameters": [{"name": "id", "in": "path", "required": True}], "responses": {"200": {}}}}
    intelligence.ingest_openapi(db, tid, spec)
    relationships.ingest_authorization_policy(db, tid, {
        "roles": {"admin": {"inherits": ["billing"]}, "billing": {"inherits": ["viewer"]}, "viewer": {}},
        "operations": {
            "GET /api/claims/{id}": {"allowedRoles": ["viewer", "billing", "admin"], "tenantScoped": True},
            "POST /api/claims/{id}/settle": {"allowedRoles": ["billing", "admin"], "tenantScoped": True},
        },
        "resources": {"/api/claims/{id}": {"tenantScoped": True, "tenantField": "org"}},
    })
    if workflow_conditions is None:
        workflow_conditions = [
            {"kind": "input", "dimension": "query", "in": "query", "field": "legacy",
             "operator": "eq", "value": "true", "source": "documented", "confidence": "documented",
             "evidence": {"file": "policy.md", "line": 4}},
            {"kind": "state", "dimension": "state", "field": "status", "operator": "eq",
             "value": "approved", "source": "documented", "confidence": "documented",
             "evidence": {"file": "workflow.md", "line": 9}},
        ]
    wf = {
        "name": "claim_settlement",
        "states": [{"name": "approved"}, {"name": "settled"}],
        "operations": [{
            "method": "POST", "path": "/api/claims/{id}/settle",
            "allowedRoles": ["billing", "admin"],
            "fromState": "approved", "toState": "settled",
            "expectedSecureStatusIn": [403, 409],
            "conditions": workflow_conditions,
        }],
    }
    if include_get_op:
        wf["stateProbe"] = {"method": "GET", "path": "/api/claims/{id}", "stateField": "status"}
    intelligence.ingest_workflow(db, tid, wf, source="documentation")
    for idx, (cid, org, owner, status) in enumerate(observed_claims
                                                   if observed_claims is not None else
                                                   [("2", "globex", "carol", "approved"),
                                                    ("3", "globex", "carol", "approved")], start=1):
        discovery.record_interaction(
            db, tid, method="GET", path=f"/api/claims/{cid}", status=200, identity="carol",
            response_excerpt=json.dumps({"id": cid, "org": org, "owner": owner, "status": status}),
            evidence_action_id=100 + idx)
    return db, tid


def _settle_inv(db, tid):
    invs = intelligence.generate_investigations(db, tid)
    return next(i for i in invs if i["category"] == "business_logic"
                and "POST /api/claims/{id}/settle" in i["title"]), invs


def test_multicondition_vulnerable_secure_false_positive_replay_and_integrity(tmp_path):
    # 1) Vulnerable multi-condition endpoint: confirmed on both runs via fresh object replay.
    db, tid = _setup_condition_graph(tmp_path, "vuln")
    inv, invs = _settle_inv(db, tid)
    assert inv["status"] == "ready_to_execute" and inv["planSource"] == "auto", inv["history"]
    plan = inv["plan"]
    assert plan["multiCondition"] is True and plan["replayPolicy"] == "fresh-object"
    assert [s["name"] for s in plan["steps"]] == ["precondition", "action", "postcondition"]
    action = plan["steps"][1]
    assert action["identity"] == "bob" and action["path"] == "/api/claims/2/settle?legacy=true"
    assert action["replay"]["path"] == "/api/claims/3/settle?legacy=true"
    assert plan["steps"][0]["path"] == "/api/claims/2" and plan["steps"][0]["replay"]["path"] == "/api/claims/3"
    assert plan["impact"]["type"] == "invalid_workflow_transition"
    assert plan["impact"]["stateField"] == "status" and plan["impact"]["strict"] is True
    cm = plan["conditionModel"]
    assert cm["signature"] == plan["conditionSignature"]
    assert len(cm["conditions"]) >= 3
    assert any(c["kind"] == "relation" and c["dimension"] == "tenant" for c in cm["conditions"])
    assert cm["satisfiedBy"]["identity"]["name"] == "bob"
    assert cm["satisfiedBy"]["object"]["sampleId"] == "2"
    supported = json.loads(inv["supportingEvidence"])
    assert supported["conditionSignature"] == plan["conditionSignature"]
    assert supported["conditionCount"] >= 3 and supported["conditionViolations"] == ["tenant"]
    assert inv["priority"] > 75
    assert not invs or all(i["category"] != "intel_pattern" for i in invs)  # works without HexBrain records

    srv = _ClaimsServer("vulnerable")
    try:
        res = execute_investigation(db, inv["id"], base_url=srv.base, timeout_seconds=4)
        assert res["assertions"]["vulnerabilityObserved"] is True
        assert res["assertions"]["impactVerified"] is True
        assert res["assertions"]["replayConsistent"] is True
        assert res["assertions"]["replayImpactVerified"] is True
        assert res["assertions"]["impactModel"]["stateField"] == "status"
        assert res["assertions"]["impactModel"]["preState"] == "approved"
        assert res["assertions"]["impactModel"]["postState"] == "settled"
        assert {p for _, p, _ in srv.requests if p.startswith("/api/claims/2/settle")} == {"/api/claims/2/settle?legacy=true"}
        assert {p for _, p, _ in srv.requests if p.startswith("/api/claims/3/settle")} == {"/api/claims/3/settle?legacy=true"}
        v = verify_execution(db, inv["id"], res["executionId"])
        assert v["status"] == "confirmed" and v["investigationStatus"] == "verified"
        # Tampering persisted evidence prevents confirmation.
        with db.session() as c:
            c.execute("UPDATE execution_runs SET integrity_hash='tampered' WHERE id=?", (res["executionId"],))
        tampered = verify_execution(db, inv["id"], res["executionId"])
        assert tampered["status"] == "inconclusive"
    finally:
        srv.close()

    # 2) Secure equivalent (tenant + role enforced): secure expectation holds -> rejected.
    db_sec, tid_sec = _setup_condition_graph(tmp_path, "secure")
    inv_sec, _ = _settle_inv(db_sec, tid_sec)
    assert inv_sec["status"] == "ready_to_execute"
    srv_sec = _ClaimsServer("secure")
    try:
        res_sec = execute_investigation(db_sec, inv_sec["id"], base_url=srv_sec.base, timeout_seconds=4)
        assert res_sec["assertions"]["secureHolds"] is True
        assert res_sec["assertions"]["vulnerabilityObserved"] is False
        v_sec = verify_execution(db_sec, inv_sec["id"], res_sec["executionId"])
        assert v_sec["status"] == "rejected"
    finally:
        srv_sec.close()

    # 3) False-positive resistance: 200 OK without state change must not confirm.
    db_noop, tid_noop = _setup_condition_graph(tmp_path, "noop")
    inv_noop, _ = _settle_inv(db_noop, tid_noop)
    srv_noop = _ClaimsServer("noop")
    try:
        res_noop = execute_investigation(db_noop, inv_noop["id"], base_url=srv_noop.base, timeout_seconds=4)
        assert res_noop["assertions"]["vulnerabilityObserved"] is True
        assert res_noop["assertions"]["impactVerified"] is False
        assert res_noop["assertions"]["impactModel"]["stateChanged"] is False
        v_noop = verify_execution(db_noop, inv_noop["id"], res_noop["executionId"])
        assert v_noop["status"] == "inconclusive"
    finally:
        srv_noop.close()

    # 4) Replay safety when only one object instance exists: second pass cannot transition -> probable, never confirmed.
    db_one, tid_one = _setup_condition_graph(
        tmp_path, "one", observed_claims=[("2", "globex", "carol", "approved")])
    inv_one, _ = _settle_inv(db_one, tid_one)
    assert inv_one["plan"]["replayPolicy"] == "same-object"
    srv_one = _ClaimsServer("vulnerable", claims={"2": {"id": "2", "org": "globex", "owner": "carol",
                                                         "status": "approved", "amount": 500}})
    try:
        res_one = execute_investigation(db_one, inv_one["id"], base_url=srv_one.base, timeout_seconds=4)
        assert res_one["assertions"]["impactVerified"] is True
        assert res_one["assertions"]["replayConsistent"] is False
        v_one = verify_execution(db_one, inv_one["id"], res_one["executionId"])
        assert v_one["status"] == "probable"
    finally:
        srv_one.close()


def test_multicondition_missing_context_stays_awaiting_context(tmp_path):
    # No observed object identifiers -> no plan.
    db, tid = _setup_condition_graph(tmp_path, "no_objects", observed_claims=[])
    inv, _ = _settle_inv(db, tid)
    assert inv["status"] == "awaiting_context" and not (inv.get("plan") or {}).get("steps")
    reason = inv["history"][-1]["reason"].lower()
    assert "object" in reason or "identifier" in reason

    # Observed object state does not satisfy evidenced state condition -> no plan without setup/evidence.
    db2, tid2 = _setup_condition_graph(tmp_path, "wrong_state",
                                       observed_claims=[("2", "globex", "carol", "draft")])
    inv2, _ = _settle_inv(db2, tid2)
    assert inv2["status"] == "awaiting_context" and not (inv2.get("plan") or {}).get("steps")

    # Inferred-only condition lacks evidenced provenance -> awaiting_context, no invented value.
    db3, tid3 = _setup_condition_graph(tmp_path, "inferred_cond", workflow_conditions=[
        {"kind": "input", "dimension": "query", "in": "query", "field": "legacy",
         "operator": "eq", "value": "true", "source": "inferred", "confidence": "inferred"},
    ])
    inv3, _ = _settle_inv(db3, tid3)
    assert inv3["status"] == "awaiting_context" and not (inv3.get("plan") or {}).get("steps")
    assert "provenance" in inv3["history"][-1]["reason"].lower()

    # Evidenced role condition cannot be satisfied by any available profile -> awaiting_context.
    db4, tid4 = _setup_condition_graph(tmp_path, "missing_role", workflow_conditions=[
        {"kind": "state", "dimension": "state", "field": "status", "operator": "eq",
         "value": "approved", "source": "documented", "confidence": "documented"},
        {"kind": "identity", "dimension": "role", "field": "role", "operator": "eq",
         "value": "auditor", "source": "source", "confidence": "source"},
    ])
    inv4, _ = _settle_inv(db4, tid4)
    assert inv4["status"] == "awaiting_context" and not (inv4.get("plan") or {}).get("steps")
    assert "role" in inv4["history"][-1]["reason"].lower()

    # State condition without state probe/setup -> awaiting_context.
    db5, tid5 = _setup_condition_graph(tmp_path, "no_probe", include_get_op=False, observed_claims=[])
    with db5.session() as c:
        c.execute("DELETE FROM app_nodes WHERE target_id=? AND kind='operation' AND properties_json LIKE '%\"method\": \"GET\"%'", (tid5,))
    intelligence.upsert_node(
        db5, tid5, intelligence._node_kind_key("observed_object", "observed:claims:2"),
        "observed_object", "claims",
        {"resource": "claims", "resourcePath": "/api/claims/{id}",
         "samples": [{"id": "2", "tenant": "globex", "owner": "carol", "state": {"status": "approved"}}]},
        source="test", confidence="observed")
    inv5, _ = _settle_inv(db5, tid5)
    assert inv5["status"] == "awaiting_context" and not (inv5.get("plan") or {}).get("steps")
    assert "state probe" in inv5["history"][-1]["reason"].lower()


def test_json_path_assertions_and_strict_impact_never_200_alone(tmp_path):
    ok_payload = json.dumps({"data": {"ok": True, "items": [{"id": 2}], "secret": None}})
    resp = {"name": "action", "response": {"status": 200, "body": ok_payload}}
    ok, reasons = _eval_expect({
        "json_path_exists": ["data.ok", "data.items[0].id"],
        "json_path_absent": "data.secret",
        "json_path_equals": {"data.items[0].id": 2},
        "json_path_not_equals": {"data.items[0].id": 3},
    }, resp)
    assert ok and reasons == []
    assert _json_path_get({"a": {"b": [{"c": 1}]}}, "a.b[0].c") == (True, 1)
    bad, reasons = _eval_expect({"json_path_absent": "data.secret",
                                 "json_path_equals": {"data.items[0].id": 9}},
                                {"response": {"status": 200, "body": json.dumps({"data": {"secret": "x", "items": [{"id": 2}]}})}})
    assert not bad and len(reasons) >= 2

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            raw = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        db = Database(tmp_path / "strict.db")
        intelligence.ensure_schema(db)
        inv = intelligence.create_investigation(
            db, "t1", title="Strict 200-only probe", category="authorization",
            expected_secure="403", expected_vulnerable="protected effect", test_plan="GET /plain",
            verification_criteria="deny",
            plan={"replay": True, "multiCondition": True,
                  "impact": {"type": "unauthorized_access", "require2xx": True, "strict": True},
                  "steps": [{"name": "action", "method": "GET", "path": "/plain",
                             "expect_secure": {"status_in": [403]}}]})
        res = execute_investigation(db, inv["id"], base_url=base, timeout_seconds=3)
        assert res["assertions"]["vulnerabilityObserved"] is True
        assert res["assertions"]["impactVerified"] is False
        assert res["assertions"]["impactModel"]["strict"] is True
        v = verify_execution(db, inv["id"], res["executionId"])
        assert v["status"] == "inconclusive"  # 200 alone is never a confirmed finding
    finally:
        srv.shutdown()
        srv.server_close()


def test_condition_aware_dedup_prioritization_and_existing_plan_compatibility(tmp_path):
    db = Database(tmp_path / "dedupe.db")
    intelligence.ensure_schema(db)
    tid = "t1"
    intelligence.add_identity_profile(db, tid, "alice", role="viewer", tenant="a")
    intelligence.add_identity_profile(db, tid, "bob", role="admin", tenant="a")
    for path in ("/api/plain/{id}/refund", "/api/claims/{id}/settle"):
        intelligence.upsert_node(
            db, tid, intelligence._node_kind_key("operation", f"POST {path}"), "operation",
            f"POST {path}", {"method": "POST", "path": path, "securityRequired": True, "inputs": []})
    # Add structured conditions only to the claims operation.
    settle_key = intelligence._node_kind_key("operation", "POST /api/claims/{id}/settle")
    conditions.persist_operation_model(db, tid, settle_key, conditions=[
        {"kind": "input", "dimension": "query", "in": "query", "field": "legacy",
         "operator": "eq", "value": "true", "source": "documented", "confidence": "documented"},
        {"kind": "state", "dimension": "state", "field": "status", "operator": "eq",
         "value": "approved", "source": "documented", "confidence": "documented"},
    ])
    # merge conditions onto operation props as ingest/source paths do
    with db.session() as c:
        row = c.execute("SELECT properties_json FROM app_nodes WHERE target_id=? AND node_key=?", (tid, settle_key)).fetchone()
    props = intelligence._jload(row["properties_json"], {})
    props["conditions"] = [
        {"kind": "input", "dimension": "query", "in": "query", "field": "legacy",
         "operator": "eq", "value": "true", "source": "documented", "confidence": "documented"},
        {"kind": "state", "dimension": "state", "field": "status", "operator": "eq",
         "value": "approved", "source": "documented", "confidence": "documented"},
    ]
    intelligence.upsert_node(db, tid, settle_key, "operation", "POST /api/claims/{id}/settle", props,
                             source="documented", confidence="documented")
    invs = intelligence.generate_investigations(db, tid)
    settle = next(i for i in invs if i["category"] == "business_logic" and "claims" in i["title"])
    plain = next(i for i in invs if i["category"] == "business_logic" and "plain" in i["title"])
    assert settle["priority"] > plain["priority"]
    supp = json.loads(settle["supportingEvidence"])
    assert supp["conditionCount"] == 2
    assert supp["conditionSignature"] == conditions.condition_signature(props["conditions"])
    # Idempotent generation: no duplicate condition hypotheses for the same signature.
    before = len(intelligence.list_investigations(db, tid))
    intelligence.generate_investigations(db, tid)
    after = intelligence.list_investigations(db, tid)
    assert len([i for i in after if i["category"] == "business_logic" and "claims" in i["title"]]) == 1
    assert len(after) == before or len([i for i in after if i["title"] == settle["title"]]) == 1
    # Existing simple workflow plan shape remains backward compatible.
    op_key = intelligence._node_kind_key("operation", "POST /api/orders/{id}/refund")
    intelligence.upsert_node(db, tid, op_key, "operation", "POST /api/orders/{id}/refund",
                             {"method": "POST", "path": "/api/orders/{id}/refund", "securityRequired": True})
    intelligence.upsert_node(db, tid, "object:order", "object", "order", {"sampleIds": {"id": "1"}})
    intelligence.ingest_workflow(db, tid, {
        "name": "legacy_refund", "states": [{"name": "unpaid"}, {"name": "refunded"}],
        "stateProbe": {"method": "GET", "path": "/api/orders/{id}"},
        "operations": [{"method": "POST", "path": "/api/orders/{id}/refund", "allowedRoles": ["admin"],
                        "fromState": "unpaid", "toState": "refunded"}],
    })
    legacy_inv = intelligence.create_investigation(
        db, tid, title="Legacy workflow refund", category="business_logic", component="wf",
        object_ref="/api/orders/{id}/refund", expected_secure="deny", expected_vulnerable="allow",
        test_plan="sequence", verification_criteria="deny")
    intelligence.generate_investigation_plans(db, tid)
    updated = next(i for i in intelligence.list_investigations(db, tid) if i["id"] == legacy_inv["id"])
    assert updated["status"] == "ready_to_execute" and updated["planSource"] == "auto"
    assert [s["name"] for s in updated["plan"]["steps"]] == ["precondition", "action", "postcondition"]
    assert updated["plan"].get("multiCondition") is None


def test_ownership_and_setup_approval_state_combination_planning(tmp_path):
    db = Database(tmp_path / "ownership_setup.db")
    intelligence.ensure_schema(db)
    tid = "t1"
    for n, role, tenant in (("alice", "viewer", "acme"), ("bob", "billing", "acme"),
                            ("carol", "admin", "globex")):
        intelligence.add_identity_profile(db, tid, n, role=role, tenant=tenant,
                                         headers={"Authorization": f"Bearer {n}"})
    intelligence.ingest_openapi(db, tid, {
        "openapi": "3.0.3", "info": {"title": "Claims Owner", "version": "1"},
        "paths": {
            "/api/claims/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": True}],
                                         "responses": {"200": {}}}},
            "/api/claims/{id}/settle": {"post": {"parameters": [
                {"name": "id", "in": "path", "required": True},
                {"name": "legacy", "in": "query", "schema": {"enum": ["true"]}}], "responses": {"200": {}, "403": {}}}},
        },
    })
    relationships.ingest_authorization_policy(db, tid, {
        "roles": {"admin": {}, "billing": {}, "viewer": {}},
        "operations": {
            "GET /api/claims/{id}": {"allowedRoles": ["viewer", "billing", "admin"]},
            "POST /api/claims/{id}/settle": {"allowedRoles": ["billing", "admin"],
                                              "ownership": "owner", "ownerField": "owner"},
        },
        "resources": {"/api/claims/{id}": {"ownership": "owner", "ownerField": "owner"}},
    })
    intelligence.ingest_workflow(db, tid, {
        "name": "claim_settlement_setup",
        "states": [{"name": "draft"}, {"name": "approved"}, {"name": "settled"}],
        "stateProbe": {"method": "GET", "path": "/api/claims/{id}", "stateField": "status"},
        "setupOperations": [{"method": "POST", "path": "/api/claims/{id}/approve",
                             "identity": "carol", "body": {}}],
        "operations": [{
            "method": "POST", "path": "/api/claims/{id}/settle",
            "allowedRoles": ["billing", "admin"], "fromState": "approved", "toState": "settled",
            "expectedSecureStatusIn": [403, 409],
            "conditions": [
                {"kind": "input", "dimension": "query", "in": "query", "field": "legacy",
                 "operator": "eq", "value": "true", "source": "documented", "confidence": "documented"},
                {"kind": "state", "dimension": "state", "field": "status", "operator": "eq",
                 "value": "approved", "source": "documented", "confidence": "documented"},
            ],
        }],
    }, source="documentation")
    # Two draft objects owned by carol; setup approval operation is part of the evidenced workflow.
    for idx, cid in enumerate(("2", "3"), start=1):
        discovery.record_interaction(
            db, tid, method="GET", path=f"/api/claims/{cid}", status=200, identity="carol",
            response_excerpt=json.dumps({"id": cid, "owner": "carol", "status": "draft"}),
            evidence_action_id=200 + idx)
    inv, _ = _settle_inv(db, tid)
    assert inv["status"] == "ready_to_execute", inv["history"]
    plan = inv["plan"]
    assert [s["name"] for s in plan["steps"]] == ["setup-1", "precondition", "action", "postcondition"]
    assert plan["steps"][0]["path"] == "/api/claims/2/approve"
    assert plan["steps"][0]["identity"] == "carol"
    assert plan["steps"][0]["replay"]["path"] == "/api/claims/3/approve"
    assert plan["steps"][2]["identity"] == "bob"
    assert plan["steps"][2]["path"] == "/api/claims/2/settle?legacy=true"
    assert plan["steps"][2]["replay"]["path"] == "/api/claims/3/settle?legacy=true"
    viol = plan["conditionModel"]["satisfiedBy"]["violations"]
    assert any(v["type"] == "owner" for v in viol)
    assert plan["impact"]["type"] == "invalid_workflow_transition"
    assert plan["impact"]["stateField"] == "status" and plan["impact"]["toState"] == "settled"
    assert plan["replayPolicy"] == "fresh-object"
