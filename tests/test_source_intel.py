from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app import browser_intel, discovery, graph_query, intelligence, relationships, source_intel
from app.db import Database
from app.investigation_executor import execute_investigation, verify_execution


def _db(tmp_path):
    return Database(tmp_path / "m6.db")


PY_SOURCE = '''from fastapi import FastAPI, Depends
app = FastAPI()

def helper(user=Depends(get_current_user)):
    return user

@app.get("/api/projects/{project_id}")
def get_project(project_id: str, user=Depends(get_current_user)):
    if project.tenant_id != user.tenant_id:
        raise HTTPException(403)
    return db.query(Project).filter(Project.id == project_id).first()

@app.post("/api/orders/{id}/refund")
def refund(id: str, user=Depends(require_admin)):
    if order.status != "unpaid":
        raise HTTPException(409)
    validate_refund(id)
    password = request.json["password"]
    subprocess.run(["echo", "x"])
    return {"ok": True}

@app.route("/legacy", methods=["POST"])
def legacy():
    return {"ok": True}
'''

JS_SOURCE = '''const app = require("express")();
app.get('/api/projects/:id', requireAuth, tenantGuard, async (req, res) => {
  const p = await Project.findById(req.params.id);
  res.json(p);
});
app.post("/api/orders/:id/approve", requireAuth, requireRole('admin'), (req, res) => {
  validateOrder(req.body);
  res.json({ok: true});
});
'''

JAVA_SOURCE = '''@RestController
@RequestMapping("/api/users")
class UserController {
  @PreAuthorize("hasRole('ADMIN')")
  @GetMapping("/{id}")
  public User get(@PathVariable Long id) { return repo.findById(id); }

  @RequestMapping(value="/{id}/delete", method=RequestMethod.POST)
  public void del(@PathVariable Long id, @RequestBody Body b) { validate(b); repo.delete(id); }
}
'''

PHP_SOURCE = '''<?php
Route::middleware('auth')->get('/api/invoices/{id}', 'InvoiceController@show');
Route::post('/api/orders/{id}/approve', [OrderController::class, 'approve'])->middleware('role:admin');
Route::get('/api/open', function() { return 'x'; });
#[Route('/api/symfony/{id}', methods: ['GET'])]
public function show($id) { if ($this->denyAccessUnlessGranted('ROLE_USER')) { return validate($id); } }
'''


def test_source_language_parsers_graph_and_provenance(tmp_path):
    db = _db(tmp_path)
    files = [
        {"path": "app.py", "content": PY_SOURCE},
        {"path": "routes.js", "content": JS_SOURCE},
        {"path": "UserController.java", "content": JAVA_SOURCE},
        {"path": "routes.php", "content": PHP_SOURCE},
        {"path": "README.md", "content": "# docs"},
    ]
    res = source_intel.analyze_source_files(db, "t1", files)
    stats = res["stats"]
    assert stats["files"] == 5 and stats["errors"] and stats["errors"][0]["file"] == "README.md"
    assert stats["frameworks"].get("fastapi", 0) >= 3
    assert stats["frameworks"].get("express", 0) >= 2
    assert stats["frameworks"].get("spring", 0) >= 2
    assert stats["frameworks"].get("laravel", 0) >= 2

    routes = {(f["language"], f["method"], f["route"]) for f in res["routes"]}
    assert ("python", "GET", "/api/projects/{project_id}") in routes
    assert ("python", "POST", "/api/orders/{id}/refund") in routes
    assert ("python", "POST", "/legacy") in routes
    assert ("javascript", "GET", "/api/projects/:id") in routes
    assert ("javascript", "POST", "/api/orders/:id/approve") in routes
    assert ("java", "GET", "/api/users/{id}") in routes
    assert ("java", "POST", "/api/users/{id}/delete") in routes
    assert ("php", "GET", "/api/invoices/{id}") in routes
    assert ("php", "POST", "/api/orders/{id}/approve") in routes
    assert any(f["framework"] == "symfony" and "symfony" in f["route"] for f in res["routes"])

    # Python AST: helper function is represented but never becomes a bogus "GET /" operation.
    helper = next(f for f in res["facts"] if f["file"] == "app.py" and f["function"] == "helper")
    assert helper["route"] == "" and helper["isHandler"] is False
    assert "auth" in helper["guards"]
    ops = [n for n in intelligence.graph_payload(db, "t1")["nodes"] if n["kind"] == "operation"]
    assert all((n["properties"] or {}).get("path") != "/" for n in ops)

    proj = next(f for f in res["routes"] if f["route"] == "/api/projects/{project_id}")
    assert set(proj["guards"]) == {"auth", "tenant"}
    assert proj["tenantChecks"] is True and "Project" in proj["models"]
    assert proj["sourceLocation"] == "app.py:8" and proj["line"] == 8
    refund = next(f for f in res["routes"] if f["route"] == "/api/orders/{id}/refund")
    assert "role" in refund["guards"] and refund["allowedRoles"] == ["admin"]
    assert "validate_refund" in refund["validation"]
    assert refund["sinks"] and any("subprocess" in s for s in refund["sinks"])
    assert "password" in refund["sensitiveData"]
    assert refund["workflowConditions"] and any("unpaid" in c["condition"] for c in refund["workflowConditions"])

    js_approve = next(f for f in res["routes"] if f["file"] == "routes.js" and f["route"].endswith("/approve"))
    assert set(js_approve["guards"]) == {"auth", "role"} and js_approve["allowedRoles"] == ["admin"]
    assert js_approve["validation"]
    java_get = next(f for f in res["routes"] if f["language"] == "java" and f["route"] == "/api/users/{id}")
    assert "role" in java_get["guards"] and java_get["allowedRoles"] == ["admin"]
    php_inv = next(f for f in res["routes"] if f["language"] == "php" and f["route"] == "/api/invoices/{id}")
    assert "auth" in php_inv["guards"]
    assert any(e["line"] > 0 for e in php_inv["guardEvidence"])

    graph = intelligence.graph_payload(db, "t1")
    kinds = {n["kind"] for n in graph["nodes"]}
    relations = {e["relation"] for e in graph["edges"]}
    assert {"source_file", "controller", "source_function", "operation", "guard", "middleware",
            "validator", "sink", "data_model", "condition", "sensitive_data"} <= kinds
    assert {"defines", "declares_controller", "handles_operation", "guarded_by", "uses_middleware",
            "validates_input", "calls_sink", "accesses_model", "enforces_condition", "source_to_sink",
            "handles_sensitive_data"} <= relations
    src_fn = next(n for n in graph["nodes"] if n["kind"] == "source_function" and n["name"] == "get_project")
    assert src_fn["source"] == "source" and src_fn["properties"]["sourceLocation"] == "app.py:8"
    gw = graph_query.query_graph(db, "t1", start="operation:GET_/api/projects/{id}", depth=2)
    assert gw["counts"]["nodes"] >= 3 and gw["counts"]["edges"] >= 2
    kinds_q = {n["kind"] for n in gw["nodes"]}
    assert {"operation", "source_function", "guard"} <= kinds_q
    assert all("provenance" in n and n["provenance"]["source"] for n in gw["nodes"])


class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        p = self.path.split("?")[0]
        if p.startswith("/api/reports/"):
            return self._send(200, {"id": p.rsplit("/", 1)[-1], "tenant": "tenant-b", "secret": "TOP_SECRET"})
        if p.startswith("/api/docs/"):
            return self._send(200, {"id": p.rsplit("/", 1)[-1], "ok": True})
        if p.startswith("/api/secure"):
            if self.headers.get("Authorization") == "Bearer bob":
                return self._send(200, {"ok": True})
            return self._send(403, {"error": "denied"})
        return self._send(404, {"error": "no"})

    def do_POST(self):
        if self.path.startswith("/api/orders/") and self.path.endswith("/approve"):
            return self._send(200, {"ok": True, "status": "approved"})
        return self._send(404, {"error": "no"})


def test_source_runtime_correlation_executable_verified_and_deduped(tmp_path):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        db = _db(tmp_path)
        intelligence.add_identity_profile(db, "t1", "alice", role="viewer", tenant="tenant-a",
                                          headers={"Authorization": "Bearer alice"})
        intelligence.add_identity_profile(db, "t1", "bob", role="admin", tenant="tenant-b",
                                          headers={"Authorization": "Bearer bob"})
        relationships.ingest_authorization_policy(db, "t1", {
            "roles": {"admin": {"inherits": ["editor"], "permissions": ["admin:all"]},
                      "editor": {"permissions": ["doc:read"]}, "viewer": {"permissions": ["doc:read"]}}})
        py = '''from fastapi import FastAPI, Depends
app = FastAPI()
@app.get("/api/secure")
def secure(user=Depends(require_admin)): return {"ok": True}
@app.get("/api/reports/{id}")
def report(id: str, user=Depends(get_current_user)): return {"id": id}
@app.get("/api/unobserved/{id}")
def unobserved(id: str, user=Depends(get_current_user)): return {"id": id}
'''
        js = '''app.post("/api/orders/:id/approve", requireAuth, requireRole('admin'), (req,res)=>{ res.json({ok:true}); });
app.get("/api/docs/:id", requireAuth, requireRole('editor'), (req,res)=>{ res.json({ok:true}); });
'''
        analysis = source_intel.analyze_source_files(db, "t1", [
            {"path": "app.py", "content": py}, {"path": "routes.js", "content": js}])
        discovery.record_interaction(db, "t1", method="GET", path="/api/reports/1", status=200, identity="",
                                     response_excerpt='{"id":"1","tenant":"tenant-b","secret":"TOP_SECRET"}',
                                     evidence_action_id=101)
        discovery.record_interaction(db, "t1", method="POST", path="/api/orders/1/approve", status=200,
                                     identity="alice", response_excerpt='{"ok":true,"status":"approved"}',
                                     evidence_action_id=102)
        discovery.record_interaction(db, "t1", method="POST", path="/api/orders/1/approve", status=403,
                                     identity="bob", response_excerpt='{"error":"no"}', evidence_action_id=103)
        discovery.record_interaction(db, "t1", method="GET", path="/api/docs/1", status=200, identity="alice",
                                     response_excerpt='{"ok":true}', evidence_action_id=104)
        discovery.record_interaction(db, "t1", method="GET", path="/api/docs/1", status=200, identity="bob",
                                     response_excerpt='{"ok":true}', evidence_action_id=105)
        discovery.record_interaction(db, "t1", method="GET", path="/api/secure", status=403, identity="alice",
                                     response_excerpt='{"error":"denied"}', evidence_action_id=106)
        discovery.record_interaction(db, "t1", method="GET", path="/api/secure", status=200, identity="bob",
                                     response_excerpt='{"ok":true}', evidence_action_id=107)
        discovery.record_interaction(db, "t1", method="GET", path="/api/ghost/1", status=200, identity="alice",
                                     response_excerpt='{"x":1}', evidence_action_id=108)

        corr = source_intel.correlate_source_analysis(db, "t1", analysis)
        c = corr["correlation"]
        types = {d["type"] for d in c["discrepancies"]}
        assert {"missing_auth_guard", "role_guard_bypass"} <= types
        assert any(d["operation"] == "GET /api/reports/{id}" and d["identity"] == "anonymous" for d in c["discrepancies"])
        assert any(d["operation"] == "POST /api/orders/{id}/approve" and d["identity"] == "alice" for d in c["discrepancies"])
        # bob (admin) inherits editor: allowed on /api/docs -> not a discrepancy. alice (viewer) is.
        docs = [d for d in c["discrepancies"] if d["operation"] == "GET /api/docs/{id}"]
        assert len(docs) == 1 and docs[0]["identity"] == "alice"
        # enforced secure route is never a discrepancy
        assert not any("secure" in d["operation"] for d in c["discrepancies"])
        # inventory gaps + await list
        assert corr["sourceOnlyRoutes"] == 1 and corr["runtimeOnlyRoutes"] == 1
        gap_types = {g["type"] for g in corr["inventoryGaps"]}
        assert gap_types == {"source_route_unobserved", "runtime_route_unmapped"}
        # rerun is idempotent in the DB
        n_before = len(intelligence.list_investigations(db, "t1"))
        source_intel.correlate_source_analysis(db, "t1", analysis)
        assert len(intelligence.list_investigations(db, "t1")) == n_before

        invs = intelligence.list_investigations(db, "t1")
        discrepancy_invs = [i for i in invs if i["category"] == "source_runtime" and "discrepancy" in i["title"].lower()]
        assert len(discrepancy_invs) == 3  # reports anonymous, orders alice, docs alice; no docs bob/secure
        assert all(i["planSource"] == "auto" and (i.get("plan") or {}).get("steps") for i in discrepancy_invs)
        # verify executable plans against the live local runtime (not caller assertions)
        for inv in discrepancy_invs:
            res = execute_investigation(db, inv["id"], base_url=base, timeout_seconds=3)
            v = verify_execution(db, inv["id"], res["executionId"])
            assert v["status"] == "confirmed", (inv["title"], v, res["assertions"])
            assert res["assertions"]["impactVerified"] is True
        order_inv = next(i for i in discrepancy_invs if "orders" in i["title"])
        assert order_inv["plan"]["steps"][0]["identity"] == "alice"
        assert order_inv["plan"]["steps"][0]["expect_secure"]["status_in"] == [401, 403, 404]
        # no plan generated for secure route or inventory-only gap
        assert not any("secure" in i["title"] and (i.get("plan") or {}).get("steps") for i in invs)
        ghost = next(i for i in invs if "Runtime route missing" in i["title"])
        assert not (ghost.get("plan") or {}).get("steps") and ghost["status"] == "open"
    finally:
        srv.shutdown()


def test_authorization_model_policy_provenance_inheritance_and_context_tasks(tmp_path):
    db = _db(tmp_path)
    intelligence.add_identity_profile(db, "t1", "alice", role="viewer", tenant="tenant-a")
    intelligence.add_identity_profile(db, "t1", "bob", role="admin", tenant="tenant-b")
    pol = relationships.ingest_authorization_policy(db, "t1", {
        "roles": {"admin": {"inherits": ["editor"], "permissions": ["project:admin"]},
                  "editor": {"inherits": ["viewer"], "permissions": ["project:write"]},
                  "viewer": {"permissions": ["project:read"]}},
        "operations": {
            "GET /api/projects/{id}": {"allowedRoles": ["editor", "admin"], "tenantScoped": True},
            "POST /api/projects/{id}/archive": {"requiredPermissions": ["project:admin"], "ownership": "owner"},
        },
        "resources": {"/api/projects/{id}": {"tenantField": "tenant_id", "ownerField": "owner_id",
                                            "objectAccessRules": ["tenant_equals_resource"]}},
    })
    assert pol["roles"] == 3 and pol["operations"] == 2 and pol["resources"] == 1
    intelligence.upsert_node(db, "t1", "operation:PATCH /api/unpolicied/{id}", "operation",
                             "PATCH /api/unpolicied/{id}", {"method": "PATCH", "path": "/api/unpolicied/{id}"})
    # source guard evidence for GET projects (auth only, no tenant)
    source_intel.analyze_source_files(db, "t1", [{"path": "projects.js", "content":
        '''app.get('/api/projects/:id', requireAuth, (req,res)=>{ res.json(Project.findById(req.params.id)); });'''}])
    discovery.record_interaction(db, "t1", method="GET", path="/api/projects/2", status=200, identity="alice",
                                 response_excerpt='{"id":"2","tenant":"tenant-b"}', evidence_action_id=1)
    discovery.record_interaction(db, "t1", method="GET", path="/api/projects/1", status=403, identity="alice",
                                 response_excerpt='{"error":"denied"}', evidence_action_id=2)
    discovery.record_interaction(db, "t1", method="POST", path="/api/projects/2/archive", status=200,
                                 identity="alice", response_excerpt='{"archived":true}', evidence_action_id=3)
    model = relationships.build_authorization_model(db, "t1")
    assert model["roleInheritance"]["admin"] == ["editor"]
    assert model["roleInheritance"]["editor"] == ["viewer"]
    assert model["effectivePermissions"]["admin"] == ["project:admin", "project:read", "project:write"]
    get_pol = model["operationPolicies"]["GET /api/projects/{id}"]
    assert get_pol["tenantScoped"] is True and get_pol["provenance"] == "documented"
    assert get_pol["ownerField"] == "owner_id" and get_pol["tenantField"] == "tenant_id"
    assert "tenant_equals_resource" in get_pol["objectAccessRules"]
    archive_pol = model["operationPolicies"]["POST /api/projects/{id}/archive"]
    assert archive_pol["inferredRolesFromPermissions"] == ["admin"]
    assert "admin" in archive_pol["effectiveAllowedRoles"]
    assert model["resources"]["/api/projects/{id}"]["provenance"] == "documented"
    assert model["memberships"] and all(m["provenance"] == "observed" for m in model["memberships"])
    assert model["observedDenials"] and model["observedDenials"][0]["status"] == 403
    assert model["observedBoundaryAnomalies"] and model["observedBoundaryAnomalies"][0]["identity"] == "alice"
    assert any(u["label"] == "PATCH /api/unpolicied/{id}" for u in model["unknownPolicies"])
    assert any(s["operation"] == "GET /api/projects/{id}" and "auth" in s["guards"] for s in model["sourceExpectations"])
    assert model["provenance"]["documentedPolicies"] >= 2 and model["provenance"]["sourceGuards"] >= 1
    assert model["provenance"]["observedMemberships"] == 2 and model["provenance"]["observedDenials"] >= 1
    assert model["inferencePolicy"] == "successful responses are never treated as permission grants"
    # successful alice POST archive (observed) never creates a documented grant for viewer
    assert model["permissions"]["POST /api/projects/{id}/archive"]["allowedRoles"] == []
    assert "viewer" not in model["operationPolicies"]["POST /api/projects/{id}/archive"]["effectiveAllowedRoles"]
    assert model["contextTasksCreated"] >= 1
    with db.session() as c:
        tasks = [dict(r) for r in c.execute("SELECT kind,need,status FROM context_tasks WHERE target_id='t1'").fetchall()]
    assert any(t["kind"] == "identity_policy" and t["status"] == "queued" and "unpolicied" in t["need"] for t in tasks)
    # dedupe on rebuild
    model2 = relationships.build_authorization_model(db, "t1")
    assert model2["contextTasksCreated"] == 0


class _AccountHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/api/accounts/"):
            raw = json.dumps({"id": self.path.rsplit("/", 1)[-1], "org": "globex", "owner": "u2"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        else:
            raw = b'{"error":"no"}'
            self.send_response(404)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)


def test_combined_evidence_boundary_investigation_dedupe_and_trace(tmp_path):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _AccountHandler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        db = _db(tmp_path)
        intelligence.add_identity_profile(db, "t1", "alice", role="viewer", tenant="acme",
                                          headers={"Authorization": "Bearer alice"})
        intelligence.add_identity_profile(db, "t1", "bob", role="admin", tenant="globex",
                                          headers={"Authorization": "Bearer bob"})
        relationships.ingest_authorization_policy(db, "t1", {
            "roles": {"admin": {"inherits": ["editor"], "permissions": ["account:read"]},
                      "editor": {"permissions": ["account:read"]},
                      "viewer": {"permissions": ["account:read"]}},
            "operations": {"GET /api/accounts/{id}": {"allowedRoles": ["viewer", "admin"],
                                                      "tenantScoped": True, "ownership": "tenant"}},
            "resources": {"/api/accounts/{id}": {"tenantScoped": True, "tenantField": "org",
                                                 "objectAccessRules": ["tenant_equals_resource"]}},
        })
        js = '''app.get('/api/accounts/:id', requireAuth, (req,res)=>{ const a = db.findAccount(req.params.id); res.json(a); });'''
        analysis = source_intel.analyze_source_files(db, "t1", [{"path": "routes/accounts.js", "content": js}])
        assert analysis["stats"]["routes"] == 1
        discovery.record_interaction(db, "t1", method="GET", path="/api/accounts/2", status=200,
                                     identity="alice", response_excerpt='{"id":"2","org":"globex","owner":"u2"}',
                                     evidence_action_id=11)
        discovery.record_interaction(db, "t1", method="GET", path="/api/accounts/2", status=200,
                                     identity="bob", response_excerpt='{"id":"2","org":"globex","owner":"u2"}',
                                     evidence_action_id=12)
        obs = browser_intel.BrowserObserver(db, "t1", "acct-seq", identity="alice", base_url=base)
        obs.emit({"type": "navigation", "url": base + "/accounts/2", "state": "detail"})
        obs.emit({"type": "ui_action", "action": "view_account", "selector": "#acct"})
        obs.emit({"type": "network", "requestId": "q1", "method": "GET", "url": base + "/api/accounts/2",
                  "status": 200, "body": '{"id":"2","org":"globex","owner":"u2"}', "evidenceActionId": 13})
        obs.emit({"type": "storage", "storageType": "localStorage", "key": "authToken", "value": "secret-token"})
        browser_summary = obs.finalize(analyze=False)
        assert browser_summary["interactions"] == 1
        intelligence.generate_invariants(db, "t1")
        corr = source_intel.correlate_source_analysis(db, "t1", analysis)
        assert corr["matchedRoutes"] == 1 and corr["sourceOnlyRoutes"] == 0

        combined = source_intel.build_combined_investigations(db, "t1")
        assert combined["count"] >= 1
        item = next(c for c in combined["combined"] if c["type"] == "tenant_boundary")
        assert item["identity"] == "alice"
        srcs = set(item["evidenceSources"])
        assert {"source", "runtime", "browser", "identity", "authorization", "source_policy_gap"} <= srcs
        invs = intelligence.list_investigations(db, "t1")
        boundary = [i for i in invs if i["title"].startswith("Combined policy/runtime tenant boundary")]
        assert len(boundary) == 1 and boundary[0]["planSource"] == "auto"
        inv = boundary[0]
        se = json.loads(inv["supportingEvidence"])
        assert {"source", "runtime", "browser", "identity", "authorization"} <= set(se["evidenceSources"])
        ce = se["combinedEvidence"]
        assert ce["source"]["file"] == "routes/accounts.js" and ce["source"]["line"] >= 1
        assert ce["browser"][0]["sequenceId"] == "acct-seq" and ce["browser"][0]["uiAction"] == "view_account"
        assert ce["identity"][0]["profile"] == "alice" and ce["identity"][0]["tenant"] == "acme"
        assert ce["boundary"]["observedValues"] == ["globex", "u2"] and ce["boundary"]["callerTenant"] == "acme"
        # dedupe: second run must not create/duplicate investigations
        n_before = len(invs)
        combined2 = source_intel.build_combined_investigations(db, "t1")
        assert len(intelligence.list_investigations(db, "t1")) == n_before
        assert combined2["count"] == 1
        assert combined2["combined"][0]["investigationId"] == inv["id"]

        res = execute_investigation(db, inv["id"], base_url=base, timeout_seconds=3)
        assert res["assertions"]["impactModel"]["type"] == "tenant_boundary_violation"
        assert res["assertions"]["impactModel"]["demonstrated"] is True
        v = verify_execution(db, inv["id"], res["executionId"])
        assert v["status"] == "confirmed"
        trace = graph_query.evidence_trace(db, "t1", inv["id"])
        assert trace is not None and trace["evidenceSources"]
        assert trace["verifications"] and trace["executions"][0]["assertions"]["impactVerified"] is True
        assert trace["browser"]["sequenceIds"] == ["acct-seq"] and trace["browser"]["events"]
        assert trace["runtime"]["interactions"] and trace["graph"]["nodes"] and trace["graph"]["edges"]
        assert any(n["kind"] == "source_function" for n in trace["graph"]["nodes"])
        assert any(inter["sequence_id"] == "acct-seq" for inter in trace["runtime"]["interactions"])
        # raw storage secret never persisted
        with db.session() as c:
            payloads = [r["payload_json"] for r in c.execute("SELECT payload_json FROM browser_events WHERE target_id='t1'").fetchall()]
        assert all("secret-token" not in p for p in payloads)
    finally:
        srv.shutdown()


def test_source_browser_api_endpoints_and_agent_action(tmp_path, make_app):
    client, app, _ = make_app()
    src = client.post("/api/targets/t1/source/analyze", json={"files": [
        {"path": "main.py", "content": "from fastapi import FastAPI, Depends\napp=FastAPI()\n@app.get('/api/items/{id}')\ndef item(id: str, user=Depends(get_current_user)):\n    return {}\n"}]})
    assert src.status_code == 200
    body = src.json()
    assert body["stats"]["routes"] == 1 and body["routes"][0]["guards"] == ["auth"]
    assert "correlation" in body

    events = [
        {"type": "navigation", "url": "http://app.test/cart", "state": "cart"},
        {"type": "ui_action", "action": "checkout_click", "selector": "#checkout"},
        {"type": "network", "requestId": "n1", "method": "POST", "url": "http://app.test/api/cart/1/checkout",
         "status": 200, "body": '{"cart":{"id":"1","status":"checked_out"}}'},
        {"type": "navigation", "url": "http://app.test/order/1", "state": "ordered"},
        {"type": "network", "requestId": "n2", "method": "GET", "url": "http://app.test/api/cart/1",
         "status": 200, "body": '{"id":"1","status":"checked_out"}'},
        {"type": "storage", "storageType": "localStorage", "key": "jwt", "value": "raw-jwt-value"},
    ]
    ev = client.post("/api/targets/t1/browser/events", json={"sequenceId": "api-seq", "identity": "alice",
                                                             "baseUrl": "http://app.test", "events": events})
    assert ev.status_code == 200
    evb = ev.json()
    assert evb["eventsAccepted"] == 6 and evb["interactionsRecorded"] == 2 and evb["workflowsMined"] == 1
    assert client.post("/api/targets/t1/browser/events", json={"events": []}).status_code == 400

    gq = client.get("/api/targets/t1/graph/query", params={"kind": "operation"})
    assert gq.status_code == 200 and gq.json()["nodes"]
    assert client.post("/api/targets/t1/authorization/policy", json={
        "roles": {"admin": {"inherits": ["viewer"]}}, "operations": {"GET /api/items/{id}": {"allowedRoles": ["viewer"]}}}).status_code == 200
    authz = client.get("/api/targets/t1/authorization-model").json()
    assert authz["roleInheritance"]["admin"] == ["viewer"] and authz["operationPolicies"]
    comb = client.post("/api/targets/t1/intelligence/combine")
    assert comb.status_code == 200 and "combined" in comb.json()
    invs = client.get("/api/targets/t1/investigations").json()["investigations"]
    trace = client.get(f"/api/investigations/{invs[0]['id']}/evidence-trace")
    assert trace.status_code == 200 and trace.json()["investigation"]["id"] == invs[0]["id"]
    # capture endpoint refuses unconfigured targets / arbitrary base URLs
    assert client.post("/api/targets/t1/browser/capture", json={"cdpUrl": "http://127.0.0.1:9222"}).status_code == 400

    # agent action integrates browser events + context brief summaries
    db = Database(tmp_path / "agent.db")
    res = intelligence.apply_agent_intel_action(db, "t9", "agt-1", {
        "action": "record_browser_event", "sequenceId": "agent-seq", "analyze": False,
        "events": [{"type": "navigation", "url": "http://app.test/home", "state": "home"},
                   {"type": "network", "requestId": "a1", "method": "GET",
                    "url": "http://app.test/api/me", "status": 200, "body": '{"id":"1"}'}]})
    assert res["ok"] and res["result"]["interactionsRecorded"] == 1
    brief = intelligence.context_brief(db, "t9")
    assert brief["browserSummary"]["events"] >= 2 and brief["browserSummary"]["sequences"] == 1
    assert {"sourceSummary", "browserSummary", "authorizationSummary"} <= set(brief)


def test_cross_framework_benchmark_v6_metrics(tmp_path):
    import shutil
    import pytest
    if shutil.which("node") is None:
        pytest.skip("node executable not available for the Node.js benchmark lab")
    from benchmarks.run_benchmark_v6 import main as v6_main

    out = tmp_path / "v6.json"
    report = v6_main(["--skip-legacy", "--output", str(out)])
    assert out.is_file()
    loaded = json.loads(out.read_text())
    assert loaded["schema"] == "rth-phase2-benchmark-v6"
    assert set(loaded["apps"]) == {"ledger_node", "helpdesk_fastapi"}
    m = loaded["metrics"]
    assert m["source_analysis_coverage"] == 1.0 and m["source_routes_detected"] == 10
    assert m["source_guard_detection_accuracy"] == 1.0 and m["source_guards_exact_matches"] == 10
    assert m["runtime_observation_coverage"] == 1.0 and m["runtime_operations_observed"] == 10
    assert m["workflow_reconstruction_accuracy"] == 1.0 and m["workflow_spurious_transitions"] == 0
    assert m["authorization_relationship_accuracy"] == 1.0
    assert m["ground_truth_findings"] == 5 and m["unique_confirmed_findings"] == 5
    assert m["vulnerability_recall"] == 1.0 and m["false_positives"] == 0 and m["precision"] == 1.0
    assert m["context_tasks_resolved"] > 0 and m["context_tasks_unavailable"] >= 1
    assert m["model_tokens"] == 0 and m["cost_per_confirmed_finding_usd"] == 0.0
    assert m["time_to_first_confirmed_s"] is not None
    for key, app in loaded["apps"].items():
        assert app["source"]["stats"]["errors"] == []
        assert app["browser"]["rawStorageSecretPersisted"] is False
        assert app["execution"]["negativeControlsConfirmed"] == []
        assert app["execution"]["rawConfirmed"] >= app["execution"]["uniqueTrueConfirmed"] >= 1
        confirmed = [r for r in app["execution"]["results"] if r["status"] == "confirmed"]
        assert confirmed and all(r["planSource"] == "auto" for r in confirmed)
        assert app["pipeline"]["combined"]["evidenceSourcesUnion"]
