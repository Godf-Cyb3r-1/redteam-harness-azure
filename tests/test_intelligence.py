from __future__ import annotations

import sqlite3

import pytest

from app import intelligence
from app.db import Database
from app.investigation_executor import execute_investigation, verify_execution


def _db(tmp_path):
    return Database(tmp_path / "intel.db")


OPENAPI = {
    "openapi": "3.0.3", "info": {"title": "Mini API", "version": "1"},
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearer": []}],
    "paths": {
        "/api/projects/{id}": {
            "get": {"parameters": [{"name": "id", "in": "path"}], "responses": {"200": {}}},
            "delete": {"parameters": [{"name": "id", "in": "path"}], "responses": {"200": {}}},
        },
        "/api/orders/{id}/refund": {"post": {"parameters": [{"name": "id", "in": "path"}],
                                             "requestBody": {"content": {"application/json": {"schema": {"properties": {"amount": {"type": "number"}}}}}},
                                             "responses": {"200": {}}}},
        "/api/public": {"get": {"security": [], "responses": {"200": {}}}},
    },
}


def test_schema_versioning_recreation_and_multiple_paths(tmp_path):
    p1, p2 = tmp_path / "a.db", tmp_path / "b.db"
    db1 = Database(p1)
    db2 = Database(p2)
    intelligence.ensure_schema(db1)
    with db1.session() as c:
        versions = [r[0] for r in c.execute("SELECT version FROM schema_migrations ORDER BY version")]
    assert versions == [1, 2, 3, 4, 5, 6, intelligence.LATEST_SCHEMA_VERSION] and intelligence.LATEST_SCHEMA_VERSION == 7
    intelligence.ensure_schema(db1)  # idempotent
    with db2.session() as c:
        assert c.execute("SELECT count(*) FROM sqlite_master WHERE name='schema_migrations'").fetchone()[0] == 0
    # recreate/replace DB file at same path: no process cache may skip migrations
    p1.unlink()
    for suffix in ("-wal", "-shm"):
        q = p1.parent / (p1.name + suffix)
        if q.exists():
            q.unlink()
    db1b = Database(p1)
    intelligence.ensure_schema(db1b)
    with db1b.session() as c:
        assert [r[0] for r in c.execute("SELECT version FROM schema_migrations ORDER BY version")] == [1, 2, 3, 4, 5, 6, 7]
        cols = {r["name"] for r in c.execute("PRAGMA table_info(investigations)")}
        assert "plan_json" in cols
    # v1-only DB upgrades to latest rather than skipping
    db3 = Database(tmp_path / "v1.db")
    with db3.session() as c:
        c.execute("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, description TEXT NOT NULL DEFAULT '')")
        c.execute("INSERT INTO schema_migrations VALUES(1,'x','v1')")
    intelligence._migration_v1(db3)
    intelligence.ensure_schema(db3)
    with db3.session() as c:
        assert [r[0] for r in c.execute("SELECT version FROM schema_migrations ORDER BY version")] == [1, 2, 3, 4, 5, 6, 7]


def test_identity_profiles_crud_and_isolation(tmp_path):
    db = _db(tmp_path)
    p = intelligence.add_identity_profile(db, "t1", "alice", role="viewer", tenant="a",
                                          headers={"Authorization": "Bearer a"}, cookies={"sid": "x"})
    assert p["role"] == "viewer" and p["headers"]["Authorization"] == "Bearer a"
    assert intelligence.list_identity_profiles(db, "t2") == []
    assert intelligence.delete_identity_profile(db, "t2", "alice") is False
    assert intelligence.delete_identity_profile(db, "t1", "alice") is True


def test_graph_generation_dedupe_scheduling_and_agent_actions(tmp_path):
    db = _db(tmp_path)
    a = intelligence.add_identity_profile(db, "t1", "alice", role="viewer", tenant="a")
    intelligence.add_identity_profile(db, "t2", "bob", role="admin", tenant="b")
    res = intelligence.ingest_openapi(db, "t1", OPENAPI, source="test")
    assert res["operations"] == 4 and res["authNodes"] == 1
    assert intelligence.graph_payload(db, "t2")["nodes"] == []  # target isolation
    intelligence.upsert_node(db, "t1", "object:project", "object", "project", {"sampleIds": {"id": "1"}})
    first = intelligence.generate_investigations(db, "t1")
    assert len(first) >= 6 and {"authorization", "business_logic", "differential", "chain"} <= {i["category"] for i in first}
    required = {"id", "title", "category", "component", "identity", "objectRef", "weakness",
                "supportingEvidence", "assumptions", "expectedSecure", "expectedVulnerable",
                "testPlan", "verificationCriteria", "priority", "confidence", "infoGain", "status", "history", "plan"}
    assert all(required <= set(i) for i in first)
    assert any(i["category"] == "authorization" and i["plan"].get("steps") for i in first)
    # dedupe
    n = len(intelligence.list_investigations(db, "t1"))
    intelligence.generate_investigations(db, "t1")
    assert len(intelligence.list_investigations(db, "t1")) == n

    # add a newly observed protected operation not present when generation ran -> coverage gap
    intelligence.upsert_node(db, "t1", "operation:GET_/api/new/{id}", "operation", "GET /api/new/{id}",
                             {"method": "GET", "path": "/api/new/{id}", "parameters": [{"name": "id", "in": "path"}],
                              "securityRequired": True}, source="agent:test")
    gaps = intelligence.coverage_gaps(db, "t1")
    assert gaps and any(g["dimension"] in ("operations", "identities", "workflows") for g in gaps)
    sched = intelligence.schedule_from_coverage(db, "t1", max_tasks=3)
    assert sched["created"] <= 3 and sched["created"] >= 1

    # agent-contributed intelligence actions with provenance/status boundary
    r = intelligence.apply_agent_intel_action(db, "t1", "agt-1", {
        "action": "add_node", "nodeKey": "component:checkout", "kind": "component", "name": "checkout",
        "observed": True, "evidenceActionId": 12})
    assert r["ok"]
    node = next(n for n in intelligence.graph_payload(db, "t1")["nodes"] if n["key"] == "component:checkout")
    assert node["source"] == "agent:agt-1" and node["confidence"] == "observed"
    assert intelligence.apply_agent_intel_action(db, "t2", "agt-1", {
        "action": "add_node", "nodeKey": "component:x", "kind": "component"})["ok"]
    assert all(n["key"] != "component:x" for n in intelligence.graph_payload(db, "t1")["nodes"])
    r = intelligence.apply_agent_intel_action(db, "t1", "agt-1", {
        "action": "record_identity_observation", "name": "carol", "role": "support", "tenant": "a",
        "observation": "support role can read org members", "evidenceActionId": 13})
    assert r["ok"]
    assert any(n["key"] == "identity:carol" for n in intelligence.graph_payload(db, "t1")["nodes"])
    inv_res = intelligence.apply_agent_intel_action(db, "t1", "agt-1", {
        "action": "create_investigation", "title": "Support user reads org members",
        "category": "authorization", "expectedSecure": "403", "evidence": "action 13"})
    assert inv_res["ok"] and inv_res["investigation"]["id"]
    iid = inv_res["investigation"]["id"]
    denied = intelligence.apply_agent_intel_action(db, "t1", "agt-1", {
        "action": "update_investigation", "id": iid, "status": "confirmed"})
    assert denied["ok"] is False and "verification statuses" in denied["error"]
    req = intelligence.apply_agent_intel_action(db, "t1", "agt-1", {
        "action": "request_execution", "id": iid,
        "plan": {"steps": [{"name": "a", "method": "GET", "path": "/x", "expect_secure": {"status_in": [403]}}]}})
    assert req["ok"] and req["status"] == "execution_requested" and req.get("requestId")


def test_executor_and_verification_require_real_execution(tmp_path):
    # local server with a known auth bug and a secure endpoint
    import json, threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            if self.path == "/bug":
                body = b'{"secret":"s"}'; self.send_response(200)
            elif self.path == "/secure":
                body = b'{"error":"denied"}'; self.send_response(403)
            else:
                body = b'{}'; self.send_response(404)
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H); base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        db = _db(tmp_path)
        intelligence.add_identity_profile(db, "t1", "alice", role="viewer", tenant="a")
        inv = intelligence.create_investigation(
            db, "t1", title="Bug probe", category="authorization", expected_secure="403 denied",
            expected_vulnerable="200 secret", test_plan="GET /bug", verification_criteria="secure should deny",
            plan={"replay": True, "steps": [
                {"name": "action", "method": "GET", "path": "/bug", "expect_secure": {"status_in": [401, 403]}}]})
        # caller-supplied assertions are not accepted by verify_investigation
        with pytest.raises(TypeError):
            intelligence.verify_investigation(db, inv["id"], expected_behavior="x", actual_behavior="y")
        res = execute_investigation(db, inv["id"], base_url=base, timeout_seconds=3)
        assert res["assertions"]["vulnerabilityObserved"] is True
        assert res["assertions"]["replayConsistent"] is True
        v = intelligence.verify_investigation(db, inv["id"], execution_id=res["executionId"])
        assert v["status"] == "confirmed" and v["integrityHash"] == res["integrityHash"]
        # tampering with execution evidence must prevent confirmation
        with db.session() as c:
            c.execute("UPDATE execution_runs SET integrity_hash='tampered' WHERE id=?", (res["executionId"],))
        inv2 = intelligence.create_investigation(
            db, "t1", title="Bug probe 2", category="authorization", expected_secure="403",
            expected_vulnerable="200", test_plan="GET /bug", verification_criteria="secure should deny",
            plan={"replay": True, "steps": [
                {"name": "action", "method": "GET", "path": "/bug", "expect_secure": {"status_in": [403]}}]})
        res2 = execute_investigation(db, inv2["id"], base_url=base, timeout_seconds=3)
        with db.session() as c:
            c.execute("UPDATE execution_runs SET integrity_hash='tampered' WHERE id=?", (res2["executionId"],))
        v2 = intelligence.verify_investigation(db, inv2["id"], execution_id=res2["executionId"])
        assert v2["status"] == "inconclusive"
        # secure endpoint: expectation holds -> rejected
        inv3 = intelligence.create_investigation(
            db, "t1", title="Secure probe", category="authorization", expected_secure="403",
            expected_vulnerable="200", test_plan="GET /secure", verification_criteria="deny",
            plan={"replay": True, "steps": [
                {"name": "action", "method": "GET", "path": "/secure", "expect_secure": {"status_in": [401, 403]}}]})
        res3 = execute_investigation(db, inv3["id"], base_url=base, timeout_seconds=3)
        v3 = intelligence.verify_investigation(db, inv3["id"], execution_id=res3["executionId"])
        assert v3["status"] == "rejected"
        cov = intelligence.coverage_summary(db, "t1")["dimensions"]
        assert {"identities", "roles", "tenants", "investigations", "invariants"} <= set(cov)
    finally:
        srv.shutdown()


def test_intelligence_api_scope_and_no_caller_verification(make_app):
    client, app, _ = make_app()
    assert client.post("/api/targets/t1/identity-profiles", json={
        "name": "alice", "role": "viewer", "tenant": "a", "headers": {"Authorization": "Bearer a"}}).status_code == 200
    assert client.post("/api/targets/t1/identity-profiles", json={"name": "alice", "role": "viewer"}).status_code == 200
    assert client.get("/api/targets/t2/identity-profiles").json()["profiles"] == []
    assert client.post("/api/targets/t1/application-graph/ingest-openapi", json={"spec": OPENAPI}).json()["operations"] == 4
    assert client.post("/api/targets/t1/investigations/generate").json()["generated"] >= 6
    invs = client.get("/api/targets/t1/investigations").json()["investigations"]
    iid = invs[0]["id"]
    bad = client.post(f"/api/investigations/{iid}/verify", json={
        "expectedBehavior": "x", "actualBehavior": "y", "assertionPassed": True,
        "reproducible": True, "artifactHash": "h"})
    assert bad.status_code == 400
    assert client.post(f"/api/investigations/{iid}/verify", json={}).status_code == 400
    gaps = client.get("/api/targets/t1/coverage-gaps").json()
    assert client.post("/api/targets/t1/identity-profiles", json={"name": "bob", "role": "admin", "tenant": "b"}).status_code == 200
    gaps = client.get("/api/targets/t1/coverage-gaps").json()
    assert gaps["count"] >= 1
    assert client.post("/api/targets/t1/coverage-gaps/schedule", json={"maxTasks": 2}).status_code == 200
    # execution endpoint refuses arbitrary base URL / unconfigured target
    assert client.post(f"/api/investigations/{iid}/execute", json={"baseUrl": "http://evil.test"}).status_code == 400


def test_workflow_invariants_differential_plans_and_continuation(tmp_path):
    db = _db(tmp_path)
    intelligence.add_identity_profile(db, "t1", "alice", role="viewer", tenant="a")
    intelligence.add_identity_profile(db, "t1", "bob", role="admin", tenant="b")
    intelligence.upsert_node(db, "t1", "object:order", "object", "order", {"sampleIds": {"id": "1"}})
    res = intelligence.ingest_workflow(db, "t1", {
        "name": "refund", "states": [{"name": "unpaid", "initial": True}, {"name": "refunded"}],
        "stateProbe": {"method": "GET", "path": "/api/orders/{id}"},
        "operations": [{"method": "POST", "path": "/api/orders/{id}/refund", "allowedRoles": ["admin"],
                        "fromState": "unpaid", "toState": "refunded", "expectedSecureStatusIn": [400, 403, 409]}]})
    assert res["operations"] == 1
    invs_before = intelligence.generate_invariants(db, "t1")
    assert invs_before and any(i["rule"].get("type") == "workflow_precondition" for i in invs_before)
    wf_inv = intelligence.create_investigation(
        db, "t1", title="Workflow refund unpaid", category="business_logic", component="wf",
        object_ref="/api/orders/{id}/refund", expected_secure="deny", expected_vulnerable="allow",
        test_plan="state sequence", verification_criteria="deny")
    diff_inv = intelligence.create_investigation(
        db, "t1", title="Differential tenant project", category="differential", component="api",
        object_ref="/api/projects/{id}", identity="(matrix)", weakness="compare roles",
        expected_secure="deny", expected_vulnerable="allow", test_plan="compare", verification_criteria="deny")
    # object sample id for projects path
    intelligence.upsert_node(db, "t1", "object:project", "object", "project", {"sampleIds": {"id": "1"}})
    intelligence.upsert_node(db, "t1", "operation:GET_/api/projects/{id}", "operation", "GET /api/projects/{id}",
                             {"method": "GET", "path": "/api/projects/{id}", "securityRequired": True})
    out = intelligence.generate_investigation_plans(db, "t1")
    wf_plan = next(i for i in intelligence.list_investigations(db, "t1") if i["id"] == wf_inv["id"])
    assert wf_plan["planSource"] == "auto" and wf_plan["status"] == "ready_to_execute"
    steps = wf_plan["plan"]["steps"]
    assert [s["name"] for s in steps] == ["precondition", "action", "postcondition"] and steps[0]["path"] == "/api/orders/1"
    diff = next(i for i in intelligence.list_investigations(db, "t1") if i["id"] == diff_inv["id"])
    assert diff["planSource"] == "auto" and diff["plan"]["differential"]["identities"] == ["bob", "alice"]
    # unsupported category lifecycle
    un = intelligence.create_investigation(db, "t1", title="Novel check", category="novel_category",
                                          expected_secure="x", expected_vulnerable="y", test_plan="x")
    intelligence.generate_investigation_plans(db, "t1")
    un_row = next(i for i in intelligence.list_investigations(db, "t1") if i["id"] == un["id"])
    assert un_row["status"] == "unsupported"
    report = intelligence.discovery_efficiency_report(db, "t1")
    assert report["totalHypotheses"] == len(intelligence.list_investigations(db, "t1"))
    assert len(report["fates"]) == report["totalHypotheses"]
    assert report["withValidPlans"] >= 2 and report["automaticPlans"] >= 2
    assert "awaitingContext" in report and "unsupported" in report


def test_controlled_benchmark_paired_and_machine_readable(tmp_path):
    from benchmarks.run_benchmark import main
    out = tmp_path / "report.json"
    report = main(["--output", str(out)])
    assert out.is_file()
    loaded = __import__("json").loads(out.read_text())
    assert loaded["schema"] == "rth-phase2-benchmark-v5"
    assert report["baseline"]["anonymous"]["confirmed"] == 0
    assert report["baseline"]["authenticated"]["confirmed"] == 0
    u = report["upgraded"]
    assert u["hypotheses_generated"] >= 15
    assert u["auto_plans_generated"] >= 4 and u["manual_plans_supplied"] == 1
    assert u["auto_confirmed"] == 7 and u["manual_confirmed"] == 0
    assert u["auto_rejected"] >= 1 and u["manual_rejected"] == 1
    assert u["vulnerability_recall"] == 1.0
    assert u["time_to_first_confirmed_s"] is not None
    assert {"operations", "identities", "roles", "tenants", "investigations", "invariants"} <= set(u["coverage"])
    eff = u["efficiency"]
    assert eff["totalHypotheses"] == u["hypotheses_generated"] and len(eff["fates"]) == eff["totalHypotheses"]
    assert eff["automaticPlans"] >= 4 and eff["manualPlans"] == 1
    assert eff["plansExecuted"] == u["investigations_executed"] and eff["confirmed"] == 7
    assert eff["awaitingContext"] >= 1


def test_workflow_mining_context_acquisition_and_ticket_workflow(tmp_path):
    from app import discovery
    db = _db(tmp_path)
    intelligence.add_identity_profile(db, "t1", "alice", role="viewer", tenant="a")
    discovery.record_interaction(db, "t1", method="GET", path="/api/tickets/1", status=200,
                                 identity="alice", response_excerpt='{"id":"1","status":"open"}', evidence_action_id=1)
    discovery.record_interaction(db, "t1", method="POST", path="/api/tickets/1/close", status=200,
                                 identity="alice", response_excerpt='{"ticket":{"id":"1","status":"closed"}}', evidence_action_id=2)
    discovery.record_interaction(db, "t1", method="GET", path="/api/tickets/1", status=200,
                                 identity="alice", response_excerpt='{"id":"1","status":"closed"}', evidence_action_id=3)
    mined = discovery.mine_workflows(db, "t1")
    assert mined["workflowsMined"] == 1
    wf = mined["workflows"][0]
    assert wf["provenance"]["source"] == "mined:interactions" and wf["stateProbe"]["path"] == "/api/tickets/{id}"
    op = wf["operations"][0]
    assert op["method"] == "POST" and op["path"] == "/api/tickets/{id}/close" and op["fromState"] == "open" and op["toState"] == "closed"
    invs = intelligence.generate_investigations(db, "t1")
    ticket_inv = next(i for i in invs if "tickets" in i["title"] and i["category"] == "business_logic")
    assert ticket_inv["status"] == "awaiting_context" and ticket_inv["planSource"] == "none"
    tasks = discovery.execute_context_tasks(db, "t1", max_tasks=6)
    assert tasks["tasksExecuted"] >= 1 and tasks["resolved"] >= 1
    refreshed = next(i for i in intelligence.list_investigations(db, "t1") if i["id"] == ticket_inv["id"])
    assert refreshed["status"] == "ready_to_execute" and refreshed["planSource"] == "auto"
    assert [s["name"] for s in refreshed["plan"]["steps"]] == ["precondition", "action", "postcondition"]
    assert refreshed["plan"]["steps"][1]["path"] == "/api/tickets/1/close"
    invr = next(i for i in intelligence.list_invariants(db, "t1") if "workflow" in i["statement"].lower())
    assert invr["source"] == "inferred" and invr["status"] == "candidate"
    with pytest.raises(ValueError):
        discovery.validate_invariant(db, invr["id"], passed=True, evidence={"executionId": 1}, artifact_hash="")
    ok = discovery.validate_invariant(db, invr["id"], passed=True, evidence={"executionId": 1}, artifact_hash="abc")
    assert ok["status"] == "validated" and ok["source"] == "inferred"
    ref = discovery.validate_invariant(db, invr["id"], passed=False, evidence={"executionId": 2})
    assert ref["status"] == "refuted"


def test_execution_queue_agent_request_process_and_retry_suppression(tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from app import discovery
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            b = b'{"secret":"ok"}'; self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H); base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        db = _db(tmp_path)
        inv = intelligence.create_investigation(
            db, "t1", title="Queued bug", category="authorization", expected_secure="403",
            expected_vulnerable="200 secret", test_plan="GET /bug", verification_criteria="deny",
            plan={"replay": True, "steps": [{"name": "action", "method": "GET", "path": "/x",
                                            "expect_secure": {"status_in": [403]}}]}, plan_source="auto")
        r = intelligence.apply_agent_intel_action(db, "t1", "agt-1", {"action": "request_execution", "id": inv["id"]})
        assert r["ok"] and r["requestId"]
        r2 = intelligence.apply_agent_intel_action(db, "t1", "agt-1", {"action": "request_execution", "id": inv["id"]})
        assert r2["requestId"] == r["requestId"]  # dedup active request
        out = discovery.process_execution_queue(db, base, target_id="t1", max_tasks=2, timeout_seconds=3)
        assert out["processed"] == 1 and out["results"][0]["status"] == "completed"
        assert out["results"][0]["verification"] == "confirmed"
        rep = discovery.context_report(db, "t1")
        assert rep["counts"]["queueCompleted"] == 1
        with db.session() as c:
            statuses = [r[0] for r in c.execute("SELECT status FROM investigations WHERE id=?", (inv["id"],))]
        assert statuses == ["verified"]
        # failed plan should not auto-retry
        bad = intelligence.create_investigation(
            db, "t1", title="Bad plan", category="authorization", expected_secure="403",
            plan={"steps": [{"name": "a", "method": "GET", "path": "http://evil.test/x", "expect_secure": {"status_in": [403]}}]})
        discovery.enqueue_execution(db, "t1", bad["id"], requested_by="test")
        out2 = discovery.process_execution_queue(db, base, target_id="t1", max_tasks=2)
        assert out2["results"][0]["status"] == "failed"
        out3 = discovery.process_execution_queue(db, base, target_id="t1", max_tasks=2)
        assert out3["processed"] == 0  # not retried
    finally:
        srv.shutdown()


def test_invariant_impact_gate_and_behavior_correlation(tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from app import discovery
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            b = b'{"error":"bad"}'; self.send_response(500); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H); base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        db = _db(tmp_path)
        inv = intelligence.create_investigation(
            db, "t1", title="Mismatch without impact", category="authorization", expected_secure="403",
            expected_vulnerable="200 data", test_plan="GET /bad", verification_criteria="deny",
            plan={"replay": True, "steps": [{"name": "a", "method": "GET", "path": "/bad",
                                            "expect_secure": {"status_in": [403]}}]})
        res = execute_investigation(db, inv["id"], base_url=base, timeout_seconds=3)
        assert res["assertions"]["vulnerabilityObserved"] is True and res["assertions"]["impactVerified"] is False
        v = intelligence.verify_investigation(db, inv["id"], execution_id=res["executionId"])
        assert v["status"] == "inconclusive"  # mismatch alone is not a confirmed vulnerability
        # behavior correlation: documented auth op observed 200 anonymously -> discrepancy hypothesis
        intelligence.ingest_openapi(db, "t1", {"openapi": "3.0.0", "info": {"title": "X", "version": "1"},
            "components": {"securitySchemes": {"b": {"type": "http"}}}, "security": [{"b": []}],
            "paths": {"/api/items/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}], "responses": {"200": {}}}}}})
        discovery.record_interaction(db, "t1", method="GET", path="/api/items/1", status=200, identity="",
                                     response_excerpt='{"secret":"leak"}', evidence_action_id=7)
        corr = discovery.correlate_behavior(db, "t1")
        assert corr["count"] >= 1 and any(f["type"] == "auth_discrepancy" for f in corr["findings"])
    finally:
        srv.shutdown()
