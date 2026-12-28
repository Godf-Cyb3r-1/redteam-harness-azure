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
    assert versions == [1, intelligence.LATEST_SCHEMA_VERSION]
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
        assert [r[0] for r in c.execute("SELECT version FROM schema_migrations ORDER BY version")] == [1, 2]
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
        assert [r[0] for r in c.execute("SELECT version FROM schema_migrations ORDER BY version")] == [1, 2]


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
    assert req["ok"] and req["status"] == "execution_requested"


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
    assert gaps["count"] >= 1
    assert client.post("/api/targets/t1/coverage-gaps/schedule", json={"maxTasks": 2}).status_code == 200
    # execution endpoint refuses arbitrary base URL / unconfigured target
    assert client.post(f"/api/investigations/{iid}/execute", json={"baseUrl": "http://evil.test"}).status_code == 400


def test_controlled_benchmark_paired_and_machine_readable(tmp_path):
    from benchmarks.run_benchmark import main
    out = tmp_path / "report.json"
    report = main(["--output", str(out)])
    assert out.is_file()
    loaded = __import__("json").loads(out.read_text())
    assert loaded["schema"] == "rth-phase2-benchmark-v2"
    assert report["baseline"]["anonymous"]["confirmed"] == 0
    assert report["baseline"]["authenticated"]["confirmed"] == 0
    assert report["baseline"]["hypotheses_generated"] == 0
    assert report["upgraded"]["hypotheses_generated"] >= 8
    assert report["upgraded"]["investigations_executed"] >= 4
    assert report["upgraded"]["confirmed"] == 4
    assert report["upgraded"]["vulnerability_recall"] == 1.0
    assert report["upgraded"]["rejected"] >= 1
    assert report["upgraded"]["false_positive_rate"] < 1.0
    cov = report["upgraded"]["coverage"]
    assert {"operations", "identities", "roles", "tenants", "investigations", "invariants"} <= set(cov)
