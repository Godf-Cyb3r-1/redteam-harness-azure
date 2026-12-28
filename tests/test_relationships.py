from __future__ import annotations

from app import discovery, intelligence, relationships
from app.db import Database


def _db(tmp_path):
    return Database(tmp_path / "rel.db")


def test_relationship_discovery_browser_workflows_auth_model_diff_source(tmp_path):
    db = _db(tmp_path)
    intelligence.add_identity_profile(db, "t1", "alice", role="viewer", tenant="a")
    intelligence.add_identity_profile(db, "t1", "bob", role="admin", tenant="b")
    intelligence.ingest_openapi(db, "t1", {"openapi": "3.0.0", "info": {"title": "App", "version": "1"},
        "components": {"securitySchemes": {"b": {"type": "http"}}}, "security": [{"b": []}],
        "paths": {
            "/api/orgs/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}], "responses": {"200": {}}}},
            "/api/orgs/{id}/members": {"get": {"parameters": [{"name": "id", "in": "path"}], "responses": {"200": {}}}},
            "/api/projects/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}], "responses": {"200": {}}}},
        }})
    # observed interactions: tenant mismatch, identity differential, browser workflow, source runtime
    discovery.record_interaction(db, "t1", method="GET", path="/api/projects/1", status=200, identity="alice",
                                 response_excerpt='{"tenant":"b","secret":"x"}', evidence_action_id=1)
    discovery.record_interaction(db, "t1", method="GET", path="/api/projects/1", status=403, identity="bob",
                                 response_excerpt='{"error":"denied"}', evidence_action_id=2)
    relationships.record_browser_step(db, "t1", sequence_id="seq1", step_index=0, ui_action="open", ui_state="cart",
                                     route_url="/cart", method="GET", path="/api/cart/1", status=200, identity="alice",
                                     response_excerpt='{"id":"1","status":"cart"}', evidence_action_id=3)
    relationships.record_browser_step(db, "t1", sequence_id="seq1", step_index=1, ui_action="checkout", ui_state="cart",
                                     route_url="/co", method="POST", path="/api/cart/1/checkout", status=200, identity="alice",
                                     response_excerpt='{"cart":{"status":"done"}}', evidence_action_id=4)
    relationships.record_browser_step(db, "t1", sequence_id="seq1", step_index=2, ui_action="done", ui_state="ordered",
                                     route_url="/order", method="GET", path="/api/cart/1", status=200, identity="alice",
                                     response_excerpt='{"id":"1","status":"done"}', evidence_action_id=5)
    rel = relationships.discover_relationships(db, "t1")
    assert rel["edgesAdded"] >= 1 and any("orgs" in p for p in rel["resourceRelationships"])
    edges = intelligence.graph_payload(db, "t1")["edges"]
    assert any(e["relation"] == "child_of" for e in edges)
    assert any(e["relation"] == "observed_cross_tenant_response" for e in edges)
    bw = relationships.mine_browser_workflows(db, "t1")
    assert bw["workflowsMined"] == 1 and bw["workflows"][0]["provenance"]["source"] == "mined:browser+network"
    auth = relationships.build_authorization_model(db, "t1")
    assert auth["unknownPolicies"] and auth["observedDenials"]
    diff = relationships.advanced_differentials(db, "t1")
    assert diff["created"] >= 1
    src = relationships.correlate_source_runtime(db, "t1", [{"file": "routes/projects.js", "line": 10,
        "route": "/api/projects/{id}", "method": "GET", "guards": ["auth", "tenant"], "sink": "res.json"}])
    assert src["created"] >= 1
    gaps = relationships.context_gap_analysis(db, "t1")
    assert gaps["totalBlocked"] >= 1 and gaps["groups"]


def test_impact_model_non_2xx_data_exposure_can_confirm(tmp_path):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from app.investigation_executor import execute_investigation, verify_execution
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            b = b'{"secret":"TOP_SECRET"}'; self.send_response(404)
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), H); base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        db = _db(tmp_path)
        inv = intelligence.create_investigation(
            db, "t1", title="Non2xx leak", category="authorization", expected_secure="deny", expected_vulnerable="secret leak",
            plan={"replay": True, "impact": {"type": "unauthorized_data_exposure", "markers": ["TOP_SECRET"]},
                  "steps": [{"name": "action", "method": "GET", "path": "/x", "expect_secure": {"status_in": [401, 403]}}]})
        res = execute_investigation(db, inv["id"], base_url=base, timeout_seconds=3)
        assert res["assertions"]["vulnerabilityObserved"] is True
        assert res["assertions"]["impactVerified"] is True and res["assertions"]["impactModel"]["type"] == "unauthorized_data_exposure"
        v = intelligence.verify_investigation(db, inv["id"], execution_id=res["executionId"])
        assert v["status"] == "confirmed"  # real data leak confirmed even though HTTP status is 404
    finally:
        srv.shutdown()
