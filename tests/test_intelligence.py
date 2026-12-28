from __future__ import annotations

from app import intelligence
from app.db import Database


def _db(tmp_path):
    return Database(tmp_path / "intel.db")


def test_identity_profiles_crud(tmp_path):
    db = _db(tmp_path)
    p = intelligence.add_identity_profile(db, "t1", "alice-viewer", role="viewer", tenant="org-a",
                                          headers={"Authorization": "Bearer a"}, cookies={"sid": "x"})
    assert p["name"] == "alice-viewer" and p["role"] == "viewer" and p["headers"]["Authorization"] == "Bearer a"
    p2 = intelligence.add_identity_profile(db, "t1", "alice-viewer", role="admin", tenant="org-a")
    assert p2["role"] == "admin" and len(intelligence.list_identity_profiles(db, "t1")) == 1
    assert intelligence.delete_identity_profile(db, "t1", "alice-viewer") is True
    assert intelligence.list_identity_profiles(db, "t1") == []


OPENAPI = {
    "openapi": "3.0.3", "info": {"title": "Mini API", "version": "1"},
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearer": []}],
    "paths": {
        "/api/projects/{id}": {
            "get": {"parameters": [{"name": "id", "in": "path"}], "responses": {"200": {}}},
            "delete": {"parameters": [{"name": "id", "in": "path"}], "responses": {"200": {}}},
        },
        "/api/orders/{id}/refund": {
            "post": {"parameters": [{"name": "id", "in": "path"}],
                     "requestBody": {"content": {"application/json": {"schema": {"properties": {"amount": {"type": "number"}}}}}},
                     "responses": {"200": {}}},
        },
        "/api/public": {"get": {"security": [], "responses": {"200": {}}}},
    },
}


def test_graph_ingest_investigations_coverage_and_verification(tmp_path):
    db = _db(tmp_path)
    intelligence.add_identity_profile(db, "t1", "alice", role="viewer", tenant="a", headers={"Authorization": "Bearer a"})
    res = intelligence.ingest_openapi(db, "t1", OPENAPI, source="test")
    assert res["operations"] == 4 and res["authNodes"] == 1
    g = intelligence.graph_payload(db, "t1")
    assert len(g["nodes"]) >= 7 and len(g["edges"]) >= 7
    assert any(e["relation"] == "operates_on" for e in g["edges"])

    first = intelligence.generate_investigations(db, "t1")
    assert len(first) >= 6
    cats = {i["category"] for i in first}
    assert {"authorization", "business_logic", "differential", "chain"} <= cats
    fields = {"id", "title", "category", "component", "identity", "objectRef", "weakness",
              "supportingEvidence", "assumptions", "expectedSecure", "expectedVulnerable",
              "testPlan", "verificationCriteria", "priority", "confidence", "infoGain", "status", "history"}
    for inv in first:
        assert fields <= set(inv)
        assert inv["expectedSecure"] and inv["expectedVulnerable"] and inv["testPlan"] and inv["verificationCriteria"]
    second = intelligence.generate_investigations(db, "t1")
    assert len(intelligence.list_investigations(db, "t1")) == len(first)
    assert second  # deduped: same ids, no new rows

    inv = next(i for i in first if i["category"] == "authorization")
    confirmed = intelligence.verify_investigation(
        db, inv["id"], expected_behavior="foreign object visible", actual_behavior="200 secret",
        assertion_passed=True, reproducible=True, artifact_hash="abc123",
    )
    assert confirmed["status"] == "confirmed"
    assert intelligence.verification_history(db, inv["id"])[-1]["status"] == "confirmed"

    inv2 = next(i for i in first if i["category"] == "business_logic")
    probable = intelligence.verify_investigation(
        db, inv2["id"], expected_behavior="invalid state accepted", actual_behavior="200 accepted",
        assertion_passed=True, reproducible=False, artifact_hash="",
    )
    assert probable["status"] == "probable"

    inv3 = next(i for i in first if i["category"] == "differential")
    rejected = intelligence.verify_investigation(
        db, inv3["id"], expected_behavior="anonymous access", actual_behavior="401 denied",
        assertion_passed=False, reproducible=True, artifact_hash="def",
    )
    assert rejected["status"] == "rejected"

    inv4 = next(i for i in first if i["category"] == "chain")
    inconclusive = intelligence.verify_investigation(
        db, inv4["id"], expected_behavior="mismatch", actual_behavior="unknown",
        assertion_passed=None, reproducible=False, artifact_hash="",
    )
    assert inconclusive["status"] in ("inconclusive", "rejected")

    cov = intelligence.coverage_summary(db, "t1")["dimensions"]
    assert "operations" in cov and "resources" in cov and "identities" in cov
    assert "roles" in cov and "tenants" in cov and "investigations" in cov and "invariants" in cov
    ctx = intelligence.context_brief(db, "t1")
    assert ctx["identityProfiles"][0]["name"] == "alice"
    assert ctx["graphSummary"]["operations"] and ctx["topInvestigations"]


def test_intelligence_api(make_app):
    client, app, _ = make_app()
    r = client.post("/api/targets/t1/identity-profiles", json={
        "name": "alice", "role": "viewer", "tenant": "a", "headers": {"Authorization": "Bearer a"}})
    assert r.status_code == 200 and r.json()["profile"]["name"] == "alice"
    assert len(client.get("/api/targets/t1/identity-profiles").json()["profiles"]) == 1
    r = client.post("/api/targets/t1/application-graph/ingest-openapi", json={"spec": OPENAPI})
    assert r.status_code == 200 and r.json()["operations"] == 4
    g = client.get("/api/targets/t1/application-graph").json()
    assert g["nodes"] and g["edges"]
    r = client.post("/api/targets/t1/investigations/generate")
    assert r.status_code == 200 and r.json()["generated"] >= 6
    invs = client.get("/api/targets/t1/investigations?status=open").json()["investigations"]
    inv = invs[0]
    v = client.post(f"/api/investigations/{inv['id']}/verify", json={
        "expectedBehavior": "denied", "actualBehavior": "200 data", "assertionPassed": True,
        "reproducible": True, "artifactHash": "hash123"})
    assert v.status_code == 200 and v.json()["status"] == "confirmed"
    assert client.get("/api/targets/t1/coverage-intelligence").json()["dimensions"]
    assert client.get("/api/targets/t1/application-context").json()["graphSummary"]["nodes"] >= 7
    assert client.delete("/api/targets/t1/identity-profiles/alice").status_code == 200


def test_controlled_benchmark_before_after():
    from benchmarks.run_benchmark import main

    report = main()
    assert report["baseline"]["confirmed_findings"] == 0
    assert report["upgraded"]["confirmed_findings"] == 4
    assert report["upgraded"]["recall"] == 1.0
    assert report["upgraded"]["rejected_probes"] >= 1
    assert {"operations", "resources", "identities", "roles", "tenants", "investigations", "invariants"} <= set(
        report["upgraded"]["coverage_dimensions"])
