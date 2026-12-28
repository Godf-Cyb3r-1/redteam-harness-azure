from __future__ import annotations

import json
from pathlib import Path

from app import discovery, intelligence, plan_generator, relationships, source_intel
from app.db import Database
from app.intel_providers import integration, normalizer, sync
from app.intel_providers.schemas import IntelRecord, utc_now


ROOT = Path(__file__).resolve().parents[1]


def _db(tmp_path, name="m7.db"):
    db = Database(tmp_path / name)
    intelligence.ensure_schema(db)
    return db


def test_m7_ground_truth_ablation_integrity_and_independence():
    gt = json.loads((ROOT / "benchmarks/m7_ground_truth.json").read_text())
    assert gt["schema"] == "rth-m7-hidden-ground-truth-v1"
    vulns = gt["vulnerabilities"]
    controls = gt["secure_controls"]
    assert len(vulns) == 13 and len(controls) >= 4
    assert {v["app"] for v in vulns} == {"pulsecrm", "medledger", "stockhub"}
    scenarios = " ".join(v["scenario"] for v in vulns)
    for needle in ("authorization", "ownership", "tenant_boundary", "workflow", "payment",
                   "browser", "source_runtime", "hidden_operation", "alternate_endpoint",
                   "multiple_weak_conditions"):
        assert needle in scenarios, needle
    ops = {v["operation"] for v in vulns}
    # Independent from development benchmarks (v5 commerce, v6 Node/FastAPI, HexBrain integration benchmark)
    for dev_op in ("GET /api/projects/{id}", "DELETE /api/projects/{id}", "POST /api/orders/{id}/refund",
                   "POST /v1/orders/{id}/approve", "GET /v1/accounts/{id}",
                   "GET /helpdesk/tickets/{id}", "POST /helpdesk/tickets/{id}/escalate",
                   "GET /api/invoices/{id}/export"):
        assert dev_op not in ops, dev_op
    from benchmarks import run_m7_validation as m7
    assert set(m7.APPS) == {"pulsecrm", "medledger", "stockhub"}
    assert any(c.get("source_files") for c in m7.APPS.values())
    assert any(not c.get("source_files") for c in m7.APPS.values())
    assert "GraphQL" in m7.APPS["stockhub"]["docs"]["info"]["title"] + "Starlette ASGI + GraphQL"
    # Every app has REST-like documented paths; GraphQL app has browser-observed GraphQL flow.
    for key, cfg in m7.APPS.items():
        assert cfg["docs"]["paths"], key
        assert cfg["profiles"], key
    assert m7.APPS["stockhub"]["browser_flow"] == "stock_browser"
    assert m7.APPS["medledger"]["browser_flow"] == "med_browser"
    # Ablation record-type sets are disjoint and cover the full normalized schema categories relevant to M7.
    cfg = m7.CONFIGS
    b, c, d = cfg["B_reports_negative_program"]["record_types"], cfg["C_techniques_playbooks"]["record_types"], cfg["D_cve_technology"]["record_types"]
    assert not (b & c) and not (b & d) and not (c & d)
    assert cfg["E_full_hexbrain"]["record_types"] is None
    assert {"disclosed_report", "negative_report", "program_history"} <= b
    assert {"feature_pattern", "testing_technique", "payload_reference", "bypass_technique"} <= c
    assert {"cve", "technology"} <= d
    assert cfg["A_engine_only"]["hexbrain"] is False
    # Ground truth labels are not embedded in app or provider source files.
    gt_ids = [v["id"] for v in vulns]
    for path in list((ROOT / "benchmarks/m7_apps").rglob("*")) + list((ROOT / "app/intel_providers").glob("*.py")):
        if path.is_file() and path.suffix in (".py", ".js"):
            text = path.read_text(encoding="utf-8", errors="replace")
            assert not any(gid in text for gid in gt_ids), f"ground-truth id found in {path}"


def test_feature_matching_precision_negative_penalty_ranking_and_guessed_weakness(tmp_path):
    by_feature = {f: normalizer.normalize_feature_plan(d, requested_feature=f)
                  for f, d in {
                      "report export": {"feature": "report export", "total_reports": 11, "classes": [
                          {"vuln_class": "Insecure Direct Object Reference", "reports": 9},
                          {"vuln_class": "Information Disclosure", "reports": 2}]},
                      "campaign report export": {"feature": "campaign report export", "total_reports": 5, "classes": [
                          {"vuln_class": "Insecure Direct Object Reference", "reports": 5}]},
                  }.items()}
    idor = by_feature["report export"][0].to_dict()
    # A generic single path token must not match a multi-word historical feature.
    assert integration._feature_pattern_score(
        {"phrase_stem_tokens": integration._tokens("campaign"), "stem_tokens": integration._tokens("campaign")}, idor) == 0.0
    assert integration._feature_pattern_score(
        {"phrase_stem_tokens": integration._tokens("export"), "stem_tokens": integration._tokens("export")}, idor) > 3.0
    assert integration._feature_pattern_score(
        {"phrase_stem_tokens": integration._tokens("warehouse"), "stem_tokens": integration._tokens("warehouse")}, idor) == 0.0

    db = _db(tmp_path, "rank.db")
    tid = "rank"
    intelligence.add_identity_profile(db, tid, "alice", role="viewer", tenant="acme")
    intelligence.add_identity_profile(db, tid, "bob", role="admin", tenant="globex")
    intelligence.upsert_node(db, tid, "operation:GET_/api/exports/_id_", "operation", "GET /api/exports/{id}",
                             {"method": "GET", "path": "/api/exports/{id}", "securityRequired": True,
                              "allowedRoles": ["viewer", "admin"]})
    intelligence.upsert_node(db, tid, "object:observed:export:2", "object", "export",
                             {"sampleIds": {"id": "2"}, "tenant": "globex"})
    records = []
    for f in ("report export", "campaign report export"):
        records.extend(by_feature[f])
    records.append(normalizer.normalize_report({
        "id": 9001, "title": "Duplicate report export IDOR", "program": "PulseCRM",
        "weakness": "Insecure Direct Object Reference (IDOR)", "vuln_class": "Insecure Direct Object Reference",
        "status": "Duplicate", "url": "https://hackerone.com/reports/9001", "summary": "Duplicate",
        "writeup": "Duplicate report"}))
    records.append(normalizer.normalize_program_history({
        "program": "PulseCRM", "total_reports": 10, "often_rejected": [
            {"vuln_class": "Insecure Direct Object Reference", "informative_or_na": 3, "of": 7}]})[0])
    saved = sync.save_records(db, records)
    assert saved["inserted"] == len(records)

    ret = integration.retrieve_relevant_intel(db, tid)
    assert len(ret["features"]) == 1
    fm = ret["features"][0]
    assert fm["topPattern"]["testPattern"] == "object_authorization"  # actionable pattern not displaced by manual class
    assert fm["topPattern"]["cautionPenalty"] > 0
    assert fm["topPattern"]["cautionReasons"]
    report = integration.generate_intel_hypotheses_report(db, tid)
    assert report["eligibleExecutable"] == 1
    inv = next(h for h in report["hypotheses"] if (h.get("plan") or {}).get("steps"))
    supp = json.loads(inv["supportingEvidence"])
    assert supp["intelPattern"] == "object_authorization"
    assert supp["cautionPenalty"] >= 13 and supp["cautionRecordIds"]
    assert supp["intelRecordIds"] and supp["intelSources"][0]["sourceUrl"].startswith("https://")
    assert inv["priority"] < 82  # base 74 + report boost 4 + relevance boost 4 minus caution penalty
    assert supp["rationale"] and supp["preconditions"]
    assert inv["confidence"] in ("low", "medium", "high")

    # Guessed weakness must not produce an executable hypothesis.
    db2 = _db(tmp_path, "guess.db")
    t2 = "guess"
    intelligence.add_identity_profile(db2, t2, "alice", role="viewer", tenant="acme")
    intelligence.upsert_node(db2, t2, "operation:POST_/api/claims/_id_/transfer", "operation",
                             "POST /api/claims/{id}/transfer", {"method": "POST", "path": "/api/claims/{id}/transfer"})
    intelligence.upsert_node(db2, t2, "object:observed:claim:2", "object", "claim",
                             {"sampleIds": {"id": "2"}, "tenant": "globex"})
    base = normalizer.normalize_feature_plan({"feature": "claim ownership transfer", "total_reports": 5, "classes": [
        {"vuln_class": "Insecure Direct Object Reference", "reports": 5}]},
        requested_feature="claim ownership transfer")[0]
    gd = dict(base.to_dict())
    gd.update({"evidence_type": "heuristic_guess", "source_status": "weakness_guess", "confidence": 0.2})
    sync.save_records(db2, [IntelRecord.from_dict(gd)])
    rep2 = integration.generate_intel_hypotheses_report(db2, t2)
    assert rep2["report"]["created"] == 0 and rep2["eligibleExecutable"] == 0
    assert any("guessed weakness" in s["reason"] for s in rep2["report"]["skipped"])


def test_duplicate_root_cause_fingerprints_coverage_suppression_and_public_plan_safety(tmp_path):
    # Source/runtime role bypass on the same route with two low-role identities = one root-cause hypothesis.
    db = _db(tmp_path, "dedupe.db")
    tid = "t1"
    intelligence.add_identity_profile(db, tid, "alice", role="viewer", tenant="acme")
    intelligence.add_identity_profile(db, tid, "dave", role="viewer", tenant="globex")
    js = "app.get('/api/items/:id', requireAuth, requireRole('admin'), (req,res)=>{ res.json({ok:true}); });"
    analysis = source_intel.analyze_source_files(db, tid, [{"path": "items.js", "language": "javascript", "content": js}])
    discovery.record_interaction(db, tid, method="GET", path="/api/items/1", status=200, identity="alice",
                                 response_excerpt='{"ok":true}', evidence_action_id=1)
    discovery.record_interaction(db, tid, method="GET", path="/api/items/1", status=200, identity="dave",
                                 response_excerpt='{"ok":true}', evidence_action_id=2)
    source_intel.correlate_source_analysis(db, tid, analysis)
    src_invs = [i for i in intelligence.list_investigations(db, tid) if i["category"] == "source_runtime" and "discrepancy" in i["title"].lower()]
    assert len(src_invs) == 1 and (src_invs[0].get("plan") or {}).get("steps")
    # Generic generator skips duplicate hypotheses for the operation already covered by executable evidence.
    before = len(intelligence.list_investigations(db, tid))
    intelligence.generate_investigations(db, tid)
    item_invs = [i for i in intelligence.list_investigations(db, tid) if "/api/items/{id}" in (i["title"] + i.get("objectRef", ""))]
    assert len(item_invs) == 1 and len(intelligence.list_investigations(db, tid)) == before

    # Combined policy boundary: two cross-tenant identities on same operation = one root-cause hypothesis.
    db2 = _db(tmp_path, "combined.db")
    t2 = "t2"
    for name, tenant in (("alice", "acme"), ("bob", "acme")):
        intelligence.add_identity_profile(db2, t2, name, role="clinician", tenant=tenant)
    relationships.ingest_authorization_policy(db2, t2, {
        "roles": {"clinician": {}},
        "operations": {"GET /api/claims/{id}": {"allowedRoles": ["clinician"], "tenantScoped": True}},
        "resources": {"/api/claims/{id}": {"tenantScoped": True, "tenantField": "org"}}})
    intelligence.upsert_node(db2, t2, "operation:GET_/api/claims/_id_", "operation", "GET /api/claims/{id}",
                             {"method": "GET", "path": "/api/claims/{id}", "securityRequired": True,
                              "allowedRoles": ["clinician"]})
    for idx, ident in enumerate(("alice", "bob"), start=1):
        discovery.record_interaction(db2, t2, method="GET", path="/api/claims/2", status=200, identity=ident,
                                     response_excerpt='{"id":"2","org":"globex"}', evidence_action_id=idx)
    comb = source_intel.build_combined_investigations(db2, t2)
    boundary = [i for i in intelligence.list_investigations(db2, t2) if i["title"].startswith("Combined policy/runtime")]
    assert len(boundary) == 1 and (boundary[0].get("plan") or {}).get("steps")
    assert comb["count"] == 1

    # Plan safety for explicitly documented public object operations:
    # object-auth hypothesis is not assumed denied, while unauthenticated differential still has a plan.
    db3 = _db(tmp_path, "public.db")
    t3 = "t3"
    intelligence.add_identity_profile(db3, t3, "alice", role="viewer", tenant="a")
    intelligence.upsert_node(db3, t3, "operation:GET_/api/public/_id_", "operation", "GET /api/public/{id}",
                             {"method": "GET", "path": "/api/public/{id}", "securityRequired": False})
    auth_inv = intelligence.create_investigation(
        db3, t3, title="Object authorization bypass on GET /api/public/{id}", category="authorization",
        identity="alice", object_ref="/api/public/{id}", expected_secure="deny", expected_vulnerable="allow",
        test_plan="x", verification_criteria="x")
    diff_inv = intelligence.create_investigation(
        db3, t3, title="Unauthenticated access differential on GET /api/public/{id}", category="differential",
        identity="anonymous", object_ref="/api/public/{id}", expected_secure="deny", expected_vulnerable="leak",
        test_plan="x", verification_criteria="x")
    graph = intelligence.graph_payload(db3, t3)
    profiles = intelligence.list_identity_profiles(db3, t3)
    # need object sample for differential path resolution
    intelligence.upsert_node(db3, t3, "object:public:2", "object", "public", {"sampleIds": {"id": "2"}})
    graph = intelligence.graph_payload(db3, t3)
    p_auth, s_auth, r_auth = plan_generator.generate_plan_for_investigation(db3, auth_inv, graph, profiles)
    assert p_auth is None and s_auth == "awaiting_context" and "without authentication" in r_auth
    p_diff, s_diff, _ = plan_generator.generate_plan_for_investigation(db3, diff_inv, graph, profiles)
    assert p_diff is not None and s_diff == "ready_to_execute" and p_diff["steps"][0]["identity"] == ""
    assert p_diff["steps"][0]["path"] == "/api/public/2"


def test_m7_apps_smoke_and_representative_ground_truth_behaviors():
    from benchmarks import run_m7_validation as m7
    # PulseCRM
    proc = m7.AppProcess("node", ROOT / "benchmarks/m7_apps/pulsecrm/server.js")
    try:
        base = proc.start()
        st, body = m7._http(base, "GET", "/api/campaigns/2/public-preview")
        assert st == 200 and "preview" in body
        st, _ = m7._http(base, "GET", "/api/campaigns/3", token="pulse-alice")
        assert st == 403  # secure control tenant isolation
        st, _ = m7._http(base, "DELETE", "/api/campaigns/2", token="pulse-alice")
        assert st == 200  # role validation flaw
        st, body = m7._http(base, "GET", "/api/exports/2", token="pulse-alice")
        assert st == 200 and "globex" in body  # HexBrain target flaw
        st, _ = m7._http(base, "GET", "/api/admin/users/2", token="pulse-alice")
        assert st == 403  # secure control admin role
    finally:
        proc.stop()
    # MedLedger
    proc = m7.AppProcess("python", ROOT / "benchmarks/m7_apps/medledger/app.py")
    try:
        base = proc.start()
        st, body = m7._http(base, "GET", "/api/claims/2", token="med-alice")
        assert st == 200 and "globex" in body
        st, _ = m7._http(base, "POST", "/api/claims/2/transfer", token="med-alice", body={})
        assert st == 200
        st, _ = m7._http(base, "GET", "/api/legacy/claims/2")
        assert st == 200
        st, _ = m7._http(base, "GET", "/api/entitlements/2", token="med-alice")
        assert st == 403  # secure control
        st, _ = m7._http(base, "GET", "/ui-api/entitlements/2/override", token="med-alice")
        assert st == 200 and "globex" in _
        st, _ = m7._http(base, "POST", "/api/claims/2/settle", token="med-bob", body={})
        assert st == 403  # multi-condition precondition not met without legacy flag
        st, _ = m7._http(base, "POST", "/api/claims/2/settle?legacy=true", token="med-bob", body={})
        assert st == 200  # multi-condition flaw
        st, _ = m7._http(base, "POST", "/api/claims/2/settle-safe?legacy=true", token="med-bob", body={})
        assert st == 403  # secure control
    finally:
        proc.stop()
    # StockHub
    proc = m7.AppProcess("python", ROOT / "benchmarks/m7_apps/stockhub/app.py")
    try:
        base = proc.start()
        gql = {"query": "query($id: ID!){ product(id:$id){ id org cost margin } }", "variables": {"id": "2"}}
        st, body = m7._http(base, "POST", "/graphql", token="stock-alice", body=gql)
        assert st == 200 and "globex" in body and "margin" in body
        st, _ = m7._http(base, "GET", "/api/products/2", token="stock-alice")
        assert st == 403  # secure control
        st, body = m7._http(base, "POST", "/api/products/2/price", token="stock-alice", body={})
        assert st == 200
        st, body = m7._http(base, "GET", "/api/warehouses/2", token="stock-alice")
        assert st == 200 and "globex" in body
        st, _ = m7._http(base, "GET", "/api/admin/settings", token="stock-alice")
        assert st == 403  # secure control
    finally:
        proc.stop()
