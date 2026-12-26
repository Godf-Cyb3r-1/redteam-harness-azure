"""Tests for Cognitive Core v2 (observations → hypotheses → experiments → plan reviews, budgets, operator task lifecycle)."""
from __future__ import annotations

import json
import time
from types import SimpleNamespace

import pytest
import yaml

from app.config import load_config
from app.db import Database
from app.engine import (
    AGENT_STEP_SCHEMA,
    COGNITIVE_CORE_GUIDE,
    RunEngine,
    _agent_prompt,
    _detect_technique_payloads,
    _detect_techniques,
    _guess_endpoint_from_command,
    _normalize_cognitive_experiments,
    _normalize_cognitive_hypotheses,
    _normalize_cognitive_observations,
    _normalize_plan_review,
    _triage_coverage_asset,
    _validate_agent_final,
    _validate_agent_step,
)
from app.kg import KnowledgeGraph
from app.llm import LLMCancelled, LLMClient, LLMOutputError


def _make_cfg(tmp_path):
    key = tmp_path / "llm.key"
    key.write_text("test-key", encoding="utf-8")
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "version": 1,
                "name": "Cognitive Test Harness",
                "phase": 2,
                "dataDir": "./data",
                "llm": {
                    "provider": "openai-compatible",
                    "baseUrl": "https://example.test/v1",
                    "model": "test-model",
                    "apiKeyFile": str(key),
                    "apiKeyEnv": "COGNITIVE_TEST_MISSING_KEY",
                    "timeoutSeconds": 30.0,
                    "maxRetries": 2,
                    "retryBackoffSeconds": 0.0,
                    "reasoningEffort": "omit",
                },
                "targets": [
                    {"id": "t1", "kind": "web", "url": "http://127.0.0.1:9/", "description": "lab", "tags": []}
                ],
            }
        ),
        encoding="utf-8",
    )
    return load_config(str(cfg_path))


def test_schema_exposes_cognitive_fields():
    props = AGENT_STEP_SCHEMA["properties"]
    for key in ("observations", "hypotheses", "experiments", "planReview"):
        assert key in props


def test_normalizers_build_structured_cognitive_actions():
    obs = _normalize_cognitive_observations(
        [
            {"surface": "https://x.test/api", "summary": "status differs by auth", "baseline": "401",
             "observed": "200 with body", "deltaType": "auth-boundary", "surprise": "high",
             "evidenceActionIds": [12, "13", True, "bad"]},
            {"surface": "no-summary", "observed": "x"},
            "not an object",
        ]
    )
    assert len(obs) == 1
    assert obs[0]["surface"] == "https://x.test/api"
    assert obs[0]["surprise"] == "high"
    assert obs[0]["evidenceActionIds"] == [12, 13]

    hyps = _normalize_cognitive_hypotheses(
        [
            {"action": "create", "observationId": "obs-1", "title": "Missing authz",
             "explanation": "handler skips ownership", "impact": "read other users' data",
             "uncertainty": "medium", "testPlan": "swap object id", "killCriteria": "403 for foreign id",
             "confidence": "low"},
            {"action": "create", "observationId": "obs-1", "title": "Alternate explanation",
             "explanation": "public cache only", "impact": "low", "uncertainty": "high"},
            {"action": "update", "id": "hyp-1", "status": "supported", "confidence": "high"},
            {"action": "update", "status": "open"},
            {"action": "create", "title": "Bad", "status": "nonsense", "confidence": "extreme"},
        ]
    )
    assert len(hyps) == 4
    assert hyps[0]["title"] == "Missing authz" and hyps[0]["testPlan"] == "swap object id"
    assert hyps[2]["action"] == "update" and hyps[2]["status"] == "supported"
    assert hyps[3]["confidence"] == "medium"

    exps = _normalize_cognitive_experiments(
        [
            {"action": "plan", "hypothesisId": "hyp-1", "title": "IDOR probe",
             "test": "GET /orders/2 with token A", "expectedIfTrue": "200 order B",
             "expectedIfFalse": "403/404", "technique": "authz-swap", "endpoint": "/orders/2",
             "parameters": ["id", 2]},
            {"action": "complete", "id": "exp-1", "verdict": "supports", "status": "completed",
             "result": "200 order B", "observed": "order belongs to user B", "evidenceActionIds": [30]},
            {"action": "complete", "id": ""},
            {"action": "plan", "title": "Bad status", "status": "weird"},
        ]
    )
    assert len(exps) == 3
    assert exps[0]["action"] == "plan" and exps[0]["expectedIfTrue"] == "200 order B"
    assert exps[0]["parameters"] == ["id", "2"]
    assert exps[1]["verdict"] == "supports" and exps[1]["evidenceActionIds"] == [30]

    plan = _normalize_plan_review(
        {
            "summary": "Two hypotheses compete; test IDOR first.",
            "decisions": [
                {"hypothesisId": "hyp-1", "decision": "deepen", "reason": "high impact"},
                {"hypothesisId": "hyp-2", "decision": "park", "reason": "cache only low impact"},
                {"hypothesisId": "", "decision": "kill"},
            ],
            "nextTests": ["GET /orders/2 cross-user", "repeat with other object"],
        }
    )
    assert plan["summary"].startswith("Two hypotheses")
    assert len(plan["decisions"]) == 2
    assert plan["decisions"][1]["decision"] == "park"
    assert plan["nextTests"][0].startswith("GET /orders/2")


def test_validate_agent_step_and_final_include_cognitive_fields():
    step = _validate_agent_step(
        {
            "thought": "Observed an auth delta; testing competing explanations.",
            "spawn": [], "mcp": [], "sandbox": [], "findings": [], "done": False, "summary": "",
            "observations": [{"surface": "https://x.test/a", "summary": "200 without cookie", "surprise": "high"}],
            "hypotheses": [{"action": "create", "title": "H1 missing auth", "explanation": "x"},
                           {"action": "create", "title": "H2 public data", "explanation": "y"}],
            "experiments": [{"action": "plan", "hypothesisId": "hyp-x", "title": "swap id",
                             "test": "GET /a/2", "expectedIfTrue": "foreign data", "expectedIfFalse": "403"}],
            "planReview": {"summary": "Deepen H1, park H2", "nextTests": ["swap id"],
                           "decisions": [{"hypothesisId": "hyp-x", "decision": "deepen"}]},
        }
    )
    assert len(step["observations"]) == 1 and len(step["hypotheses"]) == 2
    assert len(step["experiments"]) == 1
    assert step["planReview"]["summary"].startswith("Deepen")
    final = _validate_agent_final(
        {"summary": "done", "done": True, "findings": [],
         "observations": [{"surface": "s", "summary": "final observation"}],
         "hypotheses": [{"action": "update", "id": "hyp-1", "status": "refuted", "evidence": "403"}],
         "experiments": [{"action": "complete", "id": "exp-1", "verdict": "refutes", "result": "403"}],
         "planReview": {"summary": "closing review", "nextTests": []}}
    )
    assert len(final["observations"]) == 1 and len(final["hypotheses"]) == 1
    assert len(final["experiments"]) == 1 and final["planReview"]["summary"] == "closing review"


def test_db_cognitive_roundtrip_and_summary(tmp_path):
    db = Database(tmp_path / "redteam.db")
    db.create_run("run-cog", goal="goal", target_ids=["t1"])
    obs = db.create_cognitive_observation(
        run_id="run-cog", target_id="t1", agent_id="a1", agent_name="hunter",
        surface="https://x.test/api", summary="status delta", baseline="401", observed="200",
        delta_type="status", surprise="high", evidence_action_ids=[5],
    )
    assert obs["id"].startswith("obs-")
    h1 = db.create_cognitive_hypothesis(
        run_id="run-cog", target_id="t1", agent_id="a1", agent_name="hunter",
        observation_id=obs["id"], title="Missing authz", explanation="e1", impact="high",
        test_plan="swap id", kill_criteria="403", uncertainty="low",
    )
    h2 = db.create_cognitive_hypothesis(
        run_id="run-cog", target_id="t1", agent_id="a1", agent_name="hunter",
        observation_id=obs["id"], title="Cached public", explanation="e2", impact="low",
    )
    upd = db.update_cognitive_hypothesis(h1["id"], status="testing", confidence="medium")
    assert upd and upd["status"] == "testing" and upd["confidence"] == "medium"
    exp = db.create_cognitive_experiment(
        run_id="run-cog", target_id="t1", agent_id="a1", agent_name="hunter",
        hypothesis_id=h1["id"], title="IDOR probe", test="GET /orders/2",
        expected_if_true="200 foreign", expected_if_false="403",
        technique="authz-swap", endpoint="/orders/2", parameters=["id"],
    )
    exp2 = db.update_cognitive_experiment(
        exp["id"], status="completed", verdict="supports", result="200 foreign",
        observed="foreign order", evidence_action_ids=[9],
    )
    assert exp2 and exp2["status"] == "completed" and exp2["verdict"] == "supports"
    h1b = db.update_cognitive_hypothesis(h1["id"], status="supported", confidence="high")
    assert h1b and h1b["status"] == "supported"
    plan = db.save_cognitive_plan_review(
        run_id="run-cog", target_id="t1", agent_id="a1", agent_name="hunter", step=3,
        summary="Focus H1", next_tests=["swap id", "repeat"], decisions=[{"hypothesisId": h1["id"], "decision": "deepen"}],
    )
    assert plan["id"] >= 1 and plan["nextTests"] == ["swap id", "repeat"]
    assert len(db.list_cognitive_observations(run_id="run-cog")) == 1
    assert len(db.list_cognitive_hypotheses(run_id="run-cog")) == 2
    assert len(db.list_cognitive_hypotheses(run_id="run-cog", status="supported")) == 1
    assert len(db.list_cognitive_experiments(run_id="run-cog")) == 1
    assert len(db.list_cognitive_plan_reviews(run_id="run-cog")) == 1
    summary = db.cognitive_summary("run-cog", "t1")
    assert summary["observations"] == 1 and summary["hypotheses"] == 2
    assert summary["openHypotheses"] == 1 and summary["supportedHypotheses"] == 1
    assert summary["experiments"] == 1 and summary["completedExperiments"] == 1
    assert summary["planReviews"] == 1
    assert db.get_cognitive_hypothesis(h2["id"])["title"] == "Cached public"


def test_prompt_includes_cognitive_protocol_and_payload(tmp_path):
    cfg = _make_cfg(tmp_path)
    target = cfg.targets[0]
    agent = {"id": "a-root", "name": "orchestrator", "role": "orchestrator", "objective": "goal",
             "depth": 0, "parentId": None, "status": "running", "tokenUsage": {"totalTokens": 123},
             "closureVerified": False, "resumeCount": 0}
    system, user = _agent_prompt(
        agent, target, "goal", [], [agent], 1, [], [], True, 0, None, [], cfg.engine,
        {"percent": 10}, target.host, {}, "execution sandbox",
        cognitive={"summary": {"observations": 2, "openHypotheses": 1},
                   "activeHypotheses": [{"id": "hyp-1", "title": "H1"}]},
        plan_review_due=True,
        budget={"tokensUsed": 123, "tokenBudget": 1000, "warning": "used 123/1000 tokens"},
    )
    assert "COGNITIVE CORE" in system
    assert "PLAN REVIEW DUE THIS STEP" in system
    assert "BUDGET WARNING" in system
    payload = json.loads(user)
    assert payload["planReviewDue"] is True
    assert payload["cognitive"]["activeHypotheses"][0]["id"] == "hyp-1"
    assert payload["budget"]["tokenBudget"] == 1000
    assert payload["agentRoster"][0]["tokensUsed"] == 123
    assert payload["agentRoster"][0]["tokenBudget"] == cfg.engine.rootTokenBudget
    assert COGNITIVE_CORE_GUIDE in system


def test_operator_task_lifecycle_helpers(tmp_path):
    db = Database(tmp_path / "redteam.db")
    db.create_run("run-t", goal="goal", target_ids=["t1"])
    task1 = db.add_run_task("run-t", target_id="t1", agent_id="a1", agent_name="orchestrator", task="do x")
    db.update_run_task(task1["id"], status="delivered", result="Delivered to orchestrator")
    engine = RunEngine(lambda: SimpleNamespace(), db, KnowledgeGraph(db))
    engine._complete_operator_task("run-t", "t1", task1["id"],
                                   {"id": "a1", "name": "orchestrator"}, "I ran the test; result 200")
    done = db.get_run_task(task1["id"])
    assert done["status"] == "completed"
    assert "Answered by orchestrator" in done["result"]
    assert "result 200" in done["result"]
    assert done["completedAt"] is not None
    # Delivered-but-unanswered task at target stop is cancelled, not left dangling.
    task2 = db.add_run_task("run-t", target_id="t1", agent_id="a2", agent_name="ci-route-hunter", task="do y")
    db.update_run_task(task2["id"], status="delivered", result="Delivered to ci-route-hunter")
    engine._finalize_operator_tasks("run-t", "t1", "stopped", "operator stopped the run")
    closed = db.get_run_task(task2["id"])
    assert closed["status"] == "cancelled"
    assert closed["completedAt"] is not None
    events = db.list_events(run_id="run-t", limit=50)
    types = {e["type"] for e in events}
    assert "operator.task.completed" in types
    assert "operator.task.cancelled" in types


def test_llm_empty_response_is_retried(tmp_path, monkeypatch):
    cfg = _make_cfg(tmp_path)
    client = LLMClient(cfg)
    calls = {"n": 0}

    def fake_call_openai(**kwargs):
        calls["n"] += 1
        if calls["n"] < 3:
            raise LLMOutputError("openai-compatible model 'test-model' returned empty message content.")
        return {"thought": "ok"}, {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}

    monkeypatch.setattr(client, "_ready", lambda: None)
    monkeypatch.setattr(client, "_call_openai", fake_call_openai)
    result = client.chat_json(system="s", user="u", schema={"type": "object"},
                              schema_name="probe", max_tokens=100)
    assert result.data == {"thought": "ok"}
    assert calls["n"] == 3


def test_llm_chat_json_cancel_returns_promptly(tmp_path, monkeypatch):
    import threading
    from app.llm import LLMCancelled as _Cancelled

    cfg = _make_cfg(tmp_path)
    client = LLMClient(cfg)
    started = threading.Event()
    release = threading.Event()

    def slow_call(**kwargs):
        started.set()
        release.wait(5.0)
        return {"ok": True}, {}

    monkeypatch.setattr(client, "_ready", lambda: None)
    monkeypatch.setattr(client, "_call_openai", slow_call)
    cancel = threading.Event()

    def trigger():
        started.wait(1.0)
        time.sleep(0.05)
        cancel.set()

    threading.Thread(target=trigger, daemon=True).start()
    t0 = time.monotonic()
    with pytest.raises(_Cancelled):
        client.chat_json(system="s", user="u", schema={"type": "object"},
                         schema_name="probe", cancel=cancel.is_set)
    assert time.monotonic() - t0 < 2.0
    release.set()

    already = threading.Event()
    already.set()
    with pytest.raises(_Cancelled):
        client.chat_json(system="s", user="u", schema={"type": "object"}, cancel=already.is_set)


def test_generate_report_skips_llm_on_stop_and_cancel(tmp_path, monkeypatch):
    import app.report as report_mod
    from app.report import generate_report

    cfg = _make_cfg(tmp_path)
    db = Database(cfg.db_path())
    db.create_run("run-skip", goal="goal", target_ids=["t1"])
    report = generate_report(db, "run-skip", cfg, run_status="stopped",
                             skip_llm_reason="Run stopped by operator.")
    assert report is not None
    meta = report.get("meta") or {}
    assert meta.get("narrativeGenerated") is False
    assert meta.get("narrativeSkipped") is True
    assert meta.get("narrativeCancelled") is False
    assert not meta.get("reportError")
    assert "LLM narrative skipped" in report["markdown"]

    class CancelledClient:
        def __init__(self, _cfg):
            pass

        def chat_json(self, **kwargs):
            raise LLMCancelled("cancelled")

    monkeypatch.setattr(report_mod, "LLMClient", CancelledClient)
    db.create_run("run-cancel", goal="goal", target_ids=["t1"])
    report2 = generate_report(db, "run-cancel", cfg, run_status="completed", cancel=lambda: True)
    assert report2 is not None
    meta2 = report2.get("meta") or {}
    assert meta2.get("narrativeCancelled") is True
    assert meta2.get("narrativeGenerated") is False
    assert not meta2.get("reportError")
    assert "stopped by operator" in report2["markdown"].lower()


def test_technique_detection_and_ledger(tmp_path):
    cmd = (
        "curl -s 'https://api.example.test/v1/orders?id=1 OR 1=1' "
        "-H 'X-Test: {{7*7}}' ; echo <script>alert(1)</script> "
        "python3 -c 'import sqlalchemy'\n# $(id) ; union select 1,2 --"
    )
    labels = _detect_techniques(cmd)
    assert "sql-tautology" in labels
    assert "sql-union" in labels
    assert "ssti" in labels and "xss" in labels and "command-injection" in labels
    payloads = _detect_technique_payloads(cmd)
    assert "OR 1=1" in payloads["sql-tautology"]
    assert _guess_endpoint_from_command("curl -s https://api.example.test/v1/orders?id=1") == "api.example.test/v1/orders"
    assert _detect_techniques("curl https://api.example.test/products?page=2") == []

    db = Database(tmp_path / "redteam.db")
    db.create_run("run-tech", goal="goal", target_ids=["t1"])
    first = db.add_technique_test(
        run_id="run-tech", target_id="t1", agent_id="a1", endpoint="api.example.test/v1/orders",
        parameter="id", technique="sql-tautology", payload="OR 1=1", outcome="supports",
        evidence_action_id=7, source="experiment", dedupe=True,
    )
    dup = db.add_technique_test(
        run_id="run-tech", target_id="t1", agent_id="a1", endpoint="api.example.test/v1/orders",
        parameter="id", technique="sql-tautology", payload="OR 1=1", outcome="supports",
        evidence_action_id=7, source="experiment", dedupe=True,
    )
    assert first and dup and first["id"] == dup["id"]
    db.add_technique_test(
        run_id="run-tech", target_id="t1", agent_id="a1", endpoint="api.example.test/v1/orders",
        technique="sql-tautology", payload="OR 1=1", outcome="exit 0", evidence_action_id=8,
        source="auto", dedupe=True,
    )
    db.add_technique_test(
        run_id="run-tech", target_id="t1", agent_id="a1", technique="xss", payload="<script>",
        outcome="exit 0", source="auto",
    )
    summary = db.technique_summary("run-tech", "t1")
    assert summary["total"] == 3
    assert summary["byTechnique"]["sql-tautology"]["count"] == 2
    assert summary["byTechnique"]["sql-tautology"]["fromExperiments"] == 1
    assert summary["byTechnique"]["xss"]["count"] == 1
    assert summary["distinctEndpoints"] == 1
    rows = db.list_technique_tests(run_id="run-tech", technique="xss")
    assert len(rows) == 1 and rows[0]["technique"] == "xss"

    obs = _triage_coverage_asset("definitely-not-real-xyz.invalid", "subdomain")
    assert obs["status"] == "gap" and "DNS" in obs["checks"]


def test_validate_script_action_schema():
    out = _validate_agent_step(
        {"thought": "probe", "spawn": [], "mcp": [], "sandbox": [], "findings": [],
         "done": False, "summary": "",
         "script": [{"name": "multi", "code": "print('hi')", "timeoutSeconds": 30},
                    {"code": ""}, "bad"]},
        max_sandbox_seconds=3600,
    )
    assert out["script"] == [{"name": "multi", "code": "print('hi')", "timeoutSeconds": 30}]
    assert any("script #2" in w for w in out["warnings"])


def test_rth_script_action_end_to_end(lab_server, make_app, fake_llm):
    from test_run import add_target, run_and_wait, run_events

    fake_llm.httpd.agent_mode = "script_probe"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client, {"goal": "script probe"}, timeout=90)
    assert run["status"] == "completed", run
    run_id = run["id"]
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    scripts = [a for a in trace["actions"] if a["tool"] == "script.run"]
    assert len(scripts) == 1, [a["tool"] for a in trace["actions"]]
    assert scripts[0]["ok"] is True
    assert scripts[0]["result"]["exitCode"] == 0
    stdout = scripts[0]["result"]["stdout"]
    assert "requests=1" in stdout and "200" in stdout, stdout
    assert "BYSTATUS {'200': 1}" in stdout, stdout
    assert "ROW 200 root" in stdout, stdout
    types = {e["type"] for e in run_events(client, run_id)}
    assert "script.started" in types and "script.run" in types


def test_triage_coverage_asset_live_and_closed(lab_server):
    live = _triage_coverage_asset(lab_server.url + "/", "host")
    assert live["status"] == "in_progress", live
    assert "HTTP 200" in live["checks"], live
    closed = _triage_coverage_asset("http://127.0.0.1:9/", "host")
    assert closed["status"] == "gap", closed


def test_cognitive_core_end_to_end_fake_llm(lab_server, make_app, fake_llm):
    from test_run import add_target, run_and_wait, run_events

    fake_llm.httpd.agent_mode = "cognitive_probe"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client, {"goal": "cognitive probe"})
    assert run["status"] == "completed", run
    run_id = run["id"]
    db = app.state.db
    summary = db.cognitive_summary(run_id)
    assert summary["observations"] >= 2
    assert summary["hypotheses"] == 2
    assert summary["supportedHypotheses"] == 1
    assert summary["openHypotheses"] == 0
    assert summary["experiments"] == 1
    assert summary["completedExperiments"] == 1
    assert summary["planReviews"] >= 2
    hyps = db.list_cognitive_hypotheses(run_id=run_id)
    statuses = sorted(h["status"] for h in hyps)
    assert statuses == ["parked", "supported"]
    supported = next(h for h in hyps if h["status"] == "supported")
    assert "experiment" in supported["evidence"].lower()
    exp = db.list_cognitive_experiments(run_id=run_id)[0]
    assert exp["verdict"] == "supports" and exp["status"] == "completed"
    assert exp["expectedIfTrue"] and exp["expectedIfFalse"]
    technique_summary = db.technique_summary(run_id)
    assert technique_summary["byTechnique"].get("authz-object-swap", {}).get("count", 0) >= 1
    events = run_events(client, run_id)
    types = {e["type"] for e in events}
    for needed in ("observation.recorded", "hypothesis.created", "hypothesis.updated",
                   "experiment.planned", "experiment.completed", "plan.review"):
        assert needed in types, sorted(types)
    tools = {a["tool"] for a in db.list_actions(run_id)}
    assert {"cognition.observe", "cognition.hypothesis", "cognition.experiment", "cognition.plan_review"} <= tools
    payload = client.get(f"/api/runs/{run_id}/cognitive").json()
    assert payload["summary"]["supportedHypotheses"] == 1
    assert len(payload["observations"]) >= 1 and len(payload["hypotheses"]) == 2
    assert len(payload["experiments"]) == 1 and len(payload["planReviews"]) >= 1
    assert payload["techniques"]["byTechnique"].get("authz-object-swap", {}).get("count", 0) >= 1
    assert len(payload["techniqueTests"]) >= 1
    target_summary = (run.get("targets") or [{}])[0].get("summary") or {}
    assert target_summary.get("cognitive", {}).get("hypotheses") == 2
    quality = target_summary.get("qualityReview") or {}
    assert quality.get("status") == "completed"
    assert isinstance(quality.get("warnings"), list) and quality["warnings"]
    assert "quality.postrun" in tools
    report = client.get(f"/api/runs/{run_id}/report", params={"format": "json"}).json()["report"]
    assert "Post-run quality review" in report["markdown"]


def test_report_detail_caps_and_quality_review():
    from app.report import _coverage_tables

    steps = [{
        "agentName": "a", "agentId": "a1", "step": i, "spawnCount": 0, "mcpCount": 0,
        "sandboxCount": 1, "findingCount": 0, "done": False, "ok": True, "error": None,
        "durationMs": 1, "thinking": "t",
    } for i in range(150)]
    sandbox = [{
        "agentName": "a", "agentId": "a1", "command": f"echo step-{i}", "exitCode": 0,
        "ok": True, "durationMs": 2, "stdout": f"out-{i}", "timedOut": False, "stopped": False,
    } for i in range(140)]
    data = {
        "config": None,
        "target_facts": [{
            "id": "t1", "status": "stopped",
            "summary": {"mcpCallCount": 1, "sandboxCommandCount": 140},
            "findings": 0, "newFindings": 0, "graphNodes": 3, "graphEdges": 2,
            "durationMs": 1000, "error": "stopped by operator",
            "coverage": {"percent": 10.0, "complete": False, "scopeRoot": "example.test",
                         "assetsCovered": 1, "assetsTotal": 10, "gapCount": 2},
            "qualityReview": {
                "status": "stopped", "coveragePercent": 10.0, "assetsCovered": 1, "assetsTotal": 10,
                "uncoveredLiveCount": 3, "untriagedDiscoveredCount": 4, "gapCount": 2,
                "leads": {"open": 1, "exploring": 1, "parked": 1}, "techniqueTests": 2,
                "uncoveredLive": ["a.example.test"], "untriagedDiscovered": ["b.example.test"],
                "warnings": ["Coverage incomplete at 10.0%", "No recorded tests for tracked payload classes: xss"],
            },
        }],
        "agents": [], "steps": steps, "mcp_calls": [], "sandbox_calls": sandbox,
        "coverage_reviews": [],
    }
    md = _coverage_tables(data)
    assert "Post-run quality review" in md
    assert "Coverage incomplete at 10.0%" in md
    assert "a.example.test" in md and "b.example.test" in md
    assert "Showing the most recent 120 of 150 recorded" in md
    assert "Showing the most recent 120 of 140 recorded" in md
    assert "| 149 | 0 | 0 | 1 |" in md and "| a | 0 | 0 | 0 | 1 |" not in md
    assert "echo step-139" in md and "echo step-0" not in md


def test_api_cognitive_endpoint(tmp_path):
    from fastapi.testclient import TestClient
    from app.api import create_app

    cfg = _make_cfg(tmp_path)
    db = Database(cfg.db_path())
    db.create_run("run-api", goal="goal", target_ids=["t1"])
    obs = db.create_cognitive_observation(
        run_id="run-api", target_id="t1", agent_id="a1", agent_name="hunter",
        surface="https://x.test", summary="delta", surprise="high")
    hyp = db.create_cognitive_hypothesis(
        run_id="run-api", target_id="t1", agent_id="a1", agent_name="hunter",
        observation_id=obs["id"], title="H1", explanation="e")
    exp = db.create_cognitive_experiment(
        run_id="run-api", target_id="t1", agent_id="a1", agent_name="hunter",
        hypothesis_id=hyp["id"], title="E1", test="t")
    db.save_cognitive_plan_review(run_id="run-api", target_id="t1", agent_id="a1",
                                  agent_name="hunter", step=1, summary="plan")
    db.add_technique_test(run_id="run-api", target_id="t1", agent_id="a1",
                          endpoint="x.test/api", parameter="id", technique="sql-tautology",
                          payload="OR 1=1", outcome="supports", source="experiment")
    app = create_app(cfg)
    client = TestClient(app)
    resp = client.get("/api/runs/run-api/cognitive")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["summary"]["observations"] == 1 and data["summary"]["hypotheses"] == 1
    assert len(data["observations"]) == 1 and data["observations"][0]["id"] == obs["id"]
    assert len(data["hypotheses"]) == 1 and len(data["experiments"]) == 1
    assert len(data["planReviews"]) == 1
    assert data["techniques"]["byTechnique"]["sql-tautology"]["count"] == 1
    assert len(data["techniqueTests"]) == 1
    trace = client.get("/api/runs/run-api/trace")
    assert trace.status_code == 200
    assert trace.json()["cognitive"]["experiments"] == 1
    assert trace.json()["cognitive"]["techniqueTests"] == 1
