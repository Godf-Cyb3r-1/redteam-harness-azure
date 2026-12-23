"""End-to-end agentic reconnaissance tests against real local lab servers.

The tests run the real multi-agent engine against a local HTTP lab server, a real local
fake LLM HTTP server implementing the OpenAI-compatible and native Ollama APIs, the real
cybersecurity-tool-enforcer MCP server over stdio and real Docker sandbox containers.
Every configured target is treated as authorized under an always-signed SoW; agents are
spawned by the LLM, choose tools via the MCP and execute them inside their own Docker
sandbox shell, findings come from agent tool calls, and any LLM/MCP/sandbox failure fails
the run with the recorded error.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time

import pytest

from conftest import lab_routes, target_payload, wait_for_status

AGENT_NAMES = ["orchestrator", "surface-mapper", "exposure-prober", "admin-prober"]
AGENT_CALL_KINDS = ["agent"] * 8 + ["coverage", "report"]
SECTION_IDS = ["summary", "targets", "methodology", "coverage", "findings", "controls", "recommendations", "limitations"]
SECTION_TITLES = [
    "Executive summary", "Targets", "Methodology", "Coverage & probes",
    "Findings", "Security controls observed", "Recommendations", "Limitations",
]
EXPECTED_FPS = {
    "llm:missing-csp",
    "llm:missing-clickjacking",
    "llm:technology-disclosure",
    "llm:cookie-missing-httponly",
    "llm:admin-path-exposed",
}
SECRET = "sk-test-llm-key-123456"


def add_target(client, server, path: str = "/", **overrides):
    payload = target_payload("lab", server.url + path, **overrides)
    res = client.post("/api/config/targets", json=payload)
    assert res.status_code in (200, 201), res.text
    return res.json()["target"]


def run_and_wait(client, payload=None, timeout: float = 40.0):
    res = client.post("/api/runs", json=payload or {})
    assert res.status_code == 201, res.text
    run_id = res.json()["run"]["id"]
    return wait_for_status(client, run_id, timeout=timeout)


def run_events(client, run_id: str, **params):
    query = {"runId": run_id, "limit": 500, "order": "asc", **params}
    return client.get("/api/events", params=query).json()["events"]


def call_user(call: dict) -> dict:
    for message in call["payload"].get("messages") or []:
        if message.get("role") == "user":
            return json.loads(message.get("content") or "{}")
    return {}


def container_exists(name: str) -> bool:
    out = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True, timeout=10)
    return name in (out.stdout or "").splitlines()


def test_full_agentic_multi_agent_run(lab_server, make_app, fake_llm):
    client, app, _ = make_app()
    add_target(client, lab_server)

    run = run_and_wait(client, {"goal": "agentic recon smoke"})
    run_id = run["id"]
    assert run["status"] == "completed", run
    assert run["error"] is None
    assert run["goal"] == "agentic recon smoke"
    assert run["requests"] == 5 and run["summary"]["toolCalls"] == 5
    assert run["summary"]["mcpCalls"] == 3 and run["summary"]["sandboxCommands"] == 2
    assert run["findings"] == len(EXPECTED_FPS)
    assert run["newFindings"] == len(EXPECTED_FPS)

    summary = run["summary"]
    assert summary["phaseName"] == "Agentic Recon"
    assert summary["reportAvailable"] is True
    assert summary["completedTargets"] == 1 and summary["failedTargets"] == 0 and summary["stoppedTargets"] == 0
    assert summary["agentCount"] == 4 and summary["spawnedAgentCount"] == 3
    assert summary["maxAgentDepth"] == 2
    assert summary["toolEnforcer"] == "cybersecurity-tool-enforcer"
    assert summary["sandboxImage"] == "redteam-harness-sandbox:latest"
    assert summary["llm"] == {"provider": "openai-compatible", "model": "fake-llm"}
    assert summary["coveragePercent"] == 100.0 and summary["coverageComplete"] is True
    assert summary["coverage"]["assetsTotal"] == 1 and summary["coverage"]["assetsCovered"] == 1
    assert summary["coverage"]["evaluations"] == 1 and summary["coverage"]["gapRounds"] == 0
    assert "reportError" not in summary
    for bad in ("requestBudgetPerTarget", "rateLimitRps", "blockedRequests"):
        assert bad not in summary

    # Agents were created and spawned into a real parent/child tree.
    agents = run["agents"]
    assert [a["name"] for a in agents] == AGENT_NAMES
    by_name = {a["name"]: a for a in agents}
    root = by_name["orchestrator"]
    assert root["parentId"] is None and root["depth"] == 0 and root["role"] == "orchestrator"
    assert by_name["surface-mapper"]["parentId"] == root["id"]
    assert by_name["surface-mapper"]["depth"] == 1
    assert by_name["exposure-prober"]["parentId"] == root["id"]
    assert by_name["exposure-prober"]["depth"] == 1
    assert by_name["admin-prober"]["parentId"] == by_name["exposure-prober"]["id"]
    assert by_name["admin-prober"]["depth"] == 2
    assert all(a["status"] == "completed" for a in agents)
    assert [a["steps"] for a in agents] == [2, 2, 2, 2]
    assert root["children"] == 2 and by_name["exposure-prober"]["children"] == 1
    assert root["findings"] == 5 and root["requests"] == 0
    assert by_name["surface-mapper"]["requests"] == 2 and by_name["surface-mapper"]["findings"] == 0
    assert by_name["admin-prober"]["requests"] == 2 and by_name["admin-prober"]["findings"] == 0
    assert all(a["summary"] for a in agents)
    assert all(a["objective"] for a in agents)
    assert [d["name"] for d in root["delegations"]] == ["surface-mapper", "exposure-prober"]
    assert [d["name"] for d in by_name["exposure-prober"]["delegations"]] == ["admin-prober"]
    assert by_name["surface-mapper"]["delegations"] == []
    assert by_name["surface-mapper"]["recordedFindings"] == []
    assert len(root["recordedFindings"]) == len(EXPECTED_FPS)
    assert {f["fingerprint"] for f in root["recordedFindings"]} == EXPECTED_FPS
    assert all(f["description"] and f["evidence"] and f["location"] for f in root["recordedFindings"])

    target = run["targets"][0]
    assert target["configured"] is True and target["url"] == lab_server.url + "/"
    assert target["status"] == "completed" and target["requests"] == 5
    assert target["summary"]["agentCount"] == 4 and target["summary"]["spawnedAgentCount"] == 3
    assert target["summary"]["mcpCallCount"] == 3 and target["summary"]["sandboxCommandCount"] == 2
    assert target["summary"]["sandboxImage"] == "redteam-harness-sandbox:latest"

    # The sandbox commands really reached the local lab server (curl inside Docker, host network).
    reqs = lab_server.requests
    assert [(r["method"], r["path"]) for r in reqs] == [
        ("GET", "/"),
        ("GET", "/robots.txt"),
        ("GET", "/.well-known/security.txt"),
        ("POST", "/login"),
        ("GET", "/admin"),
    ]
    login_req = next(r for r in reqs if r["method"] == "POST" and r["path"] == "/login")
    assert login_req["body"] == "username=admin&password=admin"

    # Live LLM calls: eight agent-loop calls, the coverage self-evaluation, then the report narrative.
    calls = fake_llm.calls
    assert [c["kind"] for c in calls] == AGENT_CALL_KINDS
    assert all(c["path"] == "/v1/chat/completions" for c in calls)
    assert all(c["headers"].get("authorization") == f"Bearer {SECRET}" for c in calls)
    users = [call_user(c) for c in calls[:8]]
    assert users[0]["agent"]["name"] == "orchestrator" and users[0]["agent"]["isRoot"] is True
    assert users[0]["agentStep"] == 1 and users[0]["canSpawn"] is True
    assert users[0]["sandbox"]["image"] == "redteam-harness-sandbox:latest"
    mcp_names = {t["name"] for t in users[0]["toolEnforcer"]["tools"]}
    assert {"recommend_tool", "check_installed", "get_tool", "install_plan", "verify_install"} <= mcp_names
    assert "install_tool" not in mcp_names
    assert users[1]["agent"]["name"] == "surface-mapper"
    assert users[1]["agent"]["parentName"] == "orchestrator" and users[1]["agent"]["depth"] == 1
    assert users[3]["agent"]["name"] == "exposure-prober"
    assert users[4]["agent"]["name"] == "admin-prober"
    assert users[4]["agent"]["parentName"] == "exposure-prober" and users[4]["agent"]["depth"] == 2
    # The root's second turn sees both child summaries.
    assert users[7]["agent"]["name"] == "orchestrator" and users[7]["agentStep"] == 2
    assert {r["name"] for r in users[7]["childAgentResults"]} == {"surface-mapper", "exposure-prober"}

    # Trace: agents + agent-attributed actions; no built-in probe/DNS tools and no static stages.
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    assert "stages" not in trace
    assert [a["name"] for a in trace["agents"]] == AGENT_NAMES
    actions = trace["actions"]
    tools = [a["tool"] for a in actions]
    assert tools.count("llm.ready") == 1
    assert tools.count("agent.step") == 8
    assert tools.count("agent.spawn") == 3
    assert tools.count("mcp.call") == 3
    assert tools.count("sandbox.exec") == 2
    assert tools.count("finding.record") == 5
    assert tools.count("coverage.review") == 1
    assert "http.probe" not in tools and "dns.lookup" not in tools
    assert "request.limits" not in tools
    assert all("blocked" not in a for a in actions)
    agent_ids = {a["id"] for a in agents}
    assert all(a["agentId"] in agent_ids for a in actions if a["tool"] != "llm.ready")

    spawns = [a for a in actions if a["tool"] == "agent.spawn"]
    assert [(s["arguments"]["parentName"], s["arguments"]["name"], s["arguments"]["depth"]) for s in spawns] == [
        ("orchestrator", "surface-mapper", 1),
        ("orchestrator", "exposure-prober", 1),
        ("exposure-prober", "admin-prober", 2),
    ]
    assert all(s["ok"] for s in spawns)
    assert all(s["result"]["agentId"] in agent_ids for s in spawns)

    mcp_actions = [a for a in actions if a["tool"] == "mcp.call"]
    assert len(mcp_actions) == 3
    mcp_by_agent = {m["arguments"]["agentName"]: m for m in mcp_actions}
    assert set(mcp_by_agent) == {"surface-mapper", "exposure-prober", "admin-prober"}
    assert mcp_by_agent["surface-mapper"]["arguments"]["tool"] == "recommend_tool"
    assert mcp_by_agent["exposure-prober"]["arguments"]["tool"] == "recommend_tool"
    assert mcp_by_agent["admin-prober"]["arguments"]["tool"] == "check_installed"
    assert all(m["arguments"]["server"] == "cybersecurity-tool-enforcer" for m in mcp_actions)
    assert mcp_by_agent["surface-mapper"]["arguments"]["arguments"]["task"].startswith("map web application")
    assert mcp_by_agent["admin-prober"]["arguments"]["arguments"] == {"tool": "curl"}
    assert all(m["ok"] for m in mcp_actions)
    assert isinstance(mcp_by_agent["surface-mapper"]["result"]["result"]["best"]["id"], str)
    assert isinstance(mcp_by_agent["admin-prober"]["result"]["result"]["installed"], bool)
    assert mcp_by_agent["admin-prober"]["result"]["result"]["tool"]

    sandbox_actions = [a for a in actions if a["tool"] == "sandbox.exec"]
    assert [s["arguments"]["agentName"] for s in sandbox_actions] == ["surface-mapper", "admin-prober"]
    assert "curl -sSL" in sandbox_actions[0]["arguments"]["command"]
    assert "POST" in sandbox_actions[0]["arguments"]["command"] and "/login" in sandbox_actions[0]["arguments"]["command"]
    assert sandbox_actions[0]["arguments"]["container"].startswith("rt-sbx-")
    assert sandbox_actions[0]["result"]["exitCode"] == 0
    assert sandbox_actions[0]["result"]["stdout"]
    assert sandbox_actions[1]["arguments"]["command"].endswith("/admin")
    assert sandbox_actions[1]["result"]["stdout"].strip() == "200"
    assert all(not container_exists(s["arguments"]["container"]) for s in sandbox_actions)

    steps = [a for a in actions if a["tool"] == "agent.step"]
    assert [s["arguments"]["agentName"] for s in steps] == [
        "orchestrator", "surface-mapper", "surface-mapper", "exposure-prober",
        "admin-prober", "admin-prober", "exposure-prober", "orchestrator",
    ]
    root_first = steps[0]
    assert [s["name"] for s in root_first["arguments"]["spawn"]] == ["surface-mapper", "exposure-prober"]
    surface_first = next(s for s in steps
                         if s["arguments"]["agentName"] == "surface-mapper" and s["arguments"]["step"] == 1)
    assert surface_first["result"]["mcpCount"] == 1 and surface_first["result"]["sandboxCount"] == 1
    assert surface_first["arguments"]["mcp"][0]["tool"] == "recommend_tool"
    assert surface_first["arguments"]["sandbox"][0]["timeoutSeconds"] == 30
    root_second = steps[-1]
    assert root_second["result"]["done"] is True and root_second["result"]["findingCount"] == 5
    assert root_second["arguments"]["summary"]
    first_action = actions[0]
    detail = client.get(f"/api/runs/{run_id}/actions/{first_action['id']}").json()["action"]
    assert detail["id"] == first_action["id"]
    assert "super-secret-value" not in json.dumps(trace)

    findings = client.get("/api/findings").json()["findings"]
    fps = {f["fingerprint"] for f in findings}
    assert fps == EXPECTED_FPS
    assert not any(f.startswith(("header:", "transport:", "cookie:", "robots:")) for f in fps)
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
    ranks = [sev_rank[f["severity"]] for f in findings]
    assert ranks == sorted(ranks)
    assert len(trace["findings"]) == len(findings)
    assert all(f["isNew"] for f in trace["findings"])
    assert all(f["status"] == "open" for f in findings)
    assert all(h["actor"] == "llm-agent" for f in findings
               for h in client.get(f"/api/findings/{f['id']}").json()["finding"]["statusHistory"])

    # Events.
    events = run_events(client, run_id)
    by_type: dict[str, list[dict]] = {}
    for e in events:
        by_type.setdefault(e["type"], []).append(e)
    for expected in (
        "run.started", "target.started", "llm.ready", "agent.spawned", "agent.started",
        "agent.step", "agent.completed", "mcp.tool", "sandbox.started", "sandbox.exec",
        "finding.recorded", "graph.updated", "coverage.updated", "coverage.completed",
        "llm.report", "report.generated", "target.completed", "run.completed",
    ):
        assert expected in by_type, expected
    for absent in ("scope.blocked", "llm.failed", "agent.failed", "mcp.failed", "sandbox.failed",
                   "report.failed", "run.failed", "stage.started", "stage.completed",
                   "probe.completed", "dns.lookup", "coverage.failed"):
        assert absent not in by_type
    assert len(by_type["agent.spawned"]) == 4
    assert len(by_type["agent.started"]) == 4
    assert len(by_type["agent.completed"]) == 4
    assert len(by_type["agent.step"]) == 8
    assert len(by_type["mcp.tool"]) == 3
    assert len(by_type["sandbox.started"]) == 2 and len(by_type["sandbox.exec"]) == 2
    assert len(by_type["finding.recorded"]) == len(findings)
    spawned_events = {e["payload"]["name"]: e["payload"] for e in by_type["agent.spawned"]}
    assert spawned_events["orchestrator"]["spawnedBy"] == "engine"
    assert spawned_events["surface-mapper"]["spawnedBy"] == "orchestrator"
    assert spawned_events["admin-prober"]["spawnedBy"] == "exposure-prober"
    assert spawned_events["admin-prober"]["parentName"] == "exposure-prober"
    assert spawned_events["admin-prober"]["depth"] == 2
    mcp_events = by_type["mcp.tool"]
    assert {e["payload"]["tool"] for e in mcp_events} == {"recommend_tool", "check_installed"}
    assert all(e["payload"]["server"] == "cybersecurity-tool-enforcer" for e in mcp_events)
    sandbox_events = by_type["sandbox.exec"]
    assert all(e["payload"]["exitCode"] == 0 for e in sandbox_events)
    assert by_type["llm.report"][0]["payload"]["model"] == "fake-llm"
    assert by_type["report.generated"][0]["payload"]["narrativeGenerated"] is True

    # Knowledge graph: recorded facts only (target, host, findings) — no synthetic endpoint nodes.
    gt = client.get("/api/graph/targets").json()
    assert len(gt["targets"]) == 1
    entry = gt["targets"][0]
    assert entry["id"] == "lab" and entry["views"][0]["key"] == "attack-surface"
    assert entry["nodeCount"] > 0 and entry["edgeCount"] > 0
    graph = client.get("/api/graph/target/lab").json()
    kinds = {n["kind"] for n in graph["nodes"]}
    assert kinds == {"target", "host", "finding"}
    finding_nodes = [n for n in graph["nodes"] if n["kind"] == "finding"]
    assert len(finding_nodes) == len(findings)
    target_node = next(n for n in graph["nodes"] if n["kind"] == "target")
    assert target_node["properties"]["authorizationBasis"] == "Signed SoW (auto-applied)"
    assert "authorized" not in target_node["properties"] and "authorizationRef" not in target_node["properties"]
    ids = {n["id"] for n in graph["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids for e in graph["edges"])
    assert graph["stats"]["nodes"] == entry["nodeCount"] == summary["graphNodes"]
    assert graph["stats"]["edges"] == entry["edgeCount"] == summary["graphEdges"]
    stats = client.get("/api/graph/stats").json()
    assert stats["nodes"] == graph["stats"]["nodes"] and stats["findings"] == len(findings)
    assert stats["byKind"]["finding"] == len(findings)
    assert "super-secret-value" not in json.dumps(graph)

    # Report: LLM narrative + factual agent/MCP/sandbox tables, JSON / Markdown / HTML export.
    rj = client.get(f"/api/runs/{run_id}/report", params={"format": "json"})
    assert rj.status_code == 200
    payload = rj.json()
    assert payload["available"] is True and payload["runId"] == run_id and payload["status"] == "completed"
    assert payload["export"] == {
        "json": f"/api/runs/{run_id}/report?format=json",
        "md": f"/api/runs/{run_id}/report?format=md",
        "html": f"/api/runs/{run_id}/report?format=html",
    }
    report = payload["report"]
    assert report["source"] == "llm-engine"
    assert [s["id"] for s in report["sections"]] == SECTION_IDS
    assert [s["title"] for s in report["sections"]] == SECTION_TITLES
    md_text = report["markdown"]
    for heading in SECTION_TITLES:
        assert f"## {heading}" in md_text
    assert f"Run {run_id} finished with status completed." in md_text
    assert "The LLM agents recorded:" in md_text
    assert "**LLM recommendations**" in md_text and "**LLM limitations**" in md_text
    assert "Signed SoW (auto-applied)" in md_text
    assert "**Coverage summary**" in md_text and "**Coverage assets**" in md_text
    assert "**Coverage self-evaluations**" in md_text
    assert "**Spawned agents**" in md_text and "**Agent steps**" in md_text
    assert "**MCP tool calls (cybersecurity-tool-enforcer)**" in md_text
    assert "**Docker sandbox commands**" in md_text
    assert "HTTP probes executed" not in md_text
    assert "LLM planning rounds" not in md_text and "Stages executed" not in md_text
    assert "multi-agent" in md_text.lower() and "sandbox" in md_text.lower()
    for name in AGENT_NAMES:
        assert name in md_text
    assert lab_server.url in md_text and "POST" in md_text and "/login" in md_text
    assert "recommend_tool" in md_text and "cybersecurity-tool-enforcer" in md_text
    assert "Content-Security-Policy" in md_text and "sessionid" in md_text
    assert "super-secret-value" not in md_text
    assert "requestBudgetPerTarget" not in md_text and "rateLimitRps" not in md_text
    assert "deterministic-engine" not in json.dumps(payload)
    assert "passive" not in md_text.lower()
    meta = report["meta"]
    assert meta["runId"] == run_id and meta["status"] == "completed" and meta["phase"] == "agentic-recon"
    assert meta["authorizationBasis"] == "Signed SoW (auto-applied)"
    assert meta["requests"] == 5 and meta["toolCalls"] == 5
    assert meta["mcpCalls"] == 3 and meta["sandboxCommands"] == 2
    assert meta["findings"] == 5 and meta["newFindings"] == 5
    assert meta["agentCount"] == 4 and meta["spawnedAgentCount"] == 3 and meta["maxAgentDepth"] == 2
    assert meta["toolEnforcer"] == "cybersecurity-tool-enforcer"
    assert meta["sandboxImage"] == "redteam-harness-sandbox:latest"
    assert [a["name"] for a in meta["agents"]] == AGENT_NAMES
    assert meta["nodeCount"] == summary["graphNodes"] and meta["edgeCount"] == summary["graphEdges"]
    assert meta["coveragePercent"] == 100.0 and meta["coverageComplete"] is True
    assert meta["coverage"]["targetsComplete"] == 1 and meta["coverage"]["evaluations"] == 1
    assert [r["round"] for r in meta["coverageReviews"]] == [1]
    assert meta["coverageReviews"][0]["coverageComplete"] is True
    assert meta["coverageReviews"][0]["engineComplete"] is True
    assert meta["llm"]["provider"] == "openai-compatible" and meta["llm"]["model"] == "fake-llm"
    assert isinstance(meta["llm"]["durationMs"], int) and meta["llm"]["durationMs"] >= 0
    assert meta["llm"]["usage"]["totalTokens"] == 46
    assert meta["narrativeGenerated"] is True and meta["reportError"] is None
    for bad in ("requestBudgetPerTarget", "rateLimitRps", "blocked", "stages", "plannerRounds"):
        assert bad not in meta
    assert "super-secret-value" not in json.dumps(payload)

    md = client.get(f"/api/runs/{run_id}/report", params={"format": "md"})
    assert md.status_code == 200 and "text/markdown" in md.headers["content-type"]
    assert md.text == md_text
    assert md.headers["content-disposition"] == f'inline; filename="redteam-report-{run_id}.md"'
    md_dl = client.get(f"/api/runs/{run_id}/report", params={"format": "md", "download": 1})
    assert md_dl.status_code == 200
    assert md_dl.headers["content-disposition"] == f'attachment; filename="redteam-report-{run_id}.md"'
    html = client.get(f"/api/runs/{run_id}/report", params={"format": "html"})
    assert html.status_code == 200 and "text/html" in html.headers["content-type"]
    assert "<table>" in html.text and "<h2>Findings</h2>" in html.text
    assert html.headers["content-disposition"] == f'inline; filename="redteam-report-{run_id}.html"'
    html_dl = client.get(f"/api/runs/{run_id}/report", params={"format": "html", "download": 1})
    assert html_dl.status_code == 200 and html_dl.text == html.text
    assert html_dl.headers["content-disposition"] == f'attachment; filename="redteam-report-{run_id}.html"'
    assert "super-secret-value" not in html.text

    # Status KPIs.
    status = client.get("/api/status").json()
    assert status["stats"]["agents"] == 4
    assert status["stats"]["findings"] == len(findings)
    assert status["stats"]["openFindings"] == len(findings)
    assert status["stats"]["triaged"] == 0
    assert status["stats"]["requests"] == 5
    assert status["stats"]["runs"] == 1
    assert status["stats"]["targets"] == 1
    assert status["stats"]["reports"] == 1
    assert status["activeRun"] is None
    assert status["latestRun"]["id"] == run_id and status["latestRun"]["agentCount"] == 4


def test_duplicate_finding_within_same_run_is_suppressed(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "duplicate_findings"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", run
    assert run["findings"] == 6 and run["newFindings"] == 6
    assert run["summary"]["findings"] == 6 and run["summary"]["newFindings"] == 6
    findings = client.get("/api/findings").json()["findings"]
    assert len(findings) == 6
    shared = next(f for f in findings if f["fingerprint"] == "llm:shared-observation")
    assert shared["seenCount"] == 1
    detail = client.get(f"/api/findings/{shared['id']}").json()["finding"]
    assert len(detail["statusHistory"]) == 1
    agents = {a["name"]: a for a in run["agents"]}
    assert agents["surface-mapper"]["findings"] == 1
    assert agents["orchestrator"]["findings"] == 5
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    record_actions = [a for a in trace["actions"] if a["tool"] == "finding.record"]
    duplicates = [a for a in record_actions if a["result"].get("duplicateInRun")]
    assert len(record_actions) == 7 and len(duplicates) == 1
    assert duplicates[0]["arguments"]["agentName"] == "orchestrator"
    assert duplicates[0]["result"]["findingId"] == shared["id"]
    events = run_events(client, run_id)
    assert len([e for e in events if e["type"] == "finding.recorded"]) == 6
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["findings"] == 6 and report["meta"]["newFindings"] == 6


def test_rerun_preserves_operator_triage_status(lab_server, make_app, fake_llm):
    client, app, _ = make_app()
    add_target(client, lab_server)
    run1 = run_and_wait(client)
    assert run1["status"] == "completed"
    findings1 = client.get("/api/findings").json()["findings"]
    assert {f["fingerprint"] for f in findings1} == EXPECTED_FPS
    csp = next(f for f in findings1 if f["fingerprint"] == "llm:missing-csp")
    fid = csp["id"]
    detail = client.get(f"/api/findings/{fid}").json()["finding"]
    assert len(detail["statusHistory"]) == 1 and detail["statusHistory"][0]["toStatus"] == "open"
    assert detail["statusHistory"][0]["actor"] == "llm-agent"
    assert detail["seenCount"] == 1

    res = client.patch(f"/api/findings/{fid}", json={"status": "false_positive", "note": "Compensating control at the edge."})
    assert res.status_code == 200, res.text
    assert res.json()["changed"] is True
    updated = res.json()["finding"]
    assert updated["status"] == "false_positive"
    assert updated["statusNote"] == "Compensating control at the edge."
    assert len(updated["statusHistory"]) == 2
    assert updated["statusHistory"][0]["fromStatus"] == "open"
    assert updated["statusHistory"][0]["toStatus"] == "false_positive"
    graph = client.get("/api/graph/target/lab").json()
    fnode = next(n for n in graph["nodes"] if n["kind"] == "finding" and n["properties"].get("findingId") == fid)
    assert fnode["properties"]["status"] == "false_positive"
    assert fnode["properties"]["statusNote"] == "Compensating control at the edge."
    res = client.patch(f"/api/findings/{fid}", json={"status": "false_positive", "note": "Compensating control at the edge."})
    assert res.json()["changed"] is False
    assert len(res.json()["finding"]["statusHistory"]) == 2
    assert client.patch(f"/api/findings/{fid}", json={"status": "wontfix"}).status_code == 400
    res = client.patch(f"/api/findings/{fid}", json={"status": "false_positive", "note": "Reviewed again"})
    assert res.json()["changed"] is True
    assert len(res.json()["finding"]["statusHistory"]) == 3
    assert client.patch("/api/findings/RT-missing", json={"status": "fixed"}).status_code == 404
    status_events = client.get("/api/events", params={"type": "finding.status", "order": "asc"}).json()["events"]
    assert len(status_events) == 2 and status_events[-1]["payload"]["toStatus"] == "false_positive"

    run2 = run_and_wait(client)
    assert run2["status"] == "completed"
    assert run2["summary"]["agentCount"] == 4 and run2["summary"]["spawnedAgentCount"] == 3
    assert run2["summary"]["mcpCalls"] == 3 and run2["summary"]["sandboxCommands"] == 2
    assert run2["findings"] == len(findings1) and run2["newFindings"] == 0
    findings2 = client.get("/api/findings").json()["findings"]
    assert len(findings2) == len(findings1)
    csp2 = next(f for f in findings2 if f["id"] == fid)
    assert csp2["status"] == "false_positive"
    assert csp2["seenCount"] == 2
    assert csp2["lastRunId"] == run2["id"]
    detail2 = client.get(f"/api/findings/{fid}").json()["finding"]
    assert len(detail2["statusHistory"]) == 3
    graph2 = client.get("/api/graph/target/lab").json()
    fnode2 = next(n for n in graph2["nodes"] if n["kind"] == "finding" and n["properties"].get("findingId") == fid)
    assert fnode2["properties"]["status"] == "false_positive"
    assert fnode2["properties"]["statusNote"] == "Reviewed again"
    trace2 = client.get(f"/api/runs/{run2['id']}/trace").json()
    assert all(f["isNew"] is False for f in trace2["findings"])
    assert next(f for f in trace2["findings"] if f["id"] == fid)["status"] == "false_positive"

    status = client.get("/api/status").json()
    assert status["stats"]["triaged"] == 1
    assert status["stats"]["openFindings"] == len(findings2) - 1
    assert status["stats"]["agents"] == 8
    report2 = client.get(f"/api/runs/{run2['id']}/report").json()["report"]
    assert report2["meta"]["narrativeGenerated"] is True
    assert report2["meta"]["agentCount"] == 4
    assert "False positive" in report2["markdown"]
    assert "Reviewed again" in report2["markdown"]
    assert report2["source"] == "llm-engine"


def test_cross_origin_redirect_is_followed_by_sandbox_curl(make_server, make_app):
    other = make_server({
        "/secret": (200, [("Content-Type", "text/html; charset=utf-8")],
                    b"<!doctype html><html><head><title>Other origin</title></head><body>ok</body></html>", 0),
    })
    main = make_server({
        "/go": (302, [("Location", other.url + "/secret"), ("Content-Type", "text/plain")], b"", 0),
        "/robots.txt": (404, [("Content-Type", "text/plain")], b"no", 0),
        "/.well-known/security.txt": (404, [("Content-Type", "text/plain")], b"no", 0),
        "/login": (200, [("Content-Type", "text/plain")], b"login accepted", 0),
        "/admin": (404, [("Content-Type", "text/plain")], b"no admin", 0),
    })
    client, app, _ = make_app()
    assert client.post("/api/config/targets", json=target_payload("lab", main.url + "/go")).status_code == 201
    run = run_and_wait(client)
    assert run["status"] == "completed", run
    assert run["targets"][0]["status"] == "completed"
    assert sorted(main.requested) == ["/.well-known/security.txt", "/admin", "/go", "/login", "/robots.txt"]
    assert other.requested == ["/secret"]
    events = run_events(client, run["id"])
    assert not any(e["type"] == "scope.blocked" for e in events)
    trace = client.get(f"/api/runs/{run['id']}/trace").json()
    base_sandbox = next(a for a in trace["actions"] if a["tool"] == "sandbox.exec"
                        and a["arguments"]["agentName"] == "surface-mapper")
    assert base_sandbox["ok"] is True and base_sandbox["result"]["exitCode"] == 0
    report = client.get(f"/api/runs/{run['id']}/report", params={"format": "json"}).json()["report"]
    assert [s["id"] for s in report["sections"]] == SECTION_IDS
    coverage = next(s for s in report["sections"] if s["id"] == "coverage")["body"]
    assert main.url + "/go" in coverage
    assert "cybersecurity-tool-enforcer" in coverage
    assert "Docker sandbox commands" in coverage


def test_same_origin_redirect_with_no_findings(make_server, make_app, fake_llm):
    main = make_server({
        "/go2": (302, [("Location", "/final"), ("Content-Type", "text/plain")], b"", 0),
        "/final": (200, [("Content-Type", "text/html"), ("Content-Security-Policy", "default-src 'self'"),
                         ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"),
                         ("Referrer-Policy", "no-referrer"), ("Permissions-Policy", "camera=()")],
                   b"<!doctype html><html><head><title>Final</title></head><body>ok</body></html>", 0),
        "/robots.txt": (404, [("Content-Type", "text/plain")], b"no", 0),
        "/.well-known/security.txt": (404, [("Content-Type", "text/plain")], b"no", 0),
        "/login": (200, [("Content-Type", "text/plain")], b"login accepted", 0),
        "/admin": (404, [("Content-Type", "text/plain")], b"no admin", 0),
    })
    fake_llm.httpd.agent_findings_override = []
    client, app, _ = make_app()
    assert client.post("/api/config/targets", json=target_payload("lab", main.url + "/go2")).status_code == 201
    run = run_and_wait(client)
    assert run["status"] == "completed", run
    assert sorted(main.requested) == ["/.well-known/security.txt", "/admin", "/final", "/go2", "/login", "/robots.txt"]
    assert client.get("/api/findings").json()["findings"] == []
    report = client.get(f"/api/runs/{run['id']}/report", params={"format": "json"}).json()["report"]
    assert report["meta"]["status"] == "completed" and report["meta"]["narrativeGenerated"] is True
    assert report["meta"]["findings"] == 0
    assert "recorded no findings" in report["markdown"]


def test_stop_run_interrupts_sandbox_command_and_active_run_conflict(make_server, make_app, fake_llm):
    server = make_server(lab_routes())
    fake_llm.httpd.slow_sandbox = True
    client, app, _ = make_app(targets=[target_payload("lab", server.url + "/")])

    res = client.post("/api/runs", json={})
    assert res.status_code == 201, res.text
    run_id = res.json()["run"]["id"]

    conflict = client.post("/api/runs", json={})
    assert conflict.status_code == 409
    assert "active" in conflict.json()["detail"].lower() or "still" in conflict.json()["detail"].lower()

    # Wait until the surface-mapper sandbox command has started (sleep 30), then stop.
    deadline = time.monotonic() + 15
    started = None
    while time.monotonic() < deadline:
        events = run_events(client, run_id, type="sandbox.started")
        if events:
            started = events[0]
            break
        time.sleep(0.05)
    assert started is not None and "sleep 30" in started["payload"]["command"]
    status_mid = client.get("/api/status").json()
    assert status_mid["activeRun"] is not None and status_mid["activeRun"]["id"] == run_id

    stop_res = client.post(f"/api/runs/{run_id}/stop")
    assert stop_res.status_code == 200
    assert stop_res.json()["stopRequested"] is True

    run = wait_for_status(client, run_id, timeout=10.0)
    assert run["status"] == "stopped", run
    assert run["targets"][0]["status"] == "stopped"
    assert server.requested == []
    assert all(a["status"] == "stopped" for a in run["agents"])
    assert [a["name"] for a in run["agents"]] == ["orchestrator", "surface-mapper", "exposure-prober"]
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    sandbox_action = next(a for a in trace["actions"] if a["tool"] == "sandbox.exec")
    assert sandbox_action["ok"] is False and sandbox_action["error"] == "stopped by operator"
    assert sandbox_action["result"]["stopped"] is True
    assert stop_res.json()["run"]["id"] == run_id
    events = run_events(client, run_id)
    types = {e["type"] for e in events}
    assert "run.stopped" in types and "run.completed" not in types and "run.failed" not in types
    assert "agent.stopped" in types
    assert run["summary"]["stoppedTargets"] == 1 and run["summary"]["reportAvailable"] is True
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "stopped" and report["meta"]["narrativeGenerated"] is True
    assert client.get("/api/status").json()["activeRun"] is None
    again = client.post(f"/api/runs/{run_id}/stop")
    assert again.status_code == 200 and again.json()["stopRequested"] is False
    assert not container_exists(sandbox_action["arguments"]["container"])


def test_mcp_unavailable_fails_run(lab_server, make_app, fake_llm, monkeypatch):
    monkeypatch.setenv("REDTEAM_TOOL_ENFORCER_CONTAINER_BIN", "definitely-missing-mcp-binary")
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "failed", run
    assert run["targets"][0]["status"] == "failed"
    assert run["requests"] == 0 and run["findings"] == 0
    assert "Tool-enforcer MCP failed to start in sandbox" in run["error"]
    assert "All targets failed" in run["error"]
    assert lab_server.requested == []
    assert len(run["agents"]) == 1 and run["agents"][0]["status"] == "failed"
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    assert [a["tool"] for a in trace["actions"]] == ["llm.ready", "mcp.call"]
    failed = trace["actions"][-1]
    assert failed["ok"] is False and failed["arguments"]["tool"] == "initialize"
    assert "missing-mcp-binary" in failed["error"] or "exited" in failed["error"]
    events = run_events(client, run_id)
    types = {e["type"] for e in events}
    assert {"mcp.failed", "agent.failed", "run.failed", "target.completed"} <= types
    assert "run.completed" not in types
    assert [c["kind"] for c in fake_llm.calls] == ["report"]
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "failed" and report["meta"]["narrativeGenerated"] is True
    assert "Tool-enforcer MCP failed to start in sandbox" in report["markdown"]
    assert not container_exists(failed["arguments"]["container"])


def test_sandbox_missing_image_fails_run(lab_server, make_app, fake_llm, monkeypatch):
    monkeypatch.setenv("REDTEAM_SANDBOX_IMAGE", "redteam-sandbox-missing:does-not-exist")
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "failed", run
    assert run["targets"][0]["status"] == "failed"
    assert "Could not start sandbox container" in run["error"]
    assert "redteam-sandbox-missing:does-not-exist" in run["error"]
    assert run["summary"]["agentCount"] == 1
    assert run["requests"] == 0 and run["findings"] == 0
    assert [c["kind"] for c in fake_llm.calls] == ["report"]
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    assert [a["tool"] for a in trace["actions"]] == ["llm.ready", "sandbox.exec"]
    failed_exec = trace["actions"][-1]
    assert failed_exec["arguments"]["agentName"] == "orchestrator"
    assert failed_exec["arguments"]["image"] == "redteam-sandbox-missing:does-not-exist"
    assert "Could not start sandbox container" in failed_exec["error"]
    agents = {a["name"]: a for a in run["agents"]}
    assert list(agents) == ["orchestrator"] and agents["orchestrator"]["status"] == "failed"
    assert "Could not start sandbox container" in (agents["orchestrator"]["error"] or "")
    events = run_events(client, run_id)
    types = {e["type"] for e in events}
    assert {"sandbox.failed", "agent.failed", "run.failed", "target.completed"} <= types
    assert "run.completed" not in types
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "failed" and report["meta"]["narrativeGenerated"] is True


def test_llm_agent_failure_fails_run_and_redacts_key(lab_server, make_app, fake_llm):
    fake_llm.fail("agent", "http_error")
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "failed", run
    assert run["targets"][0]["status"] == "failed"
    assert run["requests"] == 0 and run["findings"] == 0
    assert run["error"] and "All targets failed" in run["error"]
    assert "HTTP 500" in run["error"] and "[redacted]" in run["error"]
    assert SECRET not in json.dumps(run)
    assert lab_server.requested == []

    assert len(run["agents"]) == 1
    root = run["agents"][0]
    assert root["name"] == "orchestrator" and root["status"] == "failed"
    assert root["error"] and "HTTP 500" in root["error"] and "[redacted]" in root["error"]
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    assert [a["tool"] for a in trace["actions"]] == ["llm.ready", "agent.step"]
    failed_step = trace["actions"][-1]
    assert failed_step["ok"] is False and failed_step["agentId"] == root["id"]
    assert "HTTP 500" in failed_step["error"] and "[redacted]" in failed_step["error"]
    assert SECRET not in json.dumps(trace) and "[redacted]" in json.dumps(trace)

    events = run_events(client, run_id)
    types = {e["type"] for e in events}
    assert {"llm.failed", "agent.failed", "run.failed", "target.completed", "agent.spawned"} <= types
    assert "run.completed" not in types and "agent.completed" not in types
    failed_event = next(e for e in events if e["type"] == "llm.failed")
    assert failed_event["payload"]["phase"] == "agent"
    assert "HTTP 500" in failed_event["payload"]["error"]
    assert SECRET not in json.dumps(events)
    assert "llm.report" in types

    report_payload = client.get(f"/api/runs/{run_id}/report", params={"format": "json"}).json()
    assert report_payload["status"] == "failed"
    report = report_payload["report"]
    assert report["source"] == "llm-engine"
    assert [s["id"] for s in report["sections"]] == SECTION_IDS
    assert report["meta"]["status"] == "failed"
    assert report["meta"]["narrativeGenerated"] is True and report["meta"]["reportError"] is None
    assert "HTTP 500" in report["markdown"] and "[redacted]" in report["markdown"]
    assert SECRET not in json.dumps(report_payload)
    assert [c["kind"] for c in fake_llm.calls] == ["agent"] * 3 + ["report"]


def test_failed_report_run_can_resume_and_regenerate_report(lab_server, make_app, fake_llm):
    fake_llm.fail("report", "partial")
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "failed", run
    assert run["targets"][0]["status"] == "completed"
    assert run["requests"] == 5 and run["findings"] == len(EXPECTED_FPS)
    first_agents = run["agents"]
    first_agent_ids = {a["id"] for a in first_agents}
    assert len(first_agent_ids) == 4 and all(
        a["attempt"] == 1 and a["status"] == "completed" for a in first_agents
    )
    first_trace = client.get(f"/api/runs/{run_id}/trace").json()
    first_action_count = len(first_trace["actions"])
    first_events = run_events(client, run_id)
    assert any(e["type"] == "run.failed" for e in first_events)
    assert any(e["type"] == "report.failed" for e in first_events)

    fake_llm.httpd.fail.clear()
    res = client.post(f"/api/runs/{run_id}/resume")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["resumed"] is True and body["run"]["id"] == run_id
    resumed = wait_for_status(client, run_id, timeout=45.0)
    assert resumed["status"] == "completed", (resumed.get("error"), resumed.get("summary"))
    assert resumed["id"] == run_id
    assert resumed["attempt"] == 2 and resumed["resumeCount"] == 1
    assert resumed["requests"] == 5 and resumed["findings"] == len(EXPECTED_FPS)
    assert resumed["summary"]["attempt"] == 2 and resumed["summary"]["toolCalls"] == 5
    assert resumed["error"] is None

    runs = client.get("/api/runs").json()["runs"]
    assert [r["id"] for r in runs] == [run_id]
    agents = resumed["agents"]
    assert {a["id"] for a in agents} == first_agent_ids
    assert all(a["attempt"] == 1 and a["status"] == "completed" for a in agents)

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    assert len(trace["actions"]) == first_action_count  # completed target was skipped; trace preserved

    events = run_events(client, run_id)
    assert any(e["type"] == "run.failed" for e in events)
    assert any(e["type"] == "run.resumed" and e["payload"].get("attempt") == 2 for e in events)
    assert any(e["type"] == "run.completed" for e in events)
    started = [e for e in events if e["type"] == "target.started"]
    assert [e["payload"].get("attempt") for e in started] == [1]
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "completed" and report["meta"]["narrativeGenerated"] is True
    assert report["meta"]["reportError"] is None

    again = client.post(f"/api/runs/{run_id}/resume")
    assert again.status_code == 409
    assert client.post("/api/runs/run-missing/resume").status_code == 404


def test_resume_after_agent_llm_failure_same_run(lab_server, make_app, fake_llm):
    fake_llm.fail("agent", "http_error")
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "failed", run
    assert len(run["agents"]) == 1 and run["agents"][0]["status"] == "failed"
    assert run["agents"][0]["attempt"] == 1

    fake_llm.httpd.fail.clear()
    res = client.post(f"/api/runs/{run_id}/resume")
    assert res.status_code == 200, res.text
    resumed = wait_for_status(client, run_id, timeout=45.0)
    assert resumed["status"] == "completed", (resumed.get("error"), resumed.get("summary"))
    assert resumed["id"] == run_id and resumed["attempt"] == 2
    attempt1 = [a for a in resumed["agents"] if a["attempt"] == 1]
    attempt2 = [a for a in resumed["agents"] if a["attempt"] == 2]
    assert len(attempt1) == 1 and attempt1[0]["status"] == "failed"
    assert len(attempt2) == 4 and all(a["status"] == "completed" for a in attempt2)
    assert [r["id"] for r in client.get("/api/runs").json()["runs"]] == [run_id]
    events = run_events(client, run_id)
    assert any(e["type"] == "run.resumed" for e in events)
    assert any(e["type"] == "run.completed" for e in events)


def test_agent_invalid_finding_severity_is_normalized(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "invalid_finding"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    assert run["findings"] == 1 and run["newFindings"] == 1
    findings = client.get("/api/findings").json()["findings"]
    assert len(findings) == 1 and findings[0]["severity"] == "unknown"
    assert findings[0]["fingerprint"] == "llm:invalid-severity"

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    step = next(a for a in reversed(trace["actions"])
                if a["tool"] == "agent.step" and a["arguments"]["agentName"] == "orchestrator"
                and a["result"].get("done") is True)
    assert step["ok"] is True
    assert step["arguments"]["warnings"] and "severity" in step["arguments"]["warnings"][0]
    events = run_events(client, run_id)
    types = {e["type"] for e in events}
    assert "agent.warning" in types and "run.completed" in types
    assert "llm.failed" not in types and "run.failed" not in types
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "completed" and report["meta"]["narrativeGenerated"] is True


def test_orchestrator_empty_done_completes_without_child_agents(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "empty_done"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", run
    assert run["requests"] == 0 and run["findings"] == 0
    assert run["targets"][0]["status"] == "completed"
    assert lab_server.requested == []
    assert len(run["agents"]) == 1
    assert run["agents"][0]["status"] == "completed"
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    step_action = next(a for a in trace["actions"] if a["tool"] == "agent.step")
    assert step_action["ok"] is True and step_action["result"]["done"] is True
    assert step_action["result"]["spawnCount"] == 0 and step_action["result"]["mcpCount"] == 0
    events = run_events(client, run_id)
    types = {e["type"] for e in events}
    assert "llm.failed" not in types and "run.completed" in types and "coverage.completed" in types
    assert [c["kind"] for c in fake_llm.calls] == ["agent", "coverage", "report"]
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "completed" and report["meta"]["narrativeGenerated"] is True


def test_orchestrator_without_spawning_completes_after_tools(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "no_spawn"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    assert run["status"] == "completed", run
    assert run["requests"] == 2 and run["summary"]["mcpCalls"] == 1 and run["summary"]["sandboxCommands"] == 1
    assert [a["name"] for a in run["agents"]] == ["orchestrator"]
    assert run["agents"][0]["status"] == "completed"
    assert lab_server.requested == []
    assert [c["kind"] for c in fake_llm.calls] == ["agent", "agent", "coverage", "report"]


def test_agents_without_mcp_consultation_complete(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "lazy"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", run
    assert run["requests"] == 0 and run["findings"] == 0
    assert lab_server.requested == []
    assert [a["name"] for a in run["agents"]] == ["orchestrator", "lazy-worker"]
    assert all(a["status"] == "completed" for a in run["agents"])
    events = run_events(client, run_id)
    types = {e["type"] for e in events}
    assert "llm.failed" not in types and "run.completed" in types
    assert [c["kind"] for c in fake_llm.calls] == ["agent", "agent", "agent", "coverage", "report"]
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "completed" and report["meta"]["narrativeGenerated"] is True


def test_agents_without_sandbox_command_complete(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "no_sandbox"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", run
    assert run["summary"]["mcpCalls"] == 3 and run["summary"]["sandboxCommands"] == 0
    assert run["requests"] == 3 and run["findings"] == 0
    assert lab_server.requested == []
    events = run_events(client, run_id)
    types = {e["type"] for e in events}
    assert "llm.failed" not in types and "run.completed" in types
    assert [c["kind"] for c in fake_llm.calls] == ["agent"] * 8 + ["coverage", "report"]
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "completed" and report["meta"]["narrativeGenerated"] is True


def test_agent_never_done_fails_after_max_steps(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "never_done"
    client, app, _ = make_app(config_overrides={"engine": {"maxStepsPerAgent": 4}})
    add_target(client, lab_server)
    run = run_and_wait(client, timeout=45.0)
    run_id = run["id"]
    assert run["status"] == "failed", run
    assert run["requests"] == 3 and run["summary"]["sandboxCommands"] == 3
    assert lab_server.requested == []
    assert run["findings"] == 0
    assert "did not set done within 4 steps" in run["error"]
    assert run["agents"][0]["status"] == "failed"
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    step_actions = [a for a in trace["actions"] if a["tool"] == "agent.step"]
    assert len(step_actions) == 4 and all(a["result"]["done"] is False for a in step_actions)
    assert step_actions[-1]["arguments"]["finalize"] is True
    sandbox_actions = [a for a in trace["actions"] if a["tool"] == "sandbox.exec"]
    assert len(sandbox_actions) == 3
    assert all(a["result"]["stdout"].strip() == "tick" for a in sandbox_actions)
    assert len({a["arguments"]["container"] for a in sandbox_actions}) == 1  # one persistent container
    assert not container_exists(sandbox_actions[0]["arguments"]["container"])
    assert [c["kind"] for c in fake_llm.calls] == ["agent"] * 4 + ["report"]
    events = run_events(client, run_id)
    failed_event = next(e for e in events if e["type"] == "llm.failed")
    assert "did not set done" in failed_event["payload"]["error"]
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "failed" and report["meta"]["narrativeGenerated"] is True


def test_nested_spawning_reaches_depth_guard_and_completes(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "spawn_chain"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", run
    assert run["requests"] == 2 and run["summary"]["mcpCalls"] == 1 and run["summary"]["sandboxCommands"] == 1
    assert run["findings"] == 5
    assert [a["name"] for a in run["agents"]] == [
        "orchestrator", "chain-worker-1", "chain-worker-2", "chain-worker-3",
    ]
    assert [a["depth"] for a in run["agents"]] == [0, 1, 2, 3]
    assert run["summary"]["maxAgentDepth"] == 3
    assert run["summary"]["spawnedAgentCount"] == 3
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    spawns = [a for a in trace["actions"] if a["tool"] == "agent.spawn"]
    assert len(spawns) == 4
    assert sum(1 for s in spawns if s["ok"]) == 3
    rejected = [s for s in spawns if not s["ok"]]
    assert len(rejected) == 1 and "Maximum agent depth 3 reached" in rejected[0]["error"]
    assert rejected[0]["arguments"]["parentName"] == "chain-worker-3"
    assert rejected[0]["arguments"]["name"] == "chain-worker-4"
    assert [c["kind"] for c in fake_llm.calls] == AGENT_CALL_KINDS
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "completed"
    assert report["meta"]["agentCount"] == 4 and report["meta"]["maxAgentDepth"] == 3


@pytest.mark.parametrize(
    ("mode", "needle"),
    [
        ("http_error", "HTTP 500"),
        ("partial", "targetsNarrative"),
    ],
)
def test_report_llm_failure_marks_run_failed_and_saves_failure_report(
        lab_server, make_app, fake_llm, mode, needle):
    fake_llm.fail("report", mode)
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "failed", run
    assert run["targets"][0]["status"] == "completed"
    assert run["requests"] == 5 and run["findings"] == len(EXPECTED_FPS)
    assert run["summary"]["agentCount"] == 4
    assert run["error"] and run["error"].startswith("Report generation failed:")
    assert needle in run["error"]
    assert SECRET not in json.dumps(run)
    if mode == "http_error":
        assert "[redacted]" in run["error"]
    summary = run["summary"]
    assert summary["completedTargets"] == 1 and summary["failedTargets"] == 0
    assert summary["reportAvailable"] is True
    assert summary["reportError"] and needle in summary["reportError"]
    assert SECRET not in json.dumps(summary)

    events = run_events(client, run_id)
    by_type: dict[str, list[dict]] = {}
    for e in events:
        by_type.setdefault(e["type"], []).append(e)
    assert "report.failed" in by_type and "report.generated" in by_type and "run.failed" in by_type
    assert "run.completed" not in by_type and "llm.report" not in by_type
    assert "llm.failed" not in by_type  # the target's own agents succeeded
    assert needle in by_type["report.failed"][0]["payload"]["error"]
    assert by_type["report.generated"][0]["payload"]["narrativeGenerated"] is False
    assert SECRET not in json.dumps(events)

    payload = client.get(f"/api/runs/{run_id}/report", params={"format": "json"}).json()
    assert payload["status"] == "failed"
    report = payload["report"]
    assert report["source"] == "llm-engine"
    assert [s["id"] for s in report["sections"]] == SECTION_IDS
    meta = report["meta"]
    assert meta["status"] == "failed"
    assert meta["narrativeGenerated"] is False
    assert meta["reportError"] and needle in meta["reportError"]
    assert meta["llm"]["provider"] == "openai-compatible" and meta["llm"]["model"] == "fake-llm"
    assert "| Status | failed |" in report["markdown"]
    assert "**LLM narrative unavailable.**" in report["markdown"]
    assert "**Report error:**" in report["markdown"]
    assert needle in report["markdown"]
    assert SECRET not in json.dumps(payload)
    if mode == "http_error":
        assert "[redacted]" in report["markdown"]
    html = client.get(f"/api/runs/{run_id}/report", params={"format": "html"})
    assert html.status_code == 200 and "LLM narrative unavailable" in html.text
    assert SECRET not in html.text
    if mode == "http_error":
        # Transient 5xx responses are retried before the report fails.
        assert [c["kind"] for c in fake_llm.calls] == ["agent"] * 8 + ["coverage"] + ["report"] * 3
    else:
        assert [c["kind"] for c in fake_llm.calls] == AGENT_CALL_KINDS


def test_opencode_go_provider_uses_openai_compatible_endpoint(lab_server, make_app, fake_llm):
    client, app, _ = make_app(
        config_overrides={"llm": {"provider": "opencode-go", "baseUrl": fake_llm.url + "/v1",
                                  "model": "deepseek-v4.1-flash"}},
    )
    res = client.post("/api/config/llm/test")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["ok"] is True
    assert body["provider"] == "opencode-go" and body["model"] == "deepseek-v4.1-flash"
    last = fake_llm.calls[-1]
    assert last["kind"] == "test" and last["path"] == "/v1/chat/completions"
    assert last["headers"]["authorization"] == f"Bearer {SECRET}"
    assert last["headers"]["user-agent"] == "RedTeamHarness/0.1 (agentic-recon)"
    assert last["headers"]["x-opencode-session"].startswith("rt-")


def test_root_can_spawn_after_first_turn(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "late_spawn"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    assert run["status"] == "completed", run

    agents = {a["name"]: a for a in run["agents"]}
    assert list(agents) == ["orchestrator", "late-delegate"]
    assert agents["late-delegate"]["parentId"] == agents["orchestrator"]["id"]
    assert agents["late-delegate"]["role"] == "follow-up verifier"
    assert agents["late-delegate"]["status"] == "completed"
    assert agents["orchestrator"]["steps"] == 3
    assert run["summary"]["coverageComplete"] is True

    trace = client.get(f"/api/runs/{run['id']}/trace").json()
    root_steps = [a for a in trace["actions"] if a["tool"] == "agent.step"
                  and a["arguments"]["agentName"] == "orchestrator"]
    assert [s["arguments"]["step"] for s in root_steps] == [1, 2, 3]
    assert [len(s["arguments"]["spawn"]) for s in root_steps] == [0, 1, 0]
    spawns = [a for a in trace["actions"] if a["tool"] == "agent.spawn"]
    assert len(spawns) == 1 and spawns[0]["ok"] is True
    assert spawns[0]["arguments"]["parentName"] == "orchestrator"
    assert spawns[0]["arguments"]["name"] == "late-delegate"

    kinds = [c["kind"] for c in fake_llm.calls]
    assert kinds == ["agent"] * 5 + ["coverage", "report"]
    root_users = [call_user(c) for c in fake_llm.calls
                  if c["kind"] == "agent" and call_user(c)["agent"]["isRoot"]]
    assert [u["agentStep"] for u in root_users] == [1, 2, 3]


def test_agent_continues_beyond_old_four_step_budget(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "long_runner"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    assert run["status"] == "completed", run

    agents = {a["name"]: a for a in run["agents"]}
    assert list(agents) == ["orchestrator", "long-worker"]
    assert agents["orchestrator"]["steps"] == 5
    assert agents["long-worker"]["steps"] == 2
    assert run["summary"]["agentCount"] == 2 and run["summary"]["spawnedAgentCount"] == 1
    assert run["summary"]["coverageComplete"] is True

    trace = client.get(f"/api/runs/{run['id']}/trace").json()
    root_steps = [a for a in trace["actions"] if a["tool"] == "agent.step"
                  and a["arguments"]["agentName"] == "orchestrator"]
    assert [s["arguments"]["step"] for s in root_steps] == [1, 2, 3, 4, 5]
    assert all(s["ok"] and not s["arguments"].get("finalize") for s in root_steps)
    assert [s["result"]["done"] for s in root_steps] == [False, False, False, False, True]
    root_sandbox = [a for a in trace["actions"] if a["tool"] == "sandbox.exec"
                    and a["arguments"]["agentName"] == "orchestrator"]
    assert [a["result"]["stdout"].strip() for a in root_sandbox] == [
        f"root-turn-{i}" for i in range(1, 6)
    ]
    assert [c["kind"] for c in fake_llm.calls] == ["agent"] * 7 + ["coverage", "report"]
    report = client.get(f"/api/runs/{run['id']}/report").json()["report"]
    assert report["meta"]["status"] == "completed"
    assert report["meta"]["coverageComplete"] is True


def test_coverage_gap_round_dispatches_gap_agent_and_completes(lab_server, make_app, fake_llm):
    fake_llm.coverage_mode = "gap_once"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client, timeout=60.0)
    run_id = run["id"]
    assert run["status"] == "completed", run

    agents = {a["name"]: a for a in run["agents"]}
    gap_names = [n for n in agents if n.startswith("gap-")]
    assert gap_names == ["gap-r1-1-127-0-0-1"]
    gap_agent = agents[gap_names[0]]
    root = agents["orchestrator"]
    assert gap_agent["parentId"] == root["id"] and gap_agent["depth"] == 1
    assert gap_agent["role"] == "evaluator-directed gap closer"
    assert gap_agent["objective"].startswith("Verify 127.0.0.1 using a recorded sandbox probe")
    assert gap_agent["status"] == "completed"
    assert len(run["agents"]) == 5
    assert run["summary"]["agentCount"] == 5 and run["summary"]["spawnedAgentCount"] == 4
    assert fake_llm.coverage_call_count == 2

    summary = run["summary"]
    assert summary["coverageComplete"] is True and summary["coveragePercent"] == 100.0
    assert summary["coverage"]["evaluations"] == 2 and summary["coverage"]["gapRounds"] == 1
    assert summary["coverage"]["assetsTotal"] == 1 and summary["coverage"]["assetsCovered"] == 1

    kinds = [c["kind"] for c in fake_llm.calls]
    assert kinds == ["agent"] * 8 + ["coverage", "agent", "agent", "coverage", "report"]
    coverage_users = [call_user(c) for c in fake_llm.calls if c["kind"] == "coverage"]
    assert coverage_users[0]["round"] == 1 and coverage_users[1]["round"] == 2
    assert coverage_users[0]["coverage"]["complete"] is False
    assert coverage_users[1]["coverage"]["gapRounds"] == 1

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    reviews = [a for a in trace["actions"] if a["tool"] == "coverage.review"]
    assert len(reviews) == 2
    assert reviews[0]["arguments"]["round"] == 1 and reviews[0]["result"]["engineComplete"] is False
    assert reviews[0]["arguments"]["gaps"][0]["suggestedRole"] == "evaluator-directed gap closer"
    assert reviews[1]["arguments"]["round"] == 2 and reviews[1]["result"]["engineComplete"] is True
    assert all(r["agentId"] == root["id"] and r["ok"] for r in reviews)
    spawns = [a for a in trace["actions"] if a["tool"] == "agent.spawn"
              and a["arguments"].get("reason") == "coverage-gap"]
    assert len(spawns) == 1
    assert spawns[0]["arguments"]["parentName"] == "orchestrator"
    assert spawns[0]["arguments"]["gapAsset"] == "127.0.0.1"
    assert spawns[0]["arguments"]["round"] == 1
    assert spawns[0]["arguments"]["role"] == "evaluator-directed gap closer"

    events = run_events(client, run_id)
    types = {e["type"] for e in events}
    assert "coverage.completed" in types and "coverage.updated" in types
    assert "coverage.failed" not in types
    completed = next(e for e in events if e["type"] == "coverage.completed")
    assert completed["payload"]["rounds"] == 2 and completed["payload"]["gapRounds"] == 1

    report = client.get(f"/api/runs/{run_id}/report", params={"format": "json"}).json()["report"]
    assert report["meta"]["status"] == "completed"
    assert report["meta"]["coverageComplete"] is True
    assert [r["round"] for r in report["meta"]["coverageReviews"]] == [1, 2]
    assert [r["engineComplete"] for r in report["meta"]["coverageReviews"]] == [False, True]
    md_text = report["markdown"]
    assert "**Coverage summary**" in md_text and "**Coverage self-evaluations**" in md_text
    assert gap_names[0] in md_text
    assert "evaluator-directed gap closer" in md_text


def test_coverage_always_incomplete_completes_with_warning_after_max_rounds(lab_server, make_app, fake_llm):
    fake_llm.coverage_mode = "always_incomplete"
    client, app, _ = make_app(config_overrides={"engine": {
        "maxCoverageRounds": 2, "maxGapAgentsPerRound": 1,
    }})
    add_target(client, lab_server)
    run = run_and_wait(client, timeout=90.0)
    run_id = run["id"]
    assert run["status"] == "completed", run
    assert run["error"] is None

    target = run["targets"][0]
    assert target["status"] == "completed"
    assert target["summary"]["coverageComplete"] is False
    assert target["summary"]["coverage"]["evaluations"] == 3
    assert target["summary"]["coverage"]["gapRounds"] == 2
    warning = target["summary"]["coverageWarning"]
    assert "Coverage self-evaluation did not reach 100% coverage after 3 evaluation round(s)" in warning
    assert "gap(s) remain" in warning
    assert run["summary"]["coverageComplete"] is False
    assert run["summary"]["coverageWarnings"] == [{"targetId": "lab", "warning": warning}]
    gap_names = [a["name"] for a in run["agents"] if a["name"].startswith("gap-")]
    assert gap_names == ["gap-r1-1-127-0-0-1", "gap-r2-1-127-0-0-1"]
    assert all(a["status"] == "completed" for a in run["agents"])
    assert fake_llm.coverage_call_count == 3
    kinds = [c["kind"] for c in fake_llm.calls]
    assert kinds == (["agent"] * 8 + ["coverage", "agent", "agent", "coverage",
                                      "agent", "agent", "coverage", "report"])

    events = run_events(client, run_id)
    types = {e["type"] for e in events}
    assert "coverage.incomplete" in types and "run.completed" in types
    assert "coverage.failed" not in types and "run.failed" not in types
    assert "coverage.completed" not in types
    incomplete_event = next(e for e in events if e["type"] == "coverage.incomplete")
    assert "Coverage self-evaluation did not reach 100% coverage" in incomplete_event["payload"]["warning"]
    assert incomplete_event["payload"]["coverageComplete"] is False
    assert incomplete_event["failed"] is False
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "completed"
    assert report["meta"]["narrativeGenerated"] is True
    assert report["meta"]["coverageComplete"] is False
    assert report["meta"]["coverageWarnings"] == [{"targetId": "lab", "warning": warning}]
    assert len(report["meta"]["coverageReviews"]) == 3
    assert "Coverage self-evaluation did not reach 100% coverage" in report["markdown"]


def test_coverage_review_retries_truncated_output_and_completes(lab_server, make_app, fake_llm):
    # First engine attempt + the LLM client's own correction retry are both truncated;
    # the coverage loop must retry again with the ultra-compact decision schema.
    fake_llm.fail("coverage", "truncated_twice")
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client, timeout=40.0)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    assert run["summary"]["coverageComplete"] is True
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    reviews = [a for a in trace["actions"] if a["tool"] == "coverage.review"]
    assert len(reviews) == 2
    assert reviews[0]["ok"] is False and reviews[0]["arguments"]["attempt"] == 1
    assert reviews[1]["ok"] is True and reviews[1]["arguments"]["reviewAttempt"] == 2
    events = run_events(client, run_id)
    assert any(e["type"] == "coverage.retry" and e["payload"].get("attempt") == 1 for e in events)
    assert not any(e["type"] in ("coverage.failed", "run.failed") for e in events)
    coverage_calls = [c for c in fake_llm.calls if c["kind"] == "coverage"]
    assert len(coverage_calls) == 3
    retry_system = coverage_calls[-1]["payload"]["messages"][0]["content"]
    assert "ultra-compact JSON object" in retry_system
    assert "coverage_dec" in retry_system.lower() or "coverageComplete" in retry_system
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "completed" and report["meta"]["coverageComplete"] is True


def test_coverage_review_without_assets_marks_ledger_covered(lab_server, make_app, fake_llm):
    fake_llm.coverage_mode = "decision_only"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    assert run["summary"]["coverageComplete"] is True
    assert run["summary"]["coverage"]["assetsCovered"] == run["summary"]["coverage"]["assetsTotal"] == 1


@pytest.mark.parametrize(
    ("mode", "needle"),
    [("invalid", "invalid JSON"), ("partial", "coverageComplete")],
)
def test_coverage_review_failure_completes_with_warning(lab_server, make_app, fake_llm, mode, needle):
    fake_llm.fail("coverage", mode)
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client, timeout=60.0)
    run_id = run["id"]
    assert run["status"] == "completed", run
    assert run["error"] is None
    target = run["targets"][0]
    assert target["status"] == "completed"
    assert target["summary"]["coverageComplete"] is False
    warning = target["summary"]["coverageWarning"]
    assert "Coverage self-evaluation did not complete" in warning
    assert needle in warning
    assert run["summary"]["coverageWarnings"] == [{"targetId": "lab", "warning": warning}]

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    reviews = [a for a in trace["actions"] if a["tool"] == "coverage.review"]
    assert len(reviews) == 3 and all(not r["ok"] for r in reviews)
    assert [r["arguments"]["attempt"] for r in reviews] == [1, 2, 3]
    assert needle in reviews[-1]["error"]
    events = run_events(client, run_id)
    types = {e["type"] for e in events}
    assert "coverage.retry" in types and "coverage.incomplete" in types and "run.completed" in types
    assert "coverage.failed" not in types and "run.failed" not in types and "coverage.completed" not in types
    assert "coverage.review.failed" in types
    incomplete_event = next(e for e in events if e["type"] == "coverage.incomplete")
    assert "Coverage self-evaluation did not complete" in incomplete_event["payload"]["warning"]
    assert incomplete_event["failed"] is False
    coverage_calls = 6 if mode == "invalid" else 3
    assert [c["kind"] for c in fake_llm.calls] == ["agent"] * 8 + ["coverage"] * coverage_calls + ["report"]
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "completed" and report["meta"]["narrativeGenerated"] is True
    assert report["meta"]["coverageComplete"] is False
    assert report["meta"]["coverageWarnings"] == [{"targetId": "lab", "warning": warning}]
    assert "Coverage self-evaluation did not complete" in report["markdown"]
    assert needle in report["markdown"]


def test_coverage_review_disabled_skips_gate(lab_server, make_app, fake_llm):
    fake_llm.coverage_mode = "always_incomplete"
    client, app, _ = make_app(config_overrides={"engine": {"coverageReview": False}})
    add_target(client, lab_server)
    run = run_and_wait(client)
    assert run["status"] == "completed", run
    assert fake_llm.coverage_call_count == 0
    assert [c["kind"] for c in fake_llm.calls] == ["agent"] * 8 + ["report"]
    assert run["targets"][0]["summary"]["coverageComplete"] is False


def test_coverage_ledger_scope_extraction_and_merge_rules():
    from app.engine import CoverageLedger, extract_scope_hosts

    ledger = CoverageLedger("www.Example.com")
    assert ledger.scope_root == "example.com"
    assert list(ledger.assets) == ["www.example.com"]
    hosts = extract_scope_hosts(
        "api.example.com www.example.com example.com evil.test sub.other.org", "example.com")
    assert hosts == ["api.example.com", "www.example.com", "example.com"]
    changed = ledger.add_extracted(hosts, source="sandbox:test")
    assert {(a["asset"], a["type"], a["status"]) for a in changed} == {
        ("api.example.com", "subdomain", "discovered"),
        ("example.com", "host", "discovered"),
    }
    assert ledger.percent == 0.0 and ledger.complete is False

    # Agent coverage declarations are non-authoritative: gap is sticky, covered never regresses.
    ledger.merge([{"asset": "example.com", "type": "host", "status": "gap"}], source="agent:a")
    assert ledger.assets["example.com"]["status"] == "gap"
    changed = ledger.merge([{"asset": "example.com", "type": "host", "status": "covered"}],
                           source="agent:b")
    assert changed == [] and ledger.assets["example.com"]["status"] == "gap"
    ledger.merge([{"asset": "api.example.com", "type": "subdomain", "status": "covered"}],
                 source="agent:a")
    ledger.merge([{"asset": "api.example.com", "type": "subdomain", "status": "discovered"}],
                 source="agent:b")
    assert ledger.assets["api.example.com"]["status"] == "covered"

    # The authoritative evaluator can add assets and clear gaps.
    ledger.merge([
        {"asset": "example.com", "type": "host", "status": "covered", "checks": "HTTP probe"},
        {"asset": "www.example.com", "type": "subdomain", "status": "covered"},
    ], source="coverage-evaluator", authoritative=True)
    assert ledger.assets["example.com"]["status"] == "covered"
    assert ledger.assets["example.com"]["source"] == "coverage-evaluator"
    assert ledger.percent == 100.0 and ledger.complete is True
    gaps = ledger.reconcile_gaps([])
    assert gaps == []

    wild = CoverageLedger("example.com", target_spec="*.example.com", target_kind="wildcard")
    assert wild.scope_root == "example.com"
    assert wild.assets["*.example.com"]["type"] == "scope"
    assert wild.in_scope("api.example.com") and not wild.in_scope("evil.test")

    cidr = CoverageLedger("10.0.0.0/24", target_spec="10.0.0.0/24", target_kind="cidr")
    assert cidr.scope_root == "10.0.0.0/24"
    assert cidr.in_scope("10.0.0.5") and not cidr.in_scope("10.0.1.5")
    extracted = cidr.add_extracted(["10.0.0.5"], source="sandbox:t")
    assert [(a["asset"], a["type"]) for a in extracted] == [("10.0.0.5", "host")]

    rng = CoverageLedger("192.168.1.10-192.168.1.50",
                         target_spec="192.168.1.10-192.168.1.50", target_kind="ip_range")
    assert rng.scope_root == "192.168.1.10-192.168.1.50"
    assert rng.in_scope("192.168.1.20") and not rng.in_scope("192.168.1.99")


def test_parallel_agents_run_concurrently_bounded_by_setting(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "parallel_probe"
    client, app, _ = make_app(config_overrides={"engine": {"maxParallelAgents": 2}})
    add_target(client, lab_server)
    run = run_and_wait(client, timeout=60.0)
    run_id = run["id"]
    assert run["status"] == "completed", run

    agents = {a["name"]: a for a in run["agents"]}
    assert sorted(agents) == ["orchestrator", "par-1", "par-2", "par-3", "par-4"]
    assert all(a["status"] == "completed" for a in agents.values())
    assert run["summary"]["agentCount"] == 5 and run["summary"]["spawnedAgentCount"] == 4
    assert run["summary"]["coverageComplete"] is True
    assert run["summary"]["coverage"]["evaluations"] == 1

    # Four sibling agents were requested; the configured cap allowed exactly two to run at once.
    assert fake_llm.httpd.max_active_agents == 2
    assert fake_llm.httpd.active_agents == 0
    assert fake_llm.coverage_call_count == 1

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    spawns = [a for a in trace["actions"] if a["tool"] == "agent.spawn"]
    assert len(spawns) == 4
    assert {s["arguments"]["parentName"] for s in spawns} == {"orchestrator"}
    assert all(s["ok"] for s in spawns)
    step_actions = [a for a in trace["actions"] if a["tool"] == "agent.step"]
    root_steps = [a for a in step_actions if a["arguments"]["agentName"] == "orchestrator"]
    assert len(root_steps) == 2 and root_steps[0]["arguments"]["spawn"] and root_steps[0]["result"]["done"] is False
    assert root_steps[1]["result"]["done"] is True
    for i in range(1, 5):
        child_steps = [a for a in step_actions if a["arguments"]["agentName"] == f"par-{i}"]
        assert [a["arguments"]["step"] for a in child_steps] == [1, 2]
        assert [a["result"]["done"] for a in child_steps] == [False, True]
    # Root's second turn received every child result in spawn order.
    root_users = [call_user(c) for c in fake_llm.calls
                  if c["kind"] == "agent" and call_user(c)["agent"]["isRoot"]]
    assert [u["agentStep"] for u in root_users] == [1, 2]
    assert [r["name"] for r in root_users[1]["childAgentResults"]] == [
        "par-1", "par-2", "par-3", "par-4",
    ]
    assert "maxParallelAgents" not in root_users[0]
    assert "spawnSlotsRemaining" not in root_users[0]

    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["status"] == "completed"
    assert report["meta"]["coverageComplete"] is True
    md_text = report["markdown"]
    assert "2 agent(s) executing concurrently per target" in md_text


def test_spawned_children_start_immediately_while_parent_runs_tools(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "eager_spawn"
    client, app, _ = make_app(config_overrides={"engine": {"maxParallelAgents": 3}})
    add_target(client, lab_server)
    run = run_and_wait(client, timeout=60.0)
    run_id = run["id"]
    assert run["status"] == "completed", run
    agents = {a["name"]: a for a in run["agents"]}
    assert sorted(agents) == ["eager-1", "eager-2", "orchestrator"]
    assert all(a["status"] == "completed" for a in agents.values())
    assert run["summary"]["mcpCalls"] == 1 and run["summary"]["sandboxCommands"] == 1
    assert run["summary"]["coverageComplete"] is True

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    actions = trace["actions"]
    parent_exec_idx = next(i for i, a in enumerate(actions)
                          if a["tool"] == "sandbox.exec"
                          and a["arguments"]["agentName"] == "orchestrator")
    parent_exec = actions[parent_exec_idx]
    assert parent_exec["ok"] is True
    assert parent_exec["result"]["stdout"].strip() == "parent-probe-done"
    assert parent_exec["result"]["durationMs"] >= 3500
    for worker in ("eager-1", "eager-2"):
        worker_step_idx = next(i for i, a in enumerate(actions)
                               if a["tool"] == "agent.step"
                               and a["arguments"]["agentName"] == worker)
        # Children started and finished before the parent's own long sandbox command returned.
        assert worker_step_idx < parent_exec_idx


def test_sandbox_timeout_values_are_clamped():
    from app.engine import MAX_SANDBOX_SECONDS, _validate_sandbox_commands
    out = _validate_sandbox_commands([
        {"command": "echo ok", "timeoutSeconds": 999},
        {"command": "echo ok", "timeoutSeconds": 0},
        {"command": "echo ok", "timeoutSeconds": "not-a-number"},
    ])
    assert [c["timeoutSeconds"] for c in out] == [MAX_SANDBOX_SECONDS, 1, 60]


def test_local_sandbox_backend_runs_on_host(lab_server, make_app, fake_llm):
    client, app, _ = make_app(config_overrides={"engine": {
        "sandboxBackend": "local", "maxParallelAgents": 1,
    }})
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", run
    assert run["requests"] == 5 and run["findings"] == len(EXPECTED_FPS)
    assert run["summary"]["sandboxBackend"] == "local"
    assert run["summary"]["coverageComplete"] is True
    reqs = [(r["method"], r["path"]) for r in lab_server.requests]
    assert reqs == [("GET", "/"), ("GET", "/robots.txt"), ("GET", "/.well-known/security.txt"),
                    ("POST", "/login"), ("GET", "/admin")]
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    sandbox_actions = [a for a in trace["actions"] if a["tool"] == "sandbox.exec"]
    assert sandbox_actions and all(a["ok"] for a in sandbox_actions)
    assert all(a["arguments"]["sandboxBackend"] == "local" for a in sandbox_actions)
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["sandboxBackend"] == "local"
    assert "**Sandbox commands (local)**" in report["markdown"]


def test_instabox_sandbox_backend_uses_ibx_script(lab_server, make_app, fake_llm, tmp_path, monkeypatch):
    log = tmp_path / "fake-ibx.log"
    script = tmp_path / "fake-ibx.sh"
    script.write_text("""#!/usr/bin/env bash
set -u
printf '%s|%s|%s\\n' "$1" "$2" "$4" >> "$FAKE_IBX_LOG"
cmd="$3"
out=$(mktemp); err=$(mktemp)
bash -lc "$cmd" >"$out" 2>"$err"
rc=$?
python3 - "$out" "$err" "$rc" <<'PY'
import json, sys
out = open(sys.argv[1], encoding="utf-8", errors="replace").read()
err = open(sys.argv[2], encoding="utf-8", errors="replace").read()
print(json.dumps({"stdout": out, "stderr": err, "exitCode": int(sys.argv[3]),
                  "timedOut": False, "truncated": False}))
PY
rm -f "$out" "$err"
""", encoding="utf-8")
    monkeypatch.setenv("REDTEAM_IBX_SH", str(script))
    monkeypatch.setenv("FAKE_IBX_LOG", str(log))
    client, app, _ = make_app(config_overrides={"engine": {
        "sandboxBackend": "instabox", "instaboxMachine": "acct:machine", "maxParallelAgents": 1,
    }})
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", run
    assert run["requests"] == 5 and run["findings"] == len(EXPECTED_FPS)
    assert run["summary"]["sandboxBackend"] == "instabox"
    assert run["summary"]["coverageComplete"] is True
    calls = log.read_text(encoding="utf-8").splitlines()
    assert calls and all(line.startswith("acct|machine|") for line in calls)
    assert all(int(line.split("|")[2]) >= 1 for line in calls)
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    sandbox_actions = [a for a in trace["actions"] if a["tool"] == "sandbox.exec"]
    assert sandbox_actions and all(a["ok"] for a in sandbox_actions)
    assert all(a["arguments"]["sandboxBackend"] == "instabox" for a in sandbox_actions)
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["sandboxBackend"] == "instabox"
    assert "**Sandbox commands (instabox)**" in report["markdown"]


def test_agents_can_message_between_turns_through_main(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "message_probe"
    client, app, _ = make_app(config_overrides={"engine": {"maxParallelAgents": 1}})
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", run
    agents = {a["name"]: a for a in run["agents"]}
    assert sorted(agents) == ["orchestrator", "talker-1", "talker-2"]
    assert all(a["status"] == "completed" for a in agents.values())

    users = [call_user(c) for c in fake_llm.calls if c["kind"] == "agent"]
    root_users = [u for u in users if u["agent"]["isRoot"]]
    talker1 = next(u for u in users if u["agent"]["name"] == "talker-1")
    talker2 = next(u for u in users if u["agent"]["name"] == "talker-2")
    assert [m["message"] for m in talker1["inboxMessages"]] == ["Coordinate with talker-2 via main."]
    assert [m["message"] for m in talker2["inboxMessages"]] == ["Talker-1 findings: target ready."]
    assert talker2["inboxMessages"][0]["fromName"] == "talker-1"
    assert talker2["inboxMessages"][0]["viaMain"] is True
    root_inbox = root_users[-1]["inboxMessages"]
    assert any(m["fromName"] == "talker-1" and m["viaMain"] for m in root_inbox)
    assert any("Talker-2 received" in m["message"] for m in root_inbox)

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    messages = [a for a in trace["actions"] if a["tool"] == "agent.message"]
    assert len(messages) == 3
    assert [(m["arguments"]["fromAgentName"], m["arguments"]["to"]) for m in messages] == [
        ("orchestrator", "talker-1"),
        ("talker-1", "talker-2"),
        ("talker-2", "main"),
    ]
    assert messages[1]["arguments"]["viaMain"] is True
    assert messages[1]["result"]["deliveredTo"] == ["talker-2"]
    events = run_events(client, run_id)
    assert len([e for e in events if e["type"] == "agent.message"]) == 3


def test_mitm_studio_mcp_tool_can_be_called_by_agents(lab_server, make_app, fake_llm, tmp_path):
    fake_server = tmp_path / "fake_mitm_mcp.py"
    fake_server.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if not line:\n"
        "        continue\n"
        "    try:\n"
        "        req = json.loads(line)\n"
        "    except Exception:\n"
        "        continue\n"
        "    mid = req.get('id')\n"
        "    method = req.get('method')\n"
        "    res = {}\n"
        "    if method == 'initialize':\n"
        "        res = {'protocolVersion': '2025-03-26', 'capabilities': {},\n"
        "               'serverInfo': {'name': 'fake-mitm-studio', 'version': '0.1'}, 'instructions': ''}\n"
        "    elif method == 'tools/list':\n"
        "        res = {'tools': [{'name': 'mitm_studio', 'description': 'Drive MITM Studio',\n"
        "                          'inputSchema': {'type': 'object', 'properties': {'action': {'type': 'string'},\n"
        "                                          'payload': {'type': 'object'}}}}]}\n"
        "    elif method == 'tools/call':\n"
        "        params = req.get('params') or {}\n"
        "        args = params.get('arguments') or {}\n"
        "        if params.get('name') == 'mitm_studio':\n"
        "            res = {'content': [{'type': 'text', 'text': json.dumps({'ok': True, 'action': args.get('action'),\n"
        "                                                                     'payload': args.get('payload')})}],\n"
        "                   'isError': False}\n"
        "        else:\n"
        "            res = {'content': [{'type': 'text', 'text': json.dumps({'error': 'unknown tool'})}], 'isError': True}\n"
        "    if mid is not None:\n"
        "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': mid, 'result': res}) + '\\n')\n"
        "        sys.stdout.flush()\n",
        encoding="utf-8",
    )
    fake_llm.httpd.agent_mode = "mitm_probe"
    client, app, _ = make_app(config_overrides={"engine": {
        "maxParallelAgents": 1,
        "mitmStudioMcpCommand": f"{sys.executable} {fake_server}",
        "mitmStudioUrl": "http://127.0.0.1:8082",
    }})
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", run
    assert run["summary"]["agentCount"] == 2

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    mcp_actions = [a for a in trace["actions"] if a["tool"] == "mcp.call"]
    mitm = [a for a in mcp_actions if a["arguments"]["tool"] == "mitm_studio"]
    assert len(mitm) == 1
    assert mitm[0]["arguments"]["server"] == "mitm-studio"
    assert mitm[0]["arguments"]["arguments"] == {
        "action": "send", "payload": {"method": "GET", "url": "http://example.test/"},
    }
    assert mitm[0]["ok"] is True
    assert mitm[0]["result"]["result"] == {
        "ok": True, "action": "send", "payload": {"method": "GET", "url": "http://example.test/"},
    }
    tool_enforcer = [a for a in mcp_actions if a["arguments"]["server"] == "cybersecurity-tool-enforcer"]
    assert len(tool_enforcer) == 2 and all(a["ok"] for a in tool_enforcer)
    # Agents receive the extra MCP server in their prompt context.
    root_users = [call_user(c) for c in fake_llm.calls
                  if c["kind"] == "agent" and call_user(c)["agent"]["isRoot"]]
    extra = root_users[0]["toolEnforcer"]["extraMcpServers"]
    assert extra and extra[0]["name"] == "mitm-studio"
    assert extra[0]["tools"][0]["name"] == "mitm_studio"


def _write_fake_extra_mcp(tmp_path):
    path = tmp_path / "fake_extra_mcp.py"
    path.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if not line:\n"
        "        continue\n"
        "    try:\n"
        "        req = json.loads(line)\n"
        "    except Exception:\n"
        "        continue\n"
        "    mid = req.get('id')\n"
        "    method = req.get('method')\n"
        "    res = {}\n"
        "    err = None\n"
        "    if method == 'initialize':\n"
        "        res = {'protocolVersion': '2025-03-26', 'capabilities': {},\n"
        "               'serverInfo': {'name': 'fake-extra', 'version': '0.1'}, 'instructions': ''}\n"
        "    elif method == 'tools/list':\n"
        "        res = {'tools': [\n"
        "            {'name': 'mitm_studio', 'description': 'Drive MITM Studio',\n"
        "             'inputSchema': {'type': 'object', 'properties': {'action': {'type': 'string'},\n"
        "                             'payload': {'type': 'object'}}}},\n"
        "            {'name': 'browser_evaluate', 'description': 'Evaluate JavaScript in the page',\n"
        "             'inputSchema': {'type': 'object', 'properties': {'function': {'type': 'string'}},\n"
        "                             'required': ['function']}},\n"
        "        ]}\n"
        "    elif method == 'tools/call':\n"
        "        params = req.get('params') or {}\n"
        "        args = params.get('arguments') or {}\n"
        "        if params.get('name') == 'browser_evaluate' and args.get('function') == '() => fail':\n"
        "            err = {'code': -32000, 'message': 'simulated tool failure'}\n"
        "        else:\n"
        "            res = {'content': [{'type': 'text', 'text': json.dumps({'ok': True, 'tool': params.get('name'),\n"
        "                                                                     'arguments': args})}],\n"
        "                   'isError': False}\n"
        "    if mid is not None:\n"
        "        msg = {'jsonrpc': '2.0', 'id': mid}\n"
        "        if err is not None:\n"
        "            msg['error'] = err\n"
        "        else:\n"
        "            msg['result'] = res\n"
        "        sys.stdout.write(json.dumps(msg) + '\\n')\n"
        "        sys.stdout.flush()\n",
        encoding="utf-8",
    )
    return path


def _write_fake_named_mcp(tmp_path):
    path = tmp_path / "fake_named_mcp.py"
    path.write_text(
        "import json, os, sys\n"
        "tool_name = sys.argv[1]\n"
        "schema = {'type': 'object', 'properties': {\n"
        "    'url': {'type': 'string'}, 'pageId': {'type': 'number'},\n"
        "    'action': {'type': 'string'}, 'payload': {'type': 'object'}}}\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if not line:\n"
        "        continue\n"
        "    try:\n"
        "        req = json.loads(line)\n"
        "    except Exception:\n"
        "        continue\n"
        "    mid = req.get('id')\n"
        "    method = req.get('method')\n"
        "    res = {}\n"
        "    if method == 'initialize':\n"
        "        res = {'protocolVersion': '2025-03-26', 'capabilities': {},\n"
        "               'serverInfo': {'name': 'fake-' + tool_name, 'version': '0.1'},\n"
        "               'instructions': 'fake ' + tool_name + ' server'}\n"
        "    elif method == 'tools/list':\n"
        "        res = {'tools': [{'name': tool_name, 'description': 'Fake ' + tool_name, 'inputSchema': schema}]}\n"
        "    elif method == 'tools/call':\n"
        "        params = req.get('params') or {}\n"
        "        args = params.get('arguments') or {}\n"
        "        if params.get('name') != tool_name:\n"
        "            res = {'content': [{'type': 'text', 'text': json.dumps({'error': 'wrong tool'})}], 'isError': True}\n"
        "        else:\n"
        "            payload = {'ok': True, 'serverTool': tool_name, 'arguments': args,\n"
        "                       'envFlag': os.environ.get('FAKE_EXTRA_ENV', ''),\n"
        "                       'mitmUrl': os.environ.get('MITM_STUDIO_URL', '')}\n"
        "            res = {'content': [{'type': 'text', 'text': json.dumps(payload)}], 'isError': False}\n"
        "    if mid is not None:\n"
        "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': mid, 'result': res}) + '\\n')\n"
        "        sys.stdout.flush()\n",
        encoding="utf-8",
    )
    return path


def test_sandbox_non_utf8_output_does_not_stop_run(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "binary_output_probe"
    client, app, _ = make_app(config_overrides={"engine": {
        "sandboxBackend": "local", "maxParallelAgents": 1,
    }})
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    sandbox = next(a for a in trace["actions"] if a["tool"] == "sandbox.exec")
    assert sandbox["ok"] is True and sandbox["result"]["exitCode"] == 0
    assert "ok" in sandbox["result"]["stdout"] and "\ufffd" in sandbox["result"]["stdout"]
    events = run_events(client, run_id)
    assert not any(e["type"] in ("llm.failed", "agent.failed", "run.failed", "sandbox.failed") for e in events)
    assert any(a["tool"] == "agent.step" and a["result"].get("done") is True for a in trace["actions"])


@pytest.mark.parametrize(
    ("mode", "correction_needle"),
    [("invalid_once", "not valid JSON"), ("truncated_once", "cut off at the output token limit")],
)
def test_agent_malformed_or_truncated_json_is_repaired(lab_server, make_app, fake_llm, mode, correction_needle):
    fake_llm.fail("agent", mode)
    client, app, _ = make_app(config_overrides={"engine": {"sandboxBackend": "local"}})
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))

    agent_calls = [c for c in fake_llm.calls if c["kind"] == "agent"]
    assert len(agent_calls) == 9  # 8 successful turns plus one repair retry
    repairs = []
    for call in agent_calls:
        messages = call["payload"].get("messages") or []
        system = next((str(m.get("content") or "") for m in messages
                       if isinstance(m, dict) and m.get("role") == "system"), "")
        if "CORRECTION:" in system:
            repairs.append((call, system))
    assert len(repairs) == 1
    repaired_call, repaired_system = repairs[0]
    assert correction_needle in repaired_system
    # The corrective instruction goes in the system message so the user JSON payload stays intact.
    assert call_user(repaired_call).get("agent")
    events = run_events(client, run_id)
    assert not any(e["type"] in ("llm.failed", "agent.failed", "run.failed") for e in events)
    # Both the rejected response and the successful repair response consumed tokens.
    usage = client.get("/api/llm/usage", params={"runId": run_id}).json()
    assert usage["totals"]["calls"] == 11
    assert usage["totals"]["totalTokens"] == 11 * 46
    assert usage["totals"]["costSource"] == "tokens_only"


def test_agent_persistent_invalid_json_fails_after_one_repair(lab_server, make_app, fake_llm):
    fake_llm.fail("agent", "invalid")
    client, app, _ = make_app(config_overrides={
        "llm": {"retryBackoffSeconds": 0.0},
        "engine": {"sandboxBackend": "local"},
    })
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "failed", run
    assert "invalid JSON" in run["error"]
    agent_calls = [c for c in fake_llm.calls if c["kind"] == "agent"]
    assert len(agent_calls) == 2
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    assert [a["tool"] for a in trace["actions"]] == ["llm.ready", "agent.step"]
    failed_step = trace["actions"][-1]
    assert failed_step["ok"] is False and "invalid JSON" in failed_step["error"]


def test_extra_mcp_raw_input_and_malformed_items_do_not_stop_run(lab_server, make_app, fake_llm, tmp_path):
    fake_server = _write_fake_extra_mcp(tmp_path)
    fake_llm.httpd.agent_mode = "extra_tool_probe"
    client, app, _ = make_app(config_overrides={"engine": {
        "maxParallelAgents": 1,
        "mitmStudioMcpCommand": f"{sys.executable} {fake_server}",
        "mitmStudioUrl": "http://127.0.0.1:8082",
    }})
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    assert run["findings"] == 1
    findings = client.get("/api/findings").json()["findings"]
    assert len(findings) == 1 and findings[0]["severity"] == "unknown"

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    browser_calls = [a for a in trace["actions"]
                     if a["tool"] == "mcp.call" and a["arguments"]["tool"] == "browser_evaluate"]
    assert len(browser_calls) == 2 and all(a["ok"] for a in browser_calls)
    assert browser_calls[0]["arguments"]["server"] == "mitm-studio"
    assert browser_calls[0]["arguments"]["arguments"] == {"function": "() => document.cookie"}
    assert browser_calls[1]["arguments"]["arguments"] == {}
    assert browser_calls[0]["result"]["result"]["arguments"] == {"function": "() => document.cookie"}
    # Unknown tool calls and malformed items are skipped with warnings, not executed or fatal.
    assert not any(a["arguments"].get("tool") == "unknown_tool_xyz" for a in trace["actions"]
                   if a["tool"] == "mcp.call")
    assert not any(a["tool"] == "sandbox.exec" for a in trace["actions"])
    step = next(a for a in trace["actions"] if a["tool"] == "agent.step" and a["arguments"]["agentName"] == "orchestrator")
    warnings = step["arguments"]["warnings"]
    joined = " ".join(warnings)
    assert "unknown tool" in joined and "sandbox command" in joined
    assert "check_installed" in joined and "skill call" in joined and "knowledge item" in joined
    events = run_events(client, run_id)
    assert any(e["type"] == "agent.warning" for e in events)
    assert not any(e["type"] in ("llm.failed", "run.failed") for e in events)
    kb = client.get("/api/graph/target/lab", params={"board": "knowledge"}).json()
    assert any(n["name"] == "api.lab.test" for n in kb["nodes"])


def test_multiple_extra_mcp_servers_are_routed_and_prompted(lab_server, make_app, fake_llm, tmp_path):
    fake_server = _write_fake_named_mcp(tmp_path)
    fake_llm.httpd.agent_mode = "multi_mcp_probe"
    client, app, _ = make_app(config_overrides={"engine": {
        "sandboxBackend": "local",
        "maxParallelAgents": 1,
        "extraMcpServers": {
            "mitm-studio": {
                "command": f"{sys.executable} {fake_server} mitm_studio",
                "env": {"MITM_STUDIO_URL": "http://127.0.0.1:8082"},
                "timeoutSeconds": 30,
            },
            "playwright": {
                "command": f"{sys.executable} {fake_server} browser_navigate",
                "env": {"FAKE_EXTRA_ENV": "playwright-env"},
                "timeoutSeconds": 45,
            },
            "chrome-devtools": {
                "command": f"{sys.executable} {fake_server} navigate_page",
            },
        },
    }})
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    assert run["summary"]["agentCount"] == 1

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    calls = {a["arguments"]["tool"]: a for a in trace["actions"]
             if a["tool"] == "mcp.call" and a["arguments"]["tool"] != "initialize"}
    assert set(calls) == {"check_installed", "browser_navigate", "navigate_page", "mitm_studio"}
    assert calls["check_installed"]["arguments"]["server"] == "cybersecurity-tool-enforcer"
    assert calls["browser_navigate"]["arguments"]["server"] == "playwright"
    assert calls["browser_navigate"]["arguments"]["arguments"] == {"url": "https://example.test/playwright"}
    assert calls["browser_navigate"]["result"]["result"] == {
        "ok": True, "serverTool": "browser_navigate",
        "arguments": {"url": "https://example.test/playwright"},
        "envFlag": "playwright-env", "mitmUrl": "",
    }
    assert calls["navigate_page"]["arguments"]["server"] == "chrome-devtools"
    assert calls["navigate_page"]["arguments"]["arguments"] == {
        "pageId": 1, "url": "https://example.test/devtools",
    }
    assert calls["navigate_page"]["result"]["result"]["envFlag"] == ""
    assert calls["mitm_studio"]["arguments"]["server"] == "mitm-studio"
    assert calls["mitm_studio"]["arguments"]["arguments"] == {"action": "status"}
    assert calls["mitm_studio"]["result"]["result"]["mitmUrl"] == "http://127.0.0.1:8082"
    assert all(call["ok"] for call in calls.values())

    root_users = [call_user(c) for c in fake_llm.calls
                  if c["kind"] == "agent" and call_user(c)["agent"]["isRoot"]]
    extra = root_users[0]["toolEnforcer"]["extraMcpServers"]
    assert [s["name"] for s in extra] == ["mitm-studio", "playwright", "chrome-devtools"]
    assert [s["tools"][0]["name"] for s in extra] == ["mitm_studio", "browser_navigate", "navigate_page"]
    assert all("inputSchema" not in s["tools"][0] for s in extra)
    assert any("url:string" in s["tools"][0]["parameters"] for s in extra)


def test_mcp_runtime_error_does_not_stop_run(lab_server, make_app, fake_llm, tmp_path):
    fake_server = _write_fake_extra_mcp(tmp_path)
    fake_llm.httpd.agent_mode = "mcp_runtime_error_probe"
    client, app, _ = make_app(config_overrides={"engine": {
        "maxParallelAgents": 1,
        "mitmStudioMcpCommand": f"{sys.executable} {fake_server}",
        "mitmStudioUrl": "http://127.0.0.1:8082",
    }})
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    failed_call = next(a for a in trace["actions"]
                       if a["tool"] == "mcp.call" and a["arguments"]["tool"] == "browser_evaluate")
    assert failed_call["ok"] is False and "simulated tool failure" in failed_call["error"]
    events = run_events(client, run_id)
    assert any(e["type"] == "mcp.failed" and "simulated tool failure" in e["message"] for e in events)
    assert not any(e["type"] in ("llm.failed", "agent.failed", "run.failed") for e in events)
    assert any(a["tool"] == "agent.step" and a["arguments"]["agentName"] == "orchestrator"
               and a["result"].get("done") is True for a in trace["actions"])


def test_agents_can_search_and_load_skills(lab_server, make_app, fake_llm, tmp_path, monkeypatch):
    skill_dir = tmp_path / "skills" / "demo-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: Demo SQL Skill\ndescription: SQL injection testing playbook\n---\n\n"
        "# Demo SQL\n\nUse payloads and compare responses carefully.\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("REDTEAM_SKILLS_DIR", str(tmp_path / "skills"))
    fake_llm.httpd.agent_mode = "skill_probe"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", run
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    skill_actions = [a for a in trace["actions"] if a["tool"] == "skill.call"]
    assert len(skill_actions) == 2
    search = skill_actions[0]
    assert search["arguments"]["action"] == "search"
    assert search["result"]["total"] == 1
    assert search["result"]["results"][0]["id"] == "demo-skill"
    loaded = skill_actions[1]
    assert loaded["arguments"]["action"] == "load"
    assert loaded["result"]["id"] == "demo-skill"
    assert "Use payloads and compare responses carefully." in loaded["result"]["content"]
    root_users = [call_user(c) for c in fake_llm.calls
                  if c["kind"] == "agent" and call_user(c)["agent"]["isRoot"]]
    assert root_users[0]["skills"]["count"] == 1
    events = run_events(client, run_id)
    assert len([e for e in events if e["type"] == "skill.call"]) == 2


def test_operator_task_can_be_injected_live_and_agent_executes_it(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "operator_task_probe"
    client, app, _ = make_app(config_overrides={"engine": {
        "sandboxBackend": "local", "maxParallelAgents": 1,
    }})
    add_target(client, lab_server)
    res = client.post("/api/runs", json={})
    assert res.status_code == 201, res.text
    run_id = res.json()["run"]["id"]

    deadline = time.monotonic() + 15
    started = None
    while time.monotonic() < deadline:
        events = run_events(client, run_id, type="sandbox.started")
        if events:
            started = events[0]
            break
        time.sleep(0.05)
    assert started is not None

    task_text = "Reverify the findings, calculate CVSS and record the report evidence."
    res = client.post(f"/api/runs/{run_id}/tasks", json={"task": task_text})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["task"]["task"] == task_text
    assert body["task"]["status"] == "delivered"
    assert body["task"]["agentName"] == "orchestrator"

    run = wait_for_status(client, run_id, timeout=40.0)
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    assert any(f["fingerprint"] == "llm:operator-task-result"
               for f in client.get("/api/findings").json()["findings"])
    tasks = client.get(f"/api/runs/{run_id}/tasks").json()["tasks"]
    assert len(tasks) == 1 and tasks[0]["status"] == "delivered"
    assert tasks[0]["agentName"] == "orchestrator"

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    task_actions = [a for a in trace["actions"] if a["tool"] == "operator.task"]
    assert len(task_actions) == 1 and task_actions[0]["ok"] is True
    assert task_actions[0]["arguments"]["task"] == task_text
    assert task_actions[0]["arguments"]["agentName"] == "orchestrator"
    events = run_events(client, run_id)
    assert any(e["type"] == "operator.task" and e["payload"].get("taskId") == tasks[0]["id"] for e in events)

    agent_calls = [c for c in fake_llm.calls if c["kind"] == "agent"]
    operator_turn = next(
        call_user(c) for c in agent_calls
        if call_user(c).get("operatorTasks")
    )
    assert operator_turn["operatorTasks"][0]["message"] == task_text
    assert operator_turn["operatorTasks"][0]["fromName"] == "Operator"
    system_msg = str(next(c["payload"]["messages"][0]["content"] for c in agent_calls
                          if call_user(c).get("operatorTasks")))
    assert "direct instruction from the operator" in system_msg

    # Empty task is rejected.
    bad = client.post(f"/api/runs/{run_id}/tasks", json={"task": "   "})
    assert bad.status_code == 400
    assert client.post("/api/runs/run-missing/tasks", json={"task": "x"}).status_code == 404


def test_operator_task_queued_on_failed_run_can_auto_resume_same_run(lab_server, make_app, fake_llm):
    fake_llm.fail("agent", "http_error")
    fake_llm.httpd.agent_mode = "operator_task_probe"
    client, app, _ = make_app(config_overrides={"engine": {
        "sandboxBackend": "local", "maxParallelAgents": 1,
    }})
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "failed" and len(run["agents"]) == 1
    fake_llm.httpd.fail.clear()

    task_text = "Continue from the failure and verify whether the target is now reachable."
    res = client.post(f"/api/runs/{run_id}/tasks", json={"task": task_text, "autoResume": True})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["resumed"] is True and body["task"]["task"] == task_text
    resumed = wait_for_status(client, run_id, timeout=40.0)
    assert resumed["status"] == "completed", (resumed.get("error"), resumed.get("summary"))
    assert resumed["id"] == run_id and resumed["attempt"] == 2
    tasks = client.get(f"/api/runs/{run_id}/tasks").json()["tasks"]
    assert len(tasks) == 1 and tasks[0]["status"] == "delivered"
    assert tasks[0]["agentId"] and tasks[0]["agentName"] == "orchestrator"
    assert any(f["fingerprint"] == "llm:operator-task-result"
               for f in client.get("/api/findings").json()["findings"])
    assert [a["attempt"] for a in resumed["agents"] if a["name"] == "orchestrator"] == [1, 2]
    events = run_events(client, run_id)
    assert any(e["type"] == "run.resumed" for e in events)
    assert any(e["type"] == "operator.task" for e in events)
    agent_users = [call_user(c) for c in fake_llm.calls if c["kind"] == "agent"]
    assert any(u.get("operatorTasks") and u["agent"].get("name") == "orchestrator"
               and u["operatorTasks"][0]["message"] == task_text for u in agent_users)

    # Completed run with no remaining work cannot accept tasks.
    done = client.post(f"/api/runs/{run_id}/tasks", json={"task": "Another task"})
    assert done.status_code == 400


def test_agent_missing_done_and_tool_arrays_is_tolerated(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "missing_done_probe"
    client, app, _ = make_app()
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    assert run["findings"] == 1
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    steps = [a for a in trace["actions"] if a["tool"] == "agent.step"]
    assert len(steps) == 2
    assert steps[0]["ok"] is True and steps[0]["result"]["done"] is False
    assert steps[1]["ok"] is True and steps[1]["result"]["done"] is True
    assert not any(e["type"] == "llm.failed" for e in run_events(client, run_id))


def test_agent_finalize_summary_without_done_completes(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "missing_done_finalize"
    client, app, _ = make_app(config_overrides={"engine": {"maxStepsPerAgent": 3}})
    add_target(client, lab_server)
    run = run_and_wait(client)
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    trace = client.get(f"/api/runs/{run['id']}/trace").json()
    finalize = next(a for a in trace["actions"]
                    if a["tool"] == "agent.step" and a["arguments"].get("finalize"))
    assert finalize["ok"] is True and finalize["result"]["done"] is True
    assert "Finalized without an explicit done field." in finalize["result"]["summary"]


def test_agent_finalize_uses_large_budget_and_compact_instructions(lab_server, make_app, fake_llm):
    from app.engine import MAX_AGENT_FINAL_TOKENS
    fake_llm.httpd.agent_mode = "missing_done_finalize"
    client, app, _ = make_app(config_overrides={"engine": {"maxStepsPerAgent": 3}})
    add_target(client, lab_server)
    run = run_and_wait(client)
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    finalize_calls = [c for c in fake_llm.calls
                      if c["kind"] == "agent" and call_user(c).get("finalStep")]
    assert len(finalize_calls) == 1
    payload = finalize_calls[0]["payload"]
    assert payload["max_tokens"] == MAX_AGENT_FINAL_TOKENS >= 16000
    system = next(m["content"] for m in payload["messages"] if m["role"] == "system")
    assert "existingFindings" in system and "must not be repeated" in system
    assert "at most about 600 characters" in system
    assert "schema 'agent_finalize'" in system


def test_agent_finalize_truncated_twice_falls_back_to_compact_schema(lab_server, make_app, fake_llm):
    from app.engine import MAX_AGENT_FINAL_COMPACT_TOKENS, MAX_AGENT_FINAL_TOKENS
    fake_llm.httpd.agent_mode = "missing_done_finalize"
    fake_llm.finalize_fail_mode = "truncated_twice"
    client, app, _ = make_app(config_overrides={
        "llm": {"retryBackoffSeconds": 0.0},
        "engine": {"maxStepsPerAgent": 3},
    })
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))

    finalize_calls = [c for c in fake_llm.calls
                      if c["kind"] == "agent" and call_user(c).get("finalStep")]
    assert len(finalize_calls) == 3  # full attempt + LLM repair retry (both truncated), then compact
    assert finalize_calls[0]["payload"]["max_tokens"] == MAX_AGENT_FINAL_TOKENS
    assert finalize_calls[1]["payload"]["max_tokens"] == MAX_AGENT_FINAL_TOKENS
    assert finalize_calls[2]["payload"]["max_tokens"] == MAX_AGENT_FINAL_COMPACT_TOKENS
    systems = [next(m["content"] for m in c["payload"]["messages"] if m["role"] == "system")
               for c in finalize_calls]
    assert "schema 'agent_finalize'" in systems[0]
    assert "cut off at the output token limit" in systems[1]
    assert "CORRECTION:" in systems[2] and "compact JSON object" in systems[2]
    assert "schema 'agent_finalize_compact'" in systems[2]
    assert "existingFindings" in systems[2]
    compact_schema_blob = systems[2].split("Return ONLY one JSON object for schema", 1)[1]
    for dropped in ('"coverage"', '"knowledge"', '"links"', '"messages"'):
        assert dropped not in compact_schema_blob

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    finalize_actions = [a for a in trace["actions"]
                        if a["tool"] == "agent.step" and a["arguments"].get("finalize")]
    assert [a["ok"] for a in finalize_actions] == [False, True]
    assert finalize_actions[0]["arguments"]["attempt"] == 1
    assert finalize_actions[0]["arguments"]["compactFallback"] is False
    assert finalize_actions[1]["arguments"]["compactFallback"] is True
    events = run_events(client, run_id)
    assert any(e["type"] == "agent.warning" and "compact finalize schema" in e["message"] for e in events)
    assert not any(e["type"] in ("llm.failed", "agent.failed", "run.failed") for e in events)


def test_agent_finalize_persistent_truncation_fails_truthfully(lab_server, make_app, fake_llm):
    fake_llm.httpd.agent_mode = "missing_done_finalize"
    fake_llm.finalize_fail_mode = "truncated"
    client, app, _ = make_app(config_overrides={
        "llm": {"retryBackoffSeconds": 0.0},
        "engine": {"maxStepsPerAgent": 3},
    })
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "failed", run
    assert "truncated at output limit" in run["error"]
    finalize_calls = [c for c in fake_llm.calls
                      if c["kind"] == "agent" and call_user(c).get("finalStep")]
    # 3 engine attempts (full + two compact fallbacks) x 2 LLM-client attempts each.
    assert len(finalize_calls) == 6
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    failed = [a for a in trace["actions"]
              if a["tool"] == "agent.step" and a["arguments"].get("finalize") and not a["ok"]]
    assert [a["arguments"]["attempt"] for a in failed] == [1, 2, 3]
    assert [a["arguments"]["compactFallback"] for a in failed] == [False, True, True]


def test_llm_client_raises_structured_truncation_error(fake_llm, tmp_path):
    from app.config import load_config
    from app.llm import LLMClient, LLMOutputError
    from conftest import write_config, write_key
    fake_llm.fail("test", "truncated")
    cfg = load_config(write_config(tmp_path, llm_url=fake_llm.url))
    write_key(tmp_path)
    client = LLMClient(cfg)
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
              "additionalProperties": False}
    with pytest.raises(LLMOutputError) as excinfo:
        client.chat_json(system="You are verifying a live LLM connection.", user="{}",
                         schema=schema, schema_name="connection_test", max_tokens=50)
    assert excinfo.value.truncated is True and excinfo.value.finish_reason == "length"
    assert "truncated at output limit" in str(excinfo.value)
    assert len(fake_llm.calls) == 2
    repair_system = fake_llm.calls[1]["payload"]["messages"][0]["content"]
    assert "cut off at the output token limit" in repair_system
    assert "much more compact" in repair_system


def test_agents_record_multi_board_knowledge_graphs_and_use_skills(lab_server, make_app, fake_llm,
                                                                    tmp_path, monkeypatch):
    skill_dir = tmp_path / "skills" / "demo-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: Demo Web API Skill\ndescription: Web API SQL injection testing playbook\n---\n\n"
        "# Demo Web API\n\nUse payloads and compare responses carefully.\n" + ("Detail line.\n" * 80),
        encoding="utf-8",
    )
    monkeypatch.setenv("REDTEAM_SKILLS_DIR", str(tmp_path / "skills"))
    fake_llm.httpd.agent_mode = "knowledge_probe"
    client, app, _ = make_app(config_overrides={"engine": {
        "sandboxBackend": "local", "maxParallelAgents": 1,
    }})
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    assert run["summary"]["skillCallCount"] == 2
    assert run["summary"]["knowledgeActionCount"] == 7
    assert "demo-skill" in run["summary"]["skillsLoaded"]
    assert run["summary"]["graphNodes"] >= 9 and run["summary"]["graphEdges"] >= 5

    trace = client.get(f"/api/runs/{run_id}/trace").json()
    tools = [a["tool"] for a in trace["actions"]]
    assert tools.count("skill.call") == 2
    assert tools.count("graph.knowledge") == 4
    assert tools.count("graph.link") == 3

    events = run_events(client, run_id)
    graph_events = [e for e in events if e["type"] == "graph.updated"]
    assert graph_events and any(len(e["payload"].get("boards") or []) >= 4 for e in graph_events)
    assert len([e for e in events if e["type"] == "graph.knowledge"]) == 4
    assert len([e for e in events if e["type"] == "graph.link"]) == 3

    gt = client.get("/api/graph/targets").json()
    entry = next(t for t in gt["targets"] if t["id"] == "lab")
    view_keys = [v["key"] for v in entry["views"]]
    assert view_keys[0] == "attack-surface"
    assert {"attack-surface", "findings", "knowledge", "cloud"} <= set(view_keys)
    assert entry["nodeCount"] >= 9 and entry["boardCount"] >= 4

    attack = client.get("/api/graph/target/lab").json()
    assert any(n["kind"] == "service" and n["name"] == "HTTP service" for n in attack["nodes"])
    assert any(e["relation"] == "has_service" for e in attack["edges"])
    assert attack["stats"]["nodes"] < entry["nodeCount"]  # multi-board stored total includes knowledge/cloud

    findings_board = client.get("/api/graph/target/lab", params={"board": "findings"}).json()
    assert findings_board["board"] == "findings"
    assert any(n["kind"] == "finding" for n in findings_board["nodes"])
    assert findings_board["stats"]["nodes"] > 0

    kb = client.get("/api/graph/target/lab", params={"board": "knowledge"}).json()
    kb_names = {n["name"] for n in kb["nodes"]}
    assert {"api.lab.test", "/api/v1"} <= kb_names
    assert any(n["kind"] == "agent" for n in kb["nodes"])
    assert any(n["kind"] == "finding" for n in kb["nodes"])
    assert any(e["relation"] == "serves" for e in kb["edges"])
    assert any(e["relation"] == "has_agent" for e in kb["edges"])
    assert any(e["relation"] == "reported" for e in kb["edges"])

    cloud = client.get("/api/graph/target/lab", params={"board": "cloud"}).json()
    assert any(n["kind"] == "bucket" and n["name"] == "lab-assets" for n in cloud["nodes"])
    assert any(e["relation"] == "owns" for e in cloud["edges"])

    root_users = [call_user(c) for c in fake_llm.calls
                  if c["kind"] == "agent" and call_user(c)["agent"]["isRoot"]]
    assert len(root_users) >= 2
    assert any(s["id"] == "demo-skill" for s in root_users[0]["skills"]["suggested"])
    assert "Proactively use action='search'" in root_users[0]["skills"]["usage"]
    second = root_users[1]
    assert "demo-skill" in [x["id"] for x in second["skills"]["loaded"]]
    # Observations traced into graph memory are visible back to agents with their notes and links.
    recent_nodes = second["knowledgeGraph"]["recentNodes"]
    assert any(n["name"] == "api.lab.test" and "Discovered API host" in n.get("note", "") for n in recent_nodes)
    assert any(e["relation"] == "serves" for e in second["knowledgeGraph"]["recentEdges"])
    assert any((k.get("note") or "") == "Discovered API host"
               for step in second["yourRecentSteps"] for k in (step.get("knowledge") or []))
    loaded_excerpt = next(
        s["outputExcerpt"] for step in second["yourRecentSteps"]
        for s in (step.get("skills") or []) if s.get("action") == "load"
    )
    assert "Use payloads and compare responses carefully." in loaded_excerpt
    assert "Detail line." in loaded_excerpt
    assert {b["key"] for b in second["knowledgeGraph"]["boards"]} >= {
        "attack-surface", "findings", "knowledge", "cloud"}


def test_later_runs_receive_cumulative_context_from_previous_runs(lab_server, make_app, fake_llm):
    client, app, _ = make_app(config_overrides={"engine": {"sandboxBackend": "local"}})
    add_target(client, lab_server)

    run1 = run_and_wait(client)
    run_id1 = run1["id"]
    assert run1["status"] == "completed", (run1.get("error"), run1.get("summary"))
    assert run1["targets"][0]["summary"]["priorRunCount"] == 0
    assert run1["targets"][0]["summary"]["runNumber"] == 1
    index_after_1 = len(fake_llm.calls)

    run2 = run_and_wait(client)
    run_id2 = run2["id"]
    assert run2["status"] == "completed", (run2.get("error"), run2.get("summary"))
    summary2 = run2["targets"][0]["summary"]
    assert summary2["priorRunCount"] == 1
    assert summary2["priorRunIds"] == [run_id1]
    assert summary2["runNumber"] == 2

    agent_calls_2 = [c for c in fake_llm.calls[index_after_1:] if c["kind"] == "agent"]
    assert agent_calls_2
    user2 = call_user(agent_calls_2[0])
    prev2 = user2["previousRuns"]
    assert prev2["priorRunCount"] == 1
    assert [r["runId"] for r in prev2["runs"]] == [run_id1]
    prior = prev2["runs"][0]
    assert prior["runNumber"] == 1 and prior["status"] == "completed"
    assert prior["agents"] and any(a["summary"] for a in prior["agents"])
    assert prior["findings"] and any(f["title"] for f in prior["findings"])
    exec_detail = prior["execution"]
    assert exec_detail["sandboxCommands"] and exec_detail["mcpCalls"]
    assert exec_detail["agentSteps"] and exec_detail["toolCounts"].get("sandbox.exec", 0) > 0
    assert prior.get("reportExecutiveSummary")
    # Coverage self-evaluation and report prompts also receive earlier-run context.
    cov_call_2 = next(c for c in fake_llm.calls[index_after_1:] if c["kind"] == "coverage")
    assert call_user(cov_call_2)["previousRuns"]["runs"][0]["runId"] == run_id1
    report_call_2 = next(c for c in fake_llm.calls[index_after_1:] if c["kind"] == "report")
    assert call_user(report_call_2)["previousRuns"]["lab"]["runs"][0]["runId"] == run_id1
    events2 = run_events(client, run_id2)
    loaded = next(e for e in events2 if e["type"] == "context.loaded")
    assert loaded["payload"]["priorRunIds"] == [run_id1]
    index_after_2 = len(fake_llm.calls)

    run3 = run_and_wait(client)
    assert run3["status"] == "completed", (run3.get("error"), run3.get("summary"))
    summary3 = run3["targets"][0]["summary"]
    assert summary3["priorRunCount"] == 2
    assert summary3["priorRunIds"] == [run_id1, run_id2]
    assert summary3["runNumber"] == 3
    agent_calls_3 = [c for c in fake_llm.calls[index_after_2:] if c["kind"] == "agent"]
    user3 = call_user(agent_calls_3[0])
    runs3 = user3["previousRuns"]["runs"]
    assert [r["runNumber"] for r in runs3] == [1, 2]
    assert [r["runId"] for r in runs3] == [run_id1, run_id2]
    assert user3["existingFindings"]


def test_ask_agent_answers_from_run_outputs_and_persists_history(lab_server, make_app, fake_llm):
    client, app, _ = make_app(config_overrides={"engine": {"sandboxBackend": "local"}})
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))

    res = client.post(f"/api/runs/{run_id}/ask", json={"question": "What are the key findings and progress?"})
    assert res.status_code == 200, res.text
    rec = res.json()["question"]
    assert rec["question"] == "What are the key findings and progress?"
    assert "completed" in rec["answer"] and rec["citations"] and rec["suggestedFollowUps"]
    assert rec["provider"] == "openai-compatible" and rec["model"] == "fake-llm"
    assert rec["ok"] is True and rec["durationMs"] >= 0

    ask_calls = [c for c in fake_llm.calls if c["kind"] == "ask"]
    assert len(ask_calls) == 1
    payload = call_user(ask_calls[0])
    assert payload["question"] == "What are the key findings and progress?"
    ctx = payload["runContext"]
    assert ctx["run"]["id"] == run_id and ctx["run"]["status"] == "completed"
    assert ctx["findings"] and ctx["agents"] and ctx["report"]
    assert ctx["sandboxCommands"] and ctx["mcpCalls"] and ctx["agentSteps"]
    assert ctx["progress"]["inProgress"] is False

    listed = client.get(f"/api/runs/{run_id}/questions").json()
    assert listed["count"] == 1 and listed["questions"][0]["id"] == rec["id"]

    agent_id = ctx["agents"][0]["id"]
    res2 = client.post(f"/api/runs/{run_id}/ask", json={
        "question": "What did the orchestrator do first?",
        "agentId": agent_id,
        "targetId": "lab",
    })
    assert res2.status_code == 200, res2.text
    ask_calls = [c for c in fake_llm.calls if c["kind"] == "ask"]
    payload2 = call_user(ask_calls[-1])
    assert payload2["focus"]["agentName"] == "orchestrator"
    assert payload2["conversationHistory"]
    assert payload2["conversationHistory"][0]["question"] == "What are the key findings and progress?"
    assert payload2["runContext"]["focusAgent"]["actionCount"] > 0
    assert payload2["runContext"]["focusAgent"]["actions"]
    listed2 = client.get(f"/api/runs/{run_id}/questions").json()
    assert listed2["count"] == 2

    deleted = client.delete("/api/config/targets/lab").json()
    assert deleted["purged"]["questions"] == 2
    assert client.get(f"/api/runs/{run_id}/questions").status_code == 404


def test_ask_agent_validation_and_llm_error(lab_server, make_app, fake_llm):
    client, app, _ = make_app(config_overrides={
        "llm": {"retryBackoffSeconds": 0.0},
        "engine": {"sandboxBackend": "local"},
    })
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert client.post("/api/runs/missing-run/ask", json={"question": "progress?"}).status_code == 404
    assert client.post(f"/api/runs/{run_id}/ask", json={"question": "   "}).status_code == 400
    assert client.post(f"/api/runs/{run_id}/ask", json={
        "question": "progress?", "targetId": "missing-target",
    }).status_code == 400
    assert client.post(f"/api/runs/{run_id}/ask", json={
        "question": "progress?", "agentId": "agt-missing",
    }).status_code == 400

    fake_llm.fail("ask", "http_error")
    res = client.post(f"/api/runs/{run_id}/ask", json={"question": "What is the progress?"})
    assert res.status_code == 502, res.text
    detail = res.json()["detail"]
    assert "HTTP 500" in detail and "[redacted]" in detail
    assert client.get(f"/api/runs/{run_id}/questions").json()["count"] == 0
    assert SECRET not in json.dumps(res.json())


def test_llm_usage_totals_and_estimated_cost_from_tokens(lab_server, make_app, fake_llm):
    client, app, _ = make_app(config_overrides={
        "llm": {"provider": "openai-compatible", "model": "deepseek-v4.1-flash"},
        "engine": {"sandboxBackend": "local"},
    })
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))

    usage = client.get("/api/llm/usage").json()
    totals = usage["totals"]
    assert totals["calls"] == 10
    assert totals["promptTokens"] == 120 and totals["completionTokens"] == 340
    assert totals["totalTokens"] == 460
    assert totals["costSource"] == "estimated"
    assert abs(totals["costUsd"] - 0.000222) < 1e-9
    assert abs(totals["estimatedCostUsd"] - 0.000222) < 1e-9
    assert usage["byModel"][0]["provider"] == "openai-compatible"
    assert usage["byModel"][0]["model"] == "deepseek-v4.1-flash"
    assert usage["byModel"][0]["calls"] == 10
    assert usage["vendor"]["supported"] is False and usage["vendor"]["ok"] is False
    assert fake_llm.httpd.get_calls == []

    run_usage = client.get("/api/llm/usage", params={"runId": run_id}).json()
    assert run_usage["totals"]["calls"] == 10
    assert abs(run_usage["totals"]["costUsd"] - 0.000222) < 1e-9
    detail = client.get(f"/api/runs/{run_id}").json()["run"]
    assert detail["llmUsage"]["calls"] == 10
    assert abs(detail["llmUsage"]["costUsd"] - 0.000222) < 1e-9
    agents_with_usage = [a for a in detail["agents"] if a.get("llmUsage")]
    assert agents_with_usage and sum(a["llmUsage"]["calls"] for a in detail["agents"]) == 9
    assert client.get("/api/llm/usage", params={"runId": "missing-run"}).status_code == 404


def test_opencode_go_exact_vendor_cost_and_quota_from_api(lab_server, make_app, fake_llm):
    fake_llm.httpd.usage_override = {
        "prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150,
        "prompt_tokens_details": {"cached_tokens": 20},
        "completion_tokens_details": {"reasoning_tokens": 5},
        "cost": 0,
        "opencode": {
            "billing_source": "go",
            "list_cost": 0.0001234,
            "allowance": 0.000074,
            "tokens": {
                "input": 100, "output": 50, "reasoning": 5,
                "cache_read": 20, "cache_write_5m": 0, "cache_write_1h": 0,
            },
        },
    }
    client, app, _ = make_app(config_overrides={
        "llm": {
            "provider": "opencode-go",
            "baseUrl": fake_llm.url + "/v1",
            "model": "deepseek-v4.1-flash",
            "retryBackoffSeconds": 0.0,
        },
        "engine": {"sandboxBackend": "local"},
    })
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))

    usage = client.get("/api/llm/usage").json()
    totals = usage["totals"]
    assert totals["calls"] == 10
    assert totals["promptTokens"] == 1000 and totals["completionTokens"] == 500
    assert totals["totalTokens"] == 1500
    assert totals["cachedTokens"] == 200 and totals["reasoningTokens"] == 50
    assert totals["costSource"] == "vendor_api"
    assert abs(totals["costUsd"] - 0.001234) < 1e-9
    assert abs(totals["vendorCostUsd"] - 0.001234) < 1e-9
    assert abs(totals["allowanceUsd"] - 0.00074) < 1e-9
    assert abs(totals["listCostUsd"] - 0.001234) < 1e-9
    assert totals["estimatedCostUsd"] == 0

    vendor = usage["vendor"]
    assert vendor["supported"] is True and vendor["ok"] is True
    assert vendor["source"] == "opencode_go_usage_api"
    assert vendor["windows"]["rolling"]["usedPercent"] == 16
    assert vendor["windows"]["rolling"]["remainingPercent"] == 84
    assert vendor["windows"]["weekly"]["remainingPercent"] == 82
    assert vendor["windows"]["monthly"]["remainingPercent"] == 7
    assert vendor["modelInfo"]["pricing"]["inputPerMillion"] == 0.15
    assert vendor["modelInfo"]["pricing"]["outputPerMillion"] == 0.6
    assert vendor["modelInfo"]["monthlyAllowanceUsd"]["go"] == 100
    assert any(p.endswith("/v1/usage") for p in fake_llm.httpd.get_calls)
    assert any(p.endswith("/v1/models") for p in fake_llm.httpd.get_calls)

    detail = client.get(f"/api/runs/{run_id}").json()["run"]
    assert detail["llmUsage"]["costSource"] == "vendor_api"
    assert abs(detail["llmUsage"]["costUsd"] - 0.001234) < 1e-9
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    assert report["meta"]["llm"]["cost"]["costSource"] == "vendor_api"
    assert abs(report["meta"]["llm"]["cost"]["costUsd"] - 0.0001234) < 1e-9


def test_opencode_go_client_sends_stable_session_header(fake_llm, tmp_path):
    from app.config import load_config
    from app.llm import LLMClient
    from conftest import write_config, write_key
    cfg_path = write_config(
        tmp_path, llm_url=fake_llm.url,
        llm={"provider": "opencode-go", "baseUrl": fake_llm.url + "/v1", "model": "deepseek-v4.1-flash"},
    )
    cfg = load_config(cfg_path)
    key_path = write_key(tmp_path, "oc_test_key_123456")
    # write_config resolves apiKeyFile inside tmp_path; load_config does too.
    assert key_path.exists()
    client = LLMClient(cfg)
    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"],
              "additionalProperties": False}
    client.chat_json(system="You are a live agent.", user="{}", schema=schema)
    client.chat_json(system="You are a live agent.", user="{}", schema=schema)
    sessions = [c["headers"].get("x-opencode-session") for c in fake_llm.calls]
    assert len(sessions) == 2 and sessions[0] and sessions[0] == sessions[1]
    assert all(c["headers"].get("user-agent") == "RedTeamHarness/0.1 (agentic-recon)" for c in fake_llm.calls)
    assert all(c["headers"].get("authorization") == "Bearer oc_test_key_123456" for c in fake_llm.calls)


def test_ollama_provider_run_uses_native_chat_api(lab_server, make_app, fake_llm):
    client, app, _ = make_app(
        secrets={},
        config_overrides={"llm": {"provider": "ollama", "baseUrl": fake_llm.url, "model": "fake-ollama"}},
    )
    add_target(client, lab_server)
    run = run_and_wait(client)
    run_id = run["id"]
    assert run["status"] == "completed", run
    assert run["requests"] == 5 and run["summary"]["mcpCalls"] == 3 and run["summary"]["sandboxCommands"] == 2
    assert run["summary"]["agentCount"] == 4
    assert {f["fingerprint"] for f in client.get("/api/findings").json()["findings"]} == EXPECTED_FPS
    calls = fake_llm.calls
    assert [c["kind"] for c in calls] == AGENT_CALL_KINDS
    assert all(c["path"] == "/api/chat" for c in calls)
    for call in calls:
        payload = call["payload"]
        assert payload["model"] == "fake-ollama"
        assert payload["stream"] is False and payload["think"] is False
        assert isinstance(payload["format"], dict)
    report = client.get(f"/api/runs/{run_id}/report").json()["report"]
    meta = report["meta"]
    assert report["source"] == "llm-engine"
    assert meta["status"] == "completed" and meta["narrativeGenerated"] is True
    assert meta["agentCount"] == 4 and meta["spawnedAgentCount"] == 3
    assert meta["mcpCalls"] == 3 and meta["sandboxCommands"] == 2
    assert meta["llm"]["provider"] == "ollama" and meta["llm"]["model"] == "fake-ollama"
    assert meta["llm"]["usage"]["totalTokens"] == 46
    assert run["summary"]["llm"] == {"provider": "ollama", "model": "fake-ollama"}
