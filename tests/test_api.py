"""API contract tests: health, status, target CRUD, LLM settings, secret hygiene."""
from __future__ import annotations

import json
import os
import stat
import time

import yaml

from conftest import target_payload, wait_for_status

SECRET = "sk-test-llm-key-123456"


def test_health_status_and_initial_state(make_app, fake_llm):
    client, app, _ = make_app()
    health = client.get("/healthz").json()
    assert health == {"status": "ok", "service": "RedTeam Harness", "version": "0.1.0",
                      "phase": 2, "phaseName": "Agentic Red Team"}
    assert client.get("/api").json()["phaseName"] == "Agentic Red Team"

    status = client.get("/api/status").json()
    assert status["service"]["name"] == "RedTeam Harness"
    assert status["service"]["phase"] == 2
    assert status["service"]["phaseName"] == "Agentic Red Team"
    assert status["stats"] == {"targets": 0, "runs": 0, "agents": 0, "findings": 0, "openFindings": 0,
                               "triaged": 0, "requests": 0, "events": 0, "nodes": 0, "edges": 0, "reports": 0}
    assert status["activeRun"] is None and status["latestRun"] is None
    cfg = status["config"]
    assert cfg["targets"] == []
    assert cfg["authorizationBasis"] == "Signed SoW (auto-applied)"
    assert "policy" not in cfg
    assert "requestBudgetPerTarget" not in json.dumps(status)
    assert "rateLimitRps" not in json.dumps(status)
    assert cfg["authorization"]["mode"] == "unrestricted"
    assert cfg["authorization"]["redTeamMode"] is False
    assert cfg["authorization"]["dataIntegrityRule"] is True
    assert cfg["authorization"]["hardcodedRule"] == "Never modify or delete data you do not own."
    assert cfg["llm"]["provider"] == "openai-compatible"
    assert cfg["llm"]["baseUrl"] == fake_llm.url + "/v1"
    assert cfg["llm"]["model"] == "fake-llm"
    assert cfg["llm"]["configured"] is True
    assert cfg["llm"]["keyRequired"] is True
    assert cfg["llm"]["keyPresent"] is True
    assert "apiKey" not in cfg["llm"]

    assert client.get("/api/targets").json() == {"targets": []}
    assert client.get("/api/findings").json() == {"findings": [], "count": 0}
    assert client.get("/api/runs").json()["runs"] == []
    assert client.get("/api/events").json() == {"events": [], "count": 0}
    assert client.get("/api/graph/targets").json()["stats"]["nodes"] == 0


def test_llm_key_never_leaks_from_config_or_status(make_app):
    secret = "sk-very-secret-do-not-echo-987654"
    client, app, cfg_path = make_app(secrets={"llm.key": secret})
    for path in ("/api/config", "/api/status", "/api/targets", "/"):
        res = client.get(path)
        assert res.status_code in (200, 404)
        assert secret not in res.text
    cfg = client.get("/api/config").json()
    assert cfg["llm"]["configured"] is True
    assert "apiKey" not in cfg["llm"]
    assert secret not in json.dumps(cfg)
    assert secret not in cfg_path.read_text(encoding="utf-8")


def test_target_crud_without_authorization_gate(make_app, tmp_path):
    client, app, cfg_path = make_app()
    lab_url = "http://127.0.0.1:8080/"

    # only structural validation applies; no authorization flag/reference is required
    res = client.post("/api/config/targets", json=target_payload("lab", lab_url))
    assert res.status_code == 201, res.text
    assert client.delete("/api/config/targets/lab").status_code == 200
    res = client.post("/api/config/targets", json=target_payload("lab", "ftp://127.0.0.1/"))
    assert res.status_code == 400
    payload = target_payload("lab", lab_url)
    payload["authorized"] = False  # legacy auth fields are no longer accepted
    assert client.post("/api/config/targets", json=payload).status_code == 400

    # valid create
    payload = target_payload("lab", "HTTP://127.0.0.1:8080#frag")
    res = client.post("/api/config/targets", json=payload)
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["created"] is True
    assert body["target"]["url"] == "http://127.0.0.1:8080/"
    assert body["target"]["authorizationBasis"] == "Signed SoW (auto-applied)"
    assert "authorized" not in body["target"] and "authorizationRef" not in body["target"]
    assert len(body["targets"]) == 1
    saved = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    assert saved["targets"][0]["id"] == "lab"
    assert saved["targets"][0] == {"id": "lab", "kind": "web", "url": "http://127.0.0.1:8080/",
                                   "description": "Local test lab", "tags": ["lab", "test"],
                                   "program": ""}
    assert "policy" not in saved

    # update in place (same id)
    updated = target_payload("lab", lab_url, description="Updated target")
    res = client.post("/api/config/targets", json=updated)
    assert res.status_code == 200
    assert res.json()["created"] is False
    assert len(res.json()["targets"]) == 1
    assert res.json()["target"]["description"] == "Updated target"

    # delete
    assert client.delete("/api/config/targets/lab").status_code == 200
    assert client.get("/api/targets").json()["targets"] == []
    assert yaml.safe_load(cfg_path.read_text(encoding="utf-8"))["targets"] == []
    assert client.delete("/api/config/targets/lab").status_code == 404


def test_target_test_endpoint_probes_once(lab_server, make_app):
    client, app, _ = make_app()
    assert client.post("/api/config/targets", json=target_payload("lab", lab_server.url + "/")).status_code == 201
    res = client.post("/api/config/targets/lab/test")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["ok"] is True
    assert body["statusCode"] == 200
    assert "blocked" not in body
    assert "127.0.0.1" in body["dns"]["addresses"]
    assert body["message"].startswith("Reachable — HTTP 200")
    assert lab_server.requested == ["/"]  # exactly one request, no robots/analysis
    assert client.post("/api/config/targets/missing/test").status_code == 404


def test_llm_settings_update_key_file_validation_and_clear(make_app, tmp_path):
    client, app, cfg_path = make_app()
    res = client.put("/api/config/llm", json={"model": "new-model", "timeoutSeconds": 45})
    assert res.status_code == 200, res.text
    assert res.json()["llm"]["model"] == "new-model"
    assert res.json()["llm"]["configured"] is True
    saved = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    assert saved["llm"]["model"] == "new-model"
    assert "policy" not in saved

    secret = "sk-new-write-only-777"
    res = client.put("/api/config/llm", json={"apiKey": secret})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["llm"]["configured"] is True
    assert secret not in res.text
    key_path = tmp_path / "secrets" / "llm.key"
    assert key_path.read_text(encoding="utf-8").strip() == secret
    assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600
    assert secret not in cfg_path.read_text(encoding="utf-8")

    # GET stays redacted
    assert secret not in client.get("/api/config").text
    assert secret not in client.get("/api/status").text

    # invalid field / provider rejected without changing config
    assert client.put("/api/config/llm", json={"provider": "mystery"}).status_code == 400
    assert client.put("/api/config/llm", json={"apiKey": "x" * 5, "bogus": True}).status_code == 400
    assert client.get("/api/config").json()["llm"]["provider"] == "openai-compatible"
    # apiKeyFile escaping the harness folder is rejected and writes nothing
    res = client.put("/api/config/llm", json={"apiKeyFile": "../escape.key", "apiKey": "sk-escape-123456"})
    assert res.status_code == 400
    assert not (tmp_path.parent / "escape.key").exists()
    assert client.get("/api/config").json()["llm"]["apiKeyFile"] == "secrets/llm.key"

    # clear removes the key file; a key-required provider is then not configured
    res = client.put("/api/config/llm", json={"clearApiKey": True})
    assert res.status_code == 200
    assert res.json()["llm"]["configured"] is False
    assert res.json()["llm"]["keyPresent"] is False
    assert not key_path.exists()

    # keyless Ollama is configured without any key
    res = client.put("/api/config/llm", json={
        "provider": "ollama", "baseUrl": "http://127.0.0.1:11434", "model": "local-model",
    })
    assert res.status_code == 200, res.text
    llm = res.json()["llm"]
    assert llm["provider"] == "ollama"
    assert llm["configured"] is True
    assert llm["keyRequired"] is False
    assert llm["keyPresent"] is False
    assert "apiKey" not in llm


def test_ollama_settings_are_keyless_by_default(make_app):
    client, app, _ = make_app(secrets={}, config_overrides={"llm": {
        "provider": "ollama", "baseUrl": "http://127.0.0.1:11434", "model": "local-model",
    }})
    llm = client.get("/api/config").json()["llm"]
    assert llm["provider"] == "ollama"
    assert llm["configured"] is True
    assert llm["keyRequired"] is False
    assert llm["keyPresent"] is False


def test_llm_connection_test_endpoint_success(make_app, fake_llm):
    client, app, _ = make_app()
    res = client.post("/api/config/llm/test")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["ok"] is True, body
    assert body["provider"] == "openai-compatible"
    assert body["model"] == "fake-llm"
    assert body["baseUrl"] == fake_llm.url + "/v1"
    assert isinstance(body["durationMs"], int) and body["durationMs"] >= 0
    assert body["message"] == "fake LLM connection ok"
    assert body["usage"]["totalTokens"] == 46
    assert body["error"] is None
    assert SECRET not in res.text
    calls = fake_llm.calls
    assert len(calls) == 1
    assert calls[0]["path"] == "/v1/chat/completions"
    assert calls[0]["kind"] == "test"
    assert calls[0]["headers"]["authorization"] == f"Bearer {SECRET}"
    # Regression: the Ollama-native `think` field must never leak into the
    # OpenAI-compatible payload — Zen Go rejects it ("think: cannot be
    # represented by openai-responses") for Responses-backed models such as
    # subq-savant-1.4-free. Auto reasoning omits reasoning_effort so the
    # provider/model applies its native default reasoning.
    assert "think" not in calls[0]["payload"]
    assert "reasoning_effort" not in calls[0]["payload"]


def test_llm_explicit_reasoning_effort_is_forwarded(make_app, fake_llm):
    client, app, _ = make_app(config_overrides={"llm": {"reasoningEffort": "high"}})
    res = client.post("/api/config/llm/test")
    assert res.status_code == 200 and res.json()["ok"] is True
    assert fake_llm.calls[-1]["payload"]["reasoning_effort"] == "high"


def test_llm_connection_test_endpoint_redacts_failure(make_app, fake_llm):
    client, app, _ = make_app(config_overrides={"llm": {"retryBackoffSeconds": 0.0}})
    fake_llm.fail("test", "http_error")
    res = client.post("/api/config/llm/test")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["ok"] is False
    assert body["provider"] == "openai-compatible" and body["model"] == "fake-llm"
    assert body["message"].startswith("LLM connection failed:")
    assert body["error"] and "HTTP 500" in body["error"]
    assert "upstream rejected credential" in body["error"]
    assert "[redacted]" in body["error"]
    assert SECRET not in res.text


def test_llm_connection_test_endpoint_missing_key(make_app, fake_llm):
    client, app, _ = make_app(secrets={})
    res = client.post("/api/config/llm/test")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["ok"] is False
    assert "LLM API key is not configured" in body["error"]
    assert fake_llm.calls == []


def test_llm_connection_test_endpoint_native_ollama(make_app, fake_llm):
    client, app, _ = make_app(secrets={}, config_overrides={"llm": {
        "provider": "ollama", "baseUrl": fake_llm.url, "model": "fake-ollama",
    }})
    res = client.post("/api/config/llm/test")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["ok"] is True, body
    assert body["provider"] == "ollama" and body["model"] == "fake-ollama"
    assert body["baseUrl"] == fake_llm.url
    assert body["usage"]["totalTokens"] == 46
    calls = fake_llm.calls
    assert len(calls) == 1
    assert calls[0]["path"] == "/api/chat"
    assert calls[0]["kind"] == "test"
    assert calls[0]["payload"]["model"] == "fake-ollama"
    assert calls[0]["payload"]["stream"] is False
    assert calls[0]["payload"]["think"] is False
    assert "format" in calls[0]["payload"]


def test_policy_endpoint_is_removed(make_app):
    client, app, cfg_path = make_app()
    assert "policy" not in client.get("/api/config").json()
    assert client.get("/api/config/policy").status_code == 404
    res = client.put("/api/config/policy", json={"requestBudgetPerTarget": 5, "rateLimitRps": 1.0})
    assert res.status_code in (404, 405)
    saved = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    assert "policy" not in saved
    assert "requestBudgetPerTarget" not in json.dumps(client.get("/api/status").json())


def test_runs_validation_errors(make_app):
    client, app, _ = make_app()
    res = client.post("/api/runs", json={})
    assert res.status_code == 400
    assert "No targets are configured" in res.json()["detail"]
    assert client.get("/api/runs/run-missing").status_code == 404
    assert client.post("/api/runs/run-missing/stop").status_code == 404
    assert client.get("/api/runs/run-missing/report").status_code == 404
    assert client.get("/api/findings/RT-NOPE").status_code == 404
    assert client.get("/api/graph/target/nope").status_code == 404
    assert client.get("/api/nope").status_code == 404


def test_run_text_input_adds_target_and_uses_full_text_as_goal(lab_server, make_app, fake_llm):
    client, app, _ = make_app(config_overrides={"engine": {
        "sandboxBackend": "local", "maxParallelAgents": 1,
    }})
    text = f"find issues on {lab_server.url}/ and do the testing"
    res = client.post("/api/runs", json={"text": text})
    assert res.status_code == 201, res.text
    body = res.json()
    run = body["run"]
    expected_url = lab_server.url + "/"
    assert run["goal"] == text
    assert run["targetIds"] == ["127.0.0.1"]
    assert body["parsedTargets"] == [expected_url]
    assert [t["url"] for t in body["addedTargets"]] == [expected_url]
    assert body["addedTargets"][0]["kind"] == "web"
    assert [t["url"] for t in client.get("/api/targets").json()["targets"]] == [expected_url]
    final = wait_for_status(client, run["id"], timeout=90.0)
    assert final["status"] == "completed", (final.get("error"), final.get("summary"))


def test_run_text_input_adds_multiple_targets_in_one_run(lab_server, make_server, make_app, fake_llm):
    second = make_server()
    client, app, _ = make_app(config_overrides={"engine": {
        "sandboxBackend": "local", "maxParallelAgents": 1,
    }})
    text = f"Scan {lab_server.url}/ and {second.url}/ for auth issues"
    res = client.post("/api/runs", json={"text": text})
    assert res.status_code == 201, res.text
    body = res.json()
    run = body["run"]
    assert run["goal"] == text
    assert set(body["parsedTargets"]) == {lab_server.url + "/", second.url + "/"}
    added = body["addedTargets"]
    assert len(added) == 2 and len({t["id"] for t in added}) == 2
    assert {t["url"] for t in added} == {lab_server.url + "/", second.url + "/"}
    assert set(run["targetIds"]) == {t["id"] for t in added}
    targets = client.get("/api/targets").json()["targets"]
    assert {t["url"] for t in targets} == {lab_server.url + "/", second.url + "/"}
    final = wait_for_status(client, run["id"], timeout=120.0)
    assert final["status"] == "completed", (final.get("error"), final.get("summary"))
    assert set(final["targetIds"]) == set(run["targetIds"])


def test_run_text_target_reuse_deduplication_and_program_guard(make_app, fake_llm):
    client, app, _ = make_app(config_overrides={"engine": {"sandboxBackend": "local"}})
    res = client.post("/api/config/targets", json={
        "id": "existing", "kind": "domain", "url": "google.com",
    })
    assert res.status_code == 201, res.text

    # Mentioning the same target in free text reuses it; only genuinely new targets are added.
    matched, added = app.state.settings.ensure_targets(
        ["google.com", "example.com", "google.com", "*.example.org"],
    )
    assert [t["id"] for t in matched] == ["existing", "example.com", "wildcard-example.org"]
    assert [t["id"] for t in added] == ["example.com", "wildcard-example.org"]
    matched_again, added_again = app.state.settings.ensure_targets(
        ["google.com", "example.com", "*.example.org"],
    )
    assert [t["id"] for t in matched_again] == ["existing", "example.com", "wildcard-example.org"]
    assert added_again == []
    assert len(client.get("/api/targets").json()["targets"]) == 3

    # Program runs cannot be combined with explicit target values parsed from text.
    res = client.post("/api/runs", json={
        "text": "find subdomains of every google.com and do the testing",
        "programId": "cannot-combine",
    })
    assert res.status_code == 400
    assert "programId" in res.json()["detail"]
    assert len(client.get("/api/targets").json()["targets"]) == 3


def test_config_hot_reload_picks_up_hand_edits(make_app, tmp_path):
    client, app, cfg_path = make_app()
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    data["llm"]["model"] = "reloaded-model"
    data["llm"]["timeoutSeconds"] = 33
    time.sleep(0.02)
    cfg_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    cfg = client.get("/api/config").json()
    assert cfg["llm"]["model"] == "reloaded-model"
    assert cfg["llm"]["timeoutSeconds"] == 33
    assert "policy" not in cfg
    status = json.loads(client.get("/api/status").text)
    assert status["config"]["llm"]["model"] == "reloaded-model"


def test_engine_settings_update_is_validated_and_applied(make_app):
    client, app, cfg_path = make_app()
    cfg = client.get("/api/config").json()
    assert cfg["engine"]["maxParallelAgents"] == 1  # deterministic integration-test default
    res = client.put("/api/config/engine", json={
        "unrestrictedAuthorization": False, "redTeamMode": True, "dataIntegrityRule": False,
        "maxParallelAgents": 3, "maxStepsPerAgent": 25,
        "sandboxBackend": "instabox", "instaboxAccount": "jrpro",
        "instaboxMachine": "tesla-box", "instaboxScript": "/opt/ibx.sh",
        "mitmStudioMcpCommand": "mitm-studio-mcp", "mitmStudioUrl": "http://127.0.0.1:8082",
        "extraMcpServers": {
            "playwright": {
                "command": "playwright-mcp --headless", "env": {"MCP_BROWSER_PERSIST": "0"},
                "timeoutSeconds": 180,
            },
        },
    })
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["engine"]["unrestrictedAuthorization"] is False
    assert body["engine"]["redTeamMode"] is True
    assert body["engine"]["dataIntegrityRule"] is False
    assert body["config"]["authorization"]["mode"] == "red-team"
    assert body["config"]["authorization"]["dataIntegrityRule"] is False
    assert body["config"]["authorization"]["hardcodedRule"] == ""
    assert body["config"]["hardcodedRule"] == ""
    assert body["config"]["dataIntegrityRule"] is False
    assert body["engine"]["maxParallelAgents"] == 3
    assert body["engine"]["maxStepsPerAgent"] == 25
    assert body["engine"]["maxAgentsPerTarget"] == 0
    assert body["engine"]["sandboxBackend"] == "instabox"
    assert body["engine"]["instaboxAccount"] == "jrpro"
    assert body["engine"]["instaboxMachine"] == "tesla-box"
    assert body["engine"]["instaboxScript"] == "/opt/ibx.sh"
    assert body["engine"]["mitmStudioMcpCommand"] == "mitm-studio-mcp"
    assert body["engine"]["mitmStudioUrl"] == "http://127.0.0.1:8082"
    assert body["engine"]["extraMcpServers"]["playwright"] == {
        "command": "playwright-mcp --headless", "env": {"MCP_BROWSER_PERSIST": "0"},
        "timeoutSeconds": 180.0,
    }
    assert body["config"]["engine"]["maxParallelAgents"] == 3
    saved = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    assert saved["engine"]["unrestrictedAuthorization"] is False
    assert saved["engine"]["redTeamMode"] is True
    assert saved["engine"]["dataIntegrityRule"] is False
    assert saved["engine"]["maxParallelAgents"] == 3
    assert saved["engine"]["maxStepsPerAgent"] == 25
    assert saved["engine"]["sandboxBackend"] == "instabox"
    assert saved["engine"]["extraMcpServers"]["playwright"]["command"] == "playwright-mcp --headless"
    assert client.get("/api/status").json()["config"]["engine"]["maxParallelAgents"] == 3
    res = client.put("/api/config/engine", json={"sandboxBackend": "local"})
    assert res.status_code == 200 and res.json()["engine"]["sandboxBackend"] == "local"
    for bad in ({"unrestrictedAuthorization": "false"}, {"unrestrictedAuthorization": 0},
                {"redTeamMode": "true"}, {"redTeamMode": 1},
                {"dataIntegrityRule": "false"}, {"dataIntegrityRule": 0},
                {"maxParallelAgents": 0}, {"maxParallelAgents": 257}, {"maxParallelAgents": "4"},
                {"maxParallelAgents": True}, {"bogus": 1}, {"requestBudget": 10},
                {"sandboxBackend": "shell"}, {"sandboxBackend": "instabox", "instaboxMachine": ""},
                {"sandboxBackend": "instabox", "instaboxMachine": "tesla-box", "instaboxAccount": ""},
                {"mitmStudioMcpCommand": 123}, {"mitmStudioUrl": False},
                {"extraMcpServers": []}, {"extraMcpServers": {"Bad Name": {"command": "x"}}},
                {"extraMcpServers": {"playwright": {"command": ""}}},
                {"extraMcpServers": {"playwright": {"command": "x", "env": {"BAD-NAME": "1"}}}},
                {"extraMcpServers": {"playwright": {"command": "x", "timeoutSeconds": False}}}):
        assert client.put("/api/config/engine", json=bad).status_code == 400
    assert client.get("/api/config").json()["engine"]["maxParallelAgents"] == 3
    assert client.get("/api/config").json()["engine"]["sandboxBackend"] == "local"


def test_mixed_target_kinds_bulk_add_and_auto_ids(make_app):
    client, app, cfg_path = make_app()
    res = client.post("/api/config/targets", json={
        "targets": [
            "https://app.example.test/",
            "api.example.test",
            "*.example.org",
            "10.0.0.0/24",
            "192.168.1.10-192.168.1.50",
            {"kind": "ip", "url": "127.0.0.1", "description": "loopback"},
        ],
        "description": "batch",
        "tags": ["external"],
    })
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["createdCount"] == 6 and body["updatedCount"] == 0
    by_kind = {t["kind"]: t for t in body["targets"]}
    assert set(by_kind) == {"web", "domain", "wildcard", "cidr", "ip_range", "ip"}
    assert by_kind["web"]["url"] == "https://app.example.test/"
    assert by_kind["web"]["description"] == "batch" and by_kind["web"]["tags"] == ["external"]
    assert by_kind["domain"]["url"] == "api.example.test"
    assert by_kind["wildcard"]["url"] == "*.example.org"
    assert by_kind["wildcard"]["host"] == "example.org"
    assert by_kind["cidr"]["url"] == "10.0.0.0/24"
    assert by_kind["ip_range"]["url"] == "192.168.1.10-192.168.1.50"
    assert by_kind["ip"]["id"] == "127.0.0.1" and by_kind["ip"]["description"] == "loopback"

    # Single target without an explicit id gets a generated id and inferred kind.
    res = client.post("/api/config/targets", json={"url": "*.example.net", "kind": "auto"})
    assert res.status_code == 201, res.text
    saved = res.json()["target"]
    assert saved["id"] == "wildcard-example.net" and saved["kind"] == "wildcard"

    # Non-web target test endpoint validates ranges/CIDRs/IPs without making HTTP requests.
    for tid, needle in ((by_kind["cidr"]["id"], "CIDR"), (by_kind["ip_range"]["id"], "range"),
                        (by_kind["ip"]["id"], "IP")):
        r = client.post(f"/api/config/targets/{tid}/test")
        assert r.status_code == 200 and r.json()["ok"] is True
        assert needle in r.json()["message"]

    # Invalid batch entries reject the whole batch atomically.
    before = len(client.get("/api/targets").json()["targets"])
    r = client.post("/api/config/targets", json={"targets": ["*.ok.example", "not a valid target"]})
    assert r.status_code == 400
    assert len(client.get("/api/targets").json()["targets"]) == before


def test_bulk_targets_extracts_targets_from_sentence_lines(make_app):
    client, app, _ = make_app()
    res = client.post("/api/config/targets", json={
        "targets": [
            "find subdomains of every google.com and do the testing",
            "check https://app.example.test/ and api.example.test, plus *.example.org",
        ],
        "description": "from text",
        "tags": ["text-batch"],
    })
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["createdCount"] == 4 and body["updatedCount"] == 0
    # targets includes the complete current config; inspect the batch-created subset by description.
    created = {t["url"]: t for t in body["targets"] if t.get("description") == "from text"}
    assert set(created) == {
        "google.com", "https://app.example.test/", "api.example.test", "*.example.org",
    }
    assert created["google.com"]["kind"] == "domain"
    assert created["https://app.example.test/"]["kind"] == "web"
    assert created["*.example.org"]["kind"] == "wildcard"
    assert all(t["tags"] == ["text-batch"] for t in created.values())
    # Lines with no recognizable target still fail atomically as before.
    before = len(client.get("/api/targets").json()["targets"])
    bad = client.post("/api/config/targets", json={"targets": ["not a target with no domain"]})
    assert bad.status_code == 400
    assert len(client.get("/api/targets").json()["targets"]) == before


def test_deleting_target_purges_all_target_data(lab_server, make_server, make_app, fake_llm):
    other = make_server()
    client, app, cfg_path = make_app(config_overrides={"engine": {
        "sandboxBackend": "local", "maxParallelAgents": 1,
    }})
    assert client.post("/api/config/targets", json=target_payload("lab-a", lab_server.url + "/")).status_code == 201
    assert client.post("/api/config/targets", json=target_payload("lab-b", other.url + "/")).status_code == 201

    res = client.post("/api/runs", json={"targetIds": ["lab-a", "lab-b"]})
    assert res.status_code == 201, res.text
    run_id = res.json()["run"]["id"]
    run = wait_for_status(client, run_id, timeout=60.0)
    assert run["status"] == "completed", (run.get("error"), run.get("summary"))
    assert set(run["targetIds"]) == {"lab-a", "lab-b"}

    before = client.get("/api/status").json()["stats"]
    assert before["targets"] == 2 and before["runs"] == 1 and before["agents"] > 0
    assert before["findings"] > 0 and before["requests"] > 0 and before["nodes"] > 0
    assert before["reports"] == 1

    # Removing one target from a multi-target run keeps the run but purges every row owned by that target.
    res = client.delete("/api/config/targets/lab-a")
    assert res.status_code == 200, res.text
    purged = res.json()["purged"]
    assert purged["runs"] == 0 and purged["findings"] > 0 and purged["agents"] > 0
    assert [t["id"] for t in client.get("/api/targets").json()["targets"]] == ["lab-b"]

    runs = client.get("/api/runs").json()["runs"]
    assert len(runs) == 1 and runs[0]["targetIds"] == ["lab-b"]
    detail = client.get(f"/api/runs/{run_id}").json()["run"]
    assert detail["targetIds"] == ["lab-b"]
    assert [rt["targetId"] for rt in detail["targets"]] == ["lab-b"]
    assert detail["agents"] and all(a["targetId"] == "lab-b" for a in detail["agents"])
    assert detail["report"]["available"] is False
    trace = client.get(f"/api/runs/{run_id}/trace").json()
    assert trace["actions"] and all(a["targetId"] == "lab-b" for a in trace["actions"])
    assert trace["findings"] and all(f["targetId"] == "lab-b" for f in trace["findings"])
    events = client.get("/api/events", params={"runId": run_id, "limit": 2000}).json()["events"]
    assert all(e["targetId"] != "lab-a" for e in events)
    assert all("lab-a" not in json.dumps(e) for e in events)
    findings = client.get("/api/findings", params={"limit": 5000}).json()["findings"]
    assert findings and all(f["targetId"] == "lab-b" for f in findings)
    assert client.get("/api/graph/target/lab-a").status_code == 404
    assert client.get("/api/graph/target/lab-b").json()["stats"]["nodes"] > 0
    mid = client.get("/api/status").json()["stats"]
    assert mid["targets"] == 1 and mid["runs"] == 1 and mid["reports"] == 0
    assert mid["findings"] == len(findings) and mid["requests"] < before["requests"]

    # Removing the last target deletes the run and leaves no historical data behind.
    res = client.delete("/api/config/targets/lab-b")
    assert res.status_code == 200, res.text
    assert res.json()["purged"]["runs"] == 1
    after = client.get("/api/status").json()
    assert after["stats"] == {"targets": 0, "runs": 0, "agents": 0, "findings": 0, "openFindings": 0,
                              "triaged": 0, "requests": 0, "events": 0, "nodes": 0, "edges": 0, "reports": 0}
    assert client.get("/api/runs").json()["runs"] == []
    assert client.get("/api/findings").json()["findings"] == []
    assert client.get("/api/events").json()["events"] == []
    assert client.get(f"/api/runs/{run_id}").status_code == 404


def test_startup_purges_data_for_targets_removed_from_config(lab_server, make_app, fake_llm):
    from fastapi.testclient import TestClient
    from app.api import create_app
    from app.config import load_config

    client, app, cfg_path = make_app(config_overrides={"engine": {
        "sandboxBackend": "local", "maxParallelAgents": 1,
    }})
    assert client.post("/api/config/targets", json=target_payload("lab", lab_server.url + "/")).status_code == 201
    res = client.post("/api/runs", json={})
    run = wait_for_status(client, res.json()["run"]["id"], timeout=60.0)
    assert run["status"] == "completed", run
    assert client.get("/api/status").json()["stats"]["runs"] == 1

    saved = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    saved["targets"] = []
    cfg_path.write_text(yaml.safe_dump(saved, sort_keys=False), encoding="utf-8")
    with TestClient(create_app(load_config(cfg_path))) as fresh:
        status = fresh.get("/api/status").json()
        assert status["stats"]["runs"] == 0 and status["stats"]["agents"] == 0
        assert status["stats"]["findings"] == 0 and status["stats"]["events"] == 0
        assert status["stats"]["nodes"] == 0 and status["stats"]["reports"] == 0
        assert fresh.get("/api/runs").json()["runs"] == []


def test_llm_transient_failure_is_retried(make_app, fake_llm):
    fake_llm.fail("test", "http_error_once")
    client, app, _ = make_app(config_overrides={"llm": {"retryBackoffSeconds": 0.0}})
    res = client.post("/api/config/llm/test")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["ok"] is True
    assert [c["kind"] for c in fake_llm.calls] == ["test", "test"]


def test_llm_rate_limit_honors_retry_after_header(make_app, fake_llm, monkeypatch):
    import app.llm as llm_module
    sleeps: list[float] = []
    monkeypatch.setattr(llm_module.time, "sleep", lambda seconds: sleeps.append(float(seconds)))
    fake_llm.fail("test", "rate_limit_once")
    fake_llm.httpd.retry_after_header = "5"
    client, app, _ = make_app(config_overrides={"llm": {"retryBackoffSeconds": 1.0}})
    res = client.post("/api/config/llm/test")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["ok"] is True
    assert [c["kind"] for c in fake_llm.calls] == ["test", "test"]
    # Exponential base delay would be 1s; the provider's Retry-After: 5 wins as a minimum.
    assert sleeps == [5.0]


def test_llm_rate_limit_retries_with_increasing_delay_then_gives_up(make_app, fake_llm, monkeypatch):
    import app.llm as llm_module
    sleeps: list[float] = []
    monkeypatch.setattr(llm_module.time, "sleep", lambda seconds: sleeps.append(float(seconds)))
    fake_llm.fail("test", "rate_limit")
    fake_llm.httpd.retry_after_header = None
    client, app, _ = make_app(config_overrides={"llm": {"retryBackoffSeconds": 2.0}})
    res = client.post("/api/config/llm/test")
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["ok"] is False
    assert "HTTP 429" in body["message"]
    # Default maxRetries=4 means 5 total attempts with doubling delays.
    assert [c["kind"] for c in fake_llm.calls] == ["test"] * 5
    assert sleeps == [2.0, 4.0, 8.0, 16.0]


def test_program_batch_add_programs_api_and_validation(make_app):
    client, app, _ = make_app()
    res = client.post("/api/config/targets", json={
        "program": "Acme Bounty!",
        "description": "Acme mixed program",
        "tags": ["program:acme"],
        "targets": [
            "https://www.acme.test/",
            "https://api.acme.test/v1",
            {"kind": "api", "url": "https://api.acme.test/v1/"},
            "*.acme.test",
            "acme.test",
            "203.0.113.10-203.0.113.20",
        ],
    })
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["createdCount"] == 6 and body["updatedCount"] == 0
    saved = body["targets"]
    assert all(t["program"] == "acme-bounty" for t in saved)
    assert {t["kind"] for t in saved} == {"web", "api", "wildcard", "domain", "ip_range"}

    programs = client.get("/api/programs").json()
    assert programs["count"] == 1
    prog = programs["programs"][0]
    assert prog["id"] == "acme-bounty" and prog["targetCount"] == 6
    assert prog["targetIds"] == [t["id"] for t in saved]
    assert prog["kinds"] == ["api", "domain", "ip_range", "web", "wildcard"]
    assert "program:acme" in prog["tags"]
    assert client.get("/api/config").json()["programs"] == programs["programs"]
    graph_targets = client.get("/api/graph/targets").json()
    assert graph_targets["programs"] == programs["programs"]

    # A standalone batch does not join the program unless explicitly assigned.
    res = client.post("/api/config/targets", json={"targets": ["https://standalone.test/"]})
    assert res.status_code == 201, res.text
    assert res.json()["targets"][-1]["program"] == ""
    assert client.get("/api/programs").json()["count"] == 1

    # Updating a target can move it to another program.
    moved = res.json()["targets"][-1]
    res = client.post("/api/config/targets", json={
        "id": moved["id"], "kind": "web", "url": "https://standalone.test/",
        "description": "moved", "tags": [], "program": "Other Program",
    })
    assert res.status_code == 200, res.text
    assert res.json()["target"]["program"] == "other-program"
    by_id = {p["id"]: p for p in client.get("/api/programs").json()["programs"]}
    assert set(by_id) == {"acme-bounty", "other-program"}
    assert by_id["other-program"]["targetIds"] == [moved["id"]]

    # Invalid program values reject clearly.
    res = client.post("/api/config/targets", json={
        "kind": "web", "url": "https://bad.test/", "program": "!!!",
    })
    assert res.status_code == 400
    res = client.post("/api/config/targets", json={"program": "!!!", "targets": ["https://x.test/"]})
    assert res.status_code == 400
    res = client.post("/api/runs", json={"programId": "missing-program"})
    assert res.status_code == 400 and "no configured targets" in res.json()["detail"].lower()
