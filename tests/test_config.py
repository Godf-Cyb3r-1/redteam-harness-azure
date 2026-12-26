"""Config validation, signed-SoW defaults, LLM defaults and secret redaction checks."""
from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.config import (
    AUTHORIZATION_BASIS,
    ConfigError,
    EngineConfig,
    LLMConfig,
    ReportingConfig,
    TargetConfig,
    extract_target_values,
    infer_target_kind,
    load_config,
    normalize_target_url,
    normalize_target_value,
    suggest_target_id,
)
from conftest import base_config_data, target_payload, write_config


def test_target_needs_no_authorization_fields(tmp_path: Path):
    cfg = load_config(write_config(tmp_path, targets=[target_payload("lab", "http://127.0.0.1:8080/")]))
    target = cfg.target("lab")
    assert target is not None
    public = target.public_dict()
    assert public["id"] == "lab" and public["url"] == "http://127.0.0.1:8080/"
    assert public["authorizationBasis"] == AUTHORIZATION_BASIS == "Signed SoW (auto-applied)"
    assert "authorized" not in public and "authorizationRef" not in public and "scope" not in public
    assert cfg.public_config()["authorizationBasis"] == AUTHORIZATION_BASIS


def test_target_rejects_legacy_authorization_and_override_fields(tmp_path: Path):
    for extra in (
        {"authorized": True},
        {"authorizationRef": "OLD-1"},
        {"scope": {"includePaths": ["/"]}},
        {"requestBudget": 10},
        {"rateLimitRps": 1.0},
        {"timeoutSeconds": 5.0},
    ):
        payload = target_payload("lab", "http://127.0.0.1:8080/")
        payload.update(extra)
        with pytest.raises(ConfigError):
            load_config(write_config(tmp_path, targets=[payload]))


def test_target_url_normalisation_and_rejections(tmp_path: Path):
    assert normalize_target_url("HTTP://Example.COM:80") == "http://example.com/"
    assert normalize_target_url("https://example.com:443/app?x=1#frag") == "https://example.com/app?x=1"
    assert normalize_target_url("http://127.0.0.1:8080") == "http://127.0.0.1:8080/"
    for bad in (
        "ftp://example.com/",
        "http://user:pass@example.com/",
        "http://example.com/a/../b",
        "http://example.com/a b",
        "javascript:alert(1)",
        "not-a-url",
        "",
        "http://example.com:99999/",
    ):
        with pytest.raises(ValueError):
            normalize_target_url(bad)


def test_target_host_origin_and_base_path(tmp_path: Path):
    payload = target_payload("lab", "http://127.0.0.1:8080/app/")
    cfg = load_config(write_config(tmp_path, targets=[payload]))
    target = cfg.target("lab")
    assert target is not None
    assert target.base_path == "/app/"
    assert target.origin == "http://127.0.0.1:8080"
    assert target.host == "127.0.0.1"


def test_mixed_target_kinds_normalization_and_properties():
    cases = [
        ("web", "https://App.Example.com/path/", "https://app.example.com/path/", "app.example.com"),
        ("api", "http://127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1", "127.0.0.1"),
        ("domain", "Example.COM.", "example.com", "example.com"),
        ("domain", "https://example.com/", "example.com", "example.com"),
        ("wildcard", "*.Example.COM", "*.example.com", "example.com"),
        ("wildcard", "https://*.example.com/", "*.example.com", "example.com"),
        ("ip", "192.168.1.10", "192.168.1.10", "192.168.1.10"),
        ("ip", "2001:db8::1", "2001:db8::1", "2001:db8::1"),
        ("cidr", "10.0.0.5/24", "10.0.0.0/24", "10.0.0.0/24"),
        ("cidr", "2001:db8::/48", "2001:db8::/48", "2001:db8::/48"),
        ("ip_range", "192.168.1.10-192.168.1.50", "192.168.1.10-192.168.1.50",
         "192.168.1.10-192.168.1.50"),
        ("ip_range", "192.168.1.10-50", "192.168.1.10-192.168.1.50", "192.168.1.10-192.168.1.50"),
    ]
    for kind, raw, normalized, host in cases:
        assert normalize_target_value(raw, kind) == normalized
        target = TargetConfig(id="t", kind=kind, url=raw)
        assert target.kind == kind and target.url == normalized and target.host == host
    # Auto-detection of kinds and generated IDs.
    assert infer_target_kind("https://app.example.com/") == "web"
    assert infer_target_kind("*.example.com") == "wildcard"
    assert infer_target_kind("example.com") == "domain"
    assert infer_target_kind("10.0.0.0/24") == "cidr"
    assert infer_target_kind("192.168.1.10-192.168.1.50") == "ip_range"
    assert infer_target_kind("2001:db8::1") == "ip"
    auto = TargetConfig(id="auto1", kind="auto", url="*.example.com")
    assert auto.kind == "wildcard" and auto.url == "*.example.com"
    assert suggest_target_id("https://App.Example.com/x") == "app.example.com-x"
    assert suggest_target_id("*.example.com") == "wildcard-example.com"
    assert suggest_target_id("10.0.0.0/24") == "10.0.0.0-24"
    assert infer_target_kind("http://127.0.0.1:8080/") == "web"
    assert normalize_target_value("*.example.com", "auto") == "*.example.com"
    # Invalid specs are rejected.
    for kind, raw in (
        ("web", "example.com"),
        ("domain", "*.example.com"),
        ("domain", "http://example.com:8080/"),
        ("wildcard", "*"),
        ("wildcard", "*.10.0.0.1"),
        ("ip", "999.1.1.1"),
        ("cidr", "10.0.0.1"),
        ("ip_range", "192.168.1.50-192.168.1.10"),
        ("ip_range", "10.0.0.1-2001:db8::1"),
        ("auto", "not a target"),
    ):
        with pytest.raises(ValueError):
            normalize_target_value(raw, kind)


def test_target_rejects_unknown_fields_and_bad_kind(tmp_path: Path):
    payload = target_payload("lab", "http://127.0.0.1:8080/", surprise="x")
    with pytest.raises(ConfigError):
        load_config(write_config(tmp_path, targets=[payload]))
    payload = target_payload("lab", "http://127.0.0.1:8080/", kind="shell")
    with pytest.raises(ConfigError):
        load_config(write_config(tmp_path, targets=[payload]))
    payload = target_payload("../bad", "http://127.0.0.1:8080/")
    with pytest.raises(ConfigError):
        load_config(write_config(tmp_path, targets=[payload]))


def test_extract_target_values_from_natural_language_and_lists():
    # Natural-language mission: domain target extracted from the instruction.
    assert extract_target_values(
        "find subdomains of every google.com and do the testing"
    ) == ["google.com"]
    assert extract_target_values(
        "Test example.com and acme.co.uk thoroughly"
    ) == ["example.com", "acme.co.uk"]
    assert extract_target_values(
        "check foo@example.com and version 1.2.3 and app.js and /openapi.json"
    ) == []

    # Multiple mixed targets in one text box, in input order and deduplicated.
    text = (
        "https://app.example.com/path?x=1\n"
        "api.example.com\n"
        "*.example.org\n"
        "10.0.0.0/24\n"
        "192.168.1.10-192.168.1.50\n"
        "127.0.0.1\n"
        "2001:db8::1\n"
        "duplicate https://app.example.com/path?x=1 and api.example.com"
    )
    assert extract_target_values(text) == [
        "https://app.example.com/path?x=1",
        "api.example.com",
        "*.example.org",
        "10.0.0.0/24",
        "192.168.1.10-192.168.1.50",
        "127.0.0.1",
        "2001:db8::1",
    ]

    # URLs/wildcards are not split into inner bare-domain duplicates; punctuation is trimmed.
    assert extract_target_values(
        "Check (https://app.example.com/a), *.example.org, and http://127.0.0.1:8080/."
    ) == [
        "https://app.example.com/a",
        "*.example.org",
        "http://127.0.0.1:8080/",
    ]
    assert extract_target_values("") == []
    assert extract_target_values("just some words with no targets") == []


def test_no_request_policy_section_is_accepted(tmp_path: Path):
    # The policy/limits feature was removed entirely; a config that still carries it is rejected.
    data = base_config_data()
    data["policy"] = {"requestBudgetPerTarget": 10, "rateLimitRps": 1.0}
    with pytest.raises(ConfigError):
        load_config(write_config(tmp_path, policy=data["policy"]))
    # and the public config exposes no policy keys
    cfg = load_config(write_config(tmp_path))
    public = cfg.public_config()
    assert "policy" not in public
    assert "requestBudgetPerTarget" not in public and "rateLimitRps" not in public


def test_sandbox_proxy_env_override(monkeypatch):
    from app.sandbox import _sandbox_proxy_env
    monkeypatch.delenv("REDTEAM_SANDBOX_PROXY", raising=False)
    monkeypatch.delenv("REDTEAM_SANDBOX_NO_PROXY", raising=False)
    assert _sandbox_proxy_env() == {}
    monkeypatch.setenv("REDTEAM_SANDBOX_PROXY", " http://127.0.0.1:8118 ")
    env = _sandbox_proxy_env()
    assert env["HTTP_PROXY"] == env["http_proxy"] == env["HTTPS_PROXY"] == env["ALL_PROXY"] == (
        "http://127.0.0.1:8118"
    )
    assert "127.0.0.1" in env["NO_PROXY"] and "169.254.169.254" in env["NO_PROXY"]
    assert env["no_proxy"] == env["NO_PROXY"]
    monkeypatch.setenv("REDTEAM_SANDBOX_NO_PROXY", "127.0.0.1,localhost")
    assert _sandbox_proxy_env()["NO_PROXY"] == "127.0.0.1,localhost"


def test_google_gemini_openai_compat_endpoint_detection():
    from app.llm import _is_google_gemini_base_url, _is_openrouter_base_url, _openai_reasoning_effort
    assert _is_google_gemini_base_url("https://generativelanguage.googleapis.com/v1beta/openai/")
    assert _is_google_gemini_base_url("https://generativelanguage.googleapis.com/v1beta/openai")
    assert not _is_google_gemini_base_url("https://opencode.ai/zen/go/v1")
    assert not _is_google_gemini_base_url("https://api.openai.com/v1")
    assert not _is_google_gemini_base_url("http://127.0.0.1:9000/v1")
    assert not _is_google_gemini_base_url("")
    assert _is_openrouter_base_url("https://openrouter.ai/api/v1")
    assert not _is_openrouter_base_url("https://opencode.ai/zen/go/v1")
    # Auto: Gemini uses low; other OpenAI-compatible providers omit reasoning_effort so
    # the provider/model applies its native default reasoning instead of "none".
    assert _openai_reasoning_effort("https://openrouter.ai/api/v1", "auto") is None
    assert _openai_reasoning_effort("https://openrouter.ai/api/v1") is None
    assert _openai_reasoning_effort("https://openrouter.ai/api/v1", "omit") is None
    assert _openai_reasoning_effort("https://openrouter.ai/api/v1", "low") == "low"
    assert _openai_reasoning_effort("https://openrouter.ai/api/v1", "none") == "none"
    assert _openai_reasoning_effort("https://generativelanguage.googleapis.com/v1beta/openai", "auto") == "low"
    assert _openai_reasoning_effort("https://opencode.ai/zen/go/v1", "auto") == "none"
    assert _openai_reasoning_effort("https://opencode.ai/zen/go/v1", "omit") is None
    assert _openai_reasoning_effort("https://opencode.ai/zen/go/v1", "high") == "high"
    assert _openai_reasoning_effort("http://127.0.0.1:9000/v1", "auto") is None


def test_engine_config_defaults_and_public_exposure(tmp_path: Path):
    engine = EngineConfig()
    assert engine.unrestrictedAuthorization is True
    assert engine.redTeamMode is False
    assert engine.dataIntegrityRule is True
    assert engine.maxStepsPerAgent == 0
    assert engine.maxAgentsPerTarget == 0
    assert engine.maxParallelAgents == 8
    assert engine.maxDepth == 0
    assert engine.maxSandboxSeconds == 3600
    assert cfg_phase_defaults() == (2, "Agentic Red Team")
    assert engine.coverageReview is True
    assert engine.maxCoverageRounds == 0
    assert engine.maxGapAgentsPerRound == 0
    assert engine.sandboxBackend == "docker"
    assert engine.instaboxMachine == ""
    assert engine.instaboxAccount == ""
    assert engine.instaboxScript == ""
    assert engine.mitmStudioMcpCommand == ""
    assert engine.mitmStudioUrl == ""
    assert engine.extraMcpServers == {}
    assert engine.effective_extra_mcp_servers() == {}
    cfg = load_config(write_config(tmp_path))
    assert cfg.engine == engine
    public = cfg.public_config()
    assert public["engine"] == engine.model_dump()
    # No request-budget / rate-limit knobs are exposed.
    assert not any("requestbudget" in k.lower() or "ratelimit" in k.lower() for k in public["engine"])
    assert "requestBudget" not in public and "rateLimit" not in public
    assert public["authorization"]["mode"] == "unrestricted"
    assert public["authorization"]["unrestrictedAuthorization"] is True
    assert public["authorization"]["redTeamMode"] is False
    assert public["authorization"]["dataIntegrityRule"] is True
    assert public["authorization"]["hardcodedRule"] == "Never modify or delete data you do not own."
    assert public["hardcodedRule"] == "Never modify or delete data you do not own."
    assert public["dataIntegrityRule"] is True
    assert "Never modify or delete data you do not own." in public["authorization"]["policy"]
    red = EngineConfig(unrestrictedAuthorization=False, redTeamMode=True, dataIntegrityRule=False)
    red_cfg = load_config(write_config(tmp_path, engine={
        "unrestrictedAuthorization": False, "redTeamMode": True, "dataIntegrityRule": False,
    }))
    assert red.unrestrictedAuthorization is False and red.redTeamMode is True
    assert red.dataIntegrityRule is False
    red_pub = red_cfg.public_config()
    assert red_pub["authorization"]["mode"] == "red-team"
    assert red_pub["authorization"]["dataIntegrityRule"] is False
    assert red_pub["authorization"]["hardcodedRule"] == ""
    assert red_pub["hardcodedRule"] == ""
    assert red_pub["dataIntegrityRule"] is False
    assert "disabled by the operator" in red_pub["authorization"]["policy"]
    assert "Never modify or delete data you do not own." not in red_pub["authorization"]["policy"]
    restricted = load_config(write_config(tmp_path, engine={
        "unrestrictedAuthorization": False, "redTeamMode": False,
    }))
    assert restricted.public_config()["authorization"]["mode"] == "restricted"


def test_engine_config_is_loaded_and_validated(tmp_path: Path):
    cfg = load_config(write_config(tmp_path, engine={
        "maxStepsPerAgent": 60, "maxAgentsPerTarget": 24, "maxParallelAgents": 6, "maxDepth": 4,
        "maxSandboxSeconds": 7200,
        "coverageReview": False, "maxCoverageRounds": 3, "maxGapAgentsPerRound": 2,
        "sandboxBackend": "local",
    }))
    assert cfg.engine.maxStepsPerAgent == 60 and cfg.engine.maxAgentsPerTarget == 24
    assert cfg.engine.maxParallelAgents == 6
    assert cfg.engine.maxDepth == 4 and cfg.engine.maxSandboxSeconds == 7200
    assert cfg.engine.coverageReview is False
    assert cfg.engine.maxCoverageRounds == 3 and cfg.engine.maxGapAgentsPerRound == 2
    assert cfg.engine.sandboxBackend == "local"
    ibx_cfg = load_config(write_config(tmp_path, engine={
        "sandboxBackend": "instabox", "instaboxMachine": " jrpro:tesla-box ",
    }))
    assert ibx_cfg.engine.sandboxBackend == "instabox"
    assert ibx_cfg.engine.instaboxMachine == "jrpro:tesla-box"
    ibx_split = load_config(write_config(tmp_path, engine={
        "sandboxBackend": "instabox", "instaboxAccount": "godf",
        "instaboxMachine": "box-a9460a", "instaboxScript": " /tmp/ibx.sh ",
    }))
    assert ibx_split.engine.instaboxAccount == "godf"
    assert ibx_split.engine.instaboxMachine == "box-a9460a"
    assert ibx_split.engine.instaboxScript == "/tmp/ibx.sh"
    for bad_backend in ({"sandboxBackend": "shell"}, {"sandboxBackend": True},
                        {"sandboxBackend": "instabox"}, {"sandboxBackend": "instabox", "instaboxMachine": "  "},
                        {"sandboxBackend": "instabox", "instaboxMachine": "box-a9460a"},
                        {"mitmStudioMcpCommand": 123}, {"mitmStudioUrl": True}):
        with pytest.raises(ConfigError):
            load_config(write_config(tmp_path, engine=bad_backend))
    mitm_cfg = load_config(write_config(tmp_path, engine={
        "mitmStudioMcpCommand": " mitm-studio-mcp ", "mitmStudioUrl": " http://127.0.0.1:8082 ",
    }))
    assert mitm_cfg.engine.mitmStudioMcpCommand == "mitm-studio-mcp"
    assert mitm_cfg.engine.mitmStudioUrl == "http://127.0.0.1:8082"
    assert mitm_cfg.engine.effective_extra_mcp_servers() == {
        "mitm-studio": {
            "command": "mitm-studio-mcp",
            "env": {"MITM_STUDIO_URL": "http://127.0.0.1:8082"},
            "timeoutSeconds": 60.0,
        }
    }

    multi_cfg = load_config(write_config(tmp_path, engine={
        "extraMcpServers": {
            "playwright": {
                "command": " playwright-mcp --headless --no-sandbox ",
                "env": {"MCP_BROWSER_PERSIST": "0", "EXAMPLE_URL": "http://127.0.0.1:8082"},
                "timeoutSeconds": 180,
            },
            "chrome-devtools": {"command": "chrome-devtools-mcp --headless"},
        },
    }))
    assert multi_cfg.engine.extraMcpServers["playwright"].command == "playwright-mcp --headless --no-sandbox"
    assert multi_cfg.engine.extraMcpServers["playwright"].timeoutSeconds == 180
    assert multi_cfg.engine.extraMcpServers["playwright"].env["EXAMPLE_URL"] == "http://127.0.0.1:8082"
    assert multi_cfg.engine.extraMcpServers["chrome-devtools"].timeoutSeconds == 60
    assert multi_cfg.engine.effective_extra_mcp_servers()["playwright"]["command"] == (
        "playwright-mcp --headless --no-sandbox"
    )
    # An explicit extraMcpServers mitm-studio entry takes precedence over the legacy fields,
    # while a legacy URL still supplies MITM_STUDIO_URL when the entry has none.
    merged_cfg = load_config(write_config(tmp_path, engine={
        "mitmStudioMcpCommand": "legacy-mitm-mcp",
        "mitmStudioUrl": " http://127.0.0.1:8082 ",
        "extraMcpServers": {"mitm-studio": {"command": "new-mitm-mcp"}},
    }))
    merged = merged_cfg.engine.effective_extra_mcp_servers()
    assert merged["mitm-studio"]["command"] == "new-mitm-mcp"
    assert merged["mitm-studio"]["env"]["MITM_STUDIO_URL"] == "http://127.0.0.1:8082"
    for bad_extra in (
        {"extraMcpServers": []},
        {"extraMcpServers": {"Bad Name": {"command": "x"}}},
        {"extraMcpServers": {"cybersecurity-tool-enforcer": {"command": "x"}}},
        {"extraMcpServers": {"playwright": {"command": ""}}},
        {"extraMcpServers": {"playwright": {"command": 123}}},
        {"extraMcpServers": {"playwright": {"command": "x", "env": []}}},
        {"extraMcpServers": {"playwright": {"command": "x", "env": {"BAD-NAME": "1"}}}},
        {"extraMcpServers": {"playwright": {"command": "x", "env": {"OK": 1}}}},
        {"extraMcpServers": {"playwright": {"command": "x", "timeoutSeconds": True}}},
        {"extraMcpServers": {"playwright": {"command": "x", "timeoutSeconds": 4}}},
        {"extraMcpServers": {"playwright": {"command": "x", "unknown": 1}}},
    ):
        with pytest.raises(ConfigError):
            load_config(write_config(tmp_path, engine=bad_extra))

    for bad in (
        {"unrestrictedAuthorization": "yes"}, {"unrestrictedAuthorization": 1},
        {"redTeamMode": "true"}, {"redTeamMode": 0},
        {"dataIntegrityRule": "false"}, {"dataIntegrityRule": 0},
        {"maxStepsPerAgent": -1}, {"maxStepsPerAgent": 100001}, {"maxStepsPerAgent": "40"},
        {"maxStepsPerAgent": True}, {"maxStepsPerAgent": 40.0},
        {"maxAgentsPerTarget": -1}, {"maxAgentsPerTarget": 100001},
        {"maxParallelAgents": 0}, {"maxParallelAgents": 257},
        {"maxParallelAgents": "4"}, {"maxParallelAgents": False},
        {"maxDepth": -1}, {"maxDepth": 1001},
        {"maxSandboxSeconds": 0}, {"maxSandboxSeconds": 86401},
        {"maxSandboxSeconds": True}, {"maxSandboxSeconds": 60.0},
        {"maxCoverageRounds": -1}, {"maxCoverageRounds": 1001},
        {"maxGapAgentsPerRound": -1}, {"maxGapAgentsPerRound": 1001},
        {"maxGapAgentsPerRound": False},
        {"coverageReview": "maybe"},
        {"unknownKnob": 1},
        {"requestBudget": 10}, {"rateLimit": 1.0},
    ):
        with pytest.raises(ConfigError):
            load_config(write_config(tmp_path, engine=bad))


def test_llm_defaults_are_the_opencode_go_backend():
    llm = LLMConfig()
    assert llm.provider == "opencode-go"
    assert llm.baseUrl == "https://opencode.ai/zen/go/v1"
    assert llm.model == "deepseek-v4.1-flash"
    assert llm.timeoutSeconds == 120.0
    assert llm.maxRetries == 4
    assert llm.retryBackoffSeconds == 1.0
    assert llm.reasoningEffort == "auto"


def test_reasoning_effort_and_retry_helpers():
    from datetime import datetime, timedelta, timezone
    from email.utils import format_datetime
    import httpx
    from app.llm import (
        _extract_retry_after,
        _parse_retry_after,
        _retry_delay,
    )
    assert _parse_retry_after("5") == 5.0
    assert _parse_retry_after(" 2.5 ") == 2.5
    assert _parse_retry_after("0") == 0.0
    assert _parse_retry_after("-3") == 0.0
    assert _parse_retry_after("") is None
    assert _parse_retry_after("not-a-date") is None
    future_http_date = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=5), usegmt=True)
    parsed_date = _parse_retry_after(future_http_date)
    assert parsed_date is not None and 3.0 <= parsed_date <= 6.0
    # Header takes precedence.
    header_resp = httpx.Response(429, headers={"Retry-After": "7"},
                                 json={"error": {"metadata": {"retry_after_seconds": 3}}})
    assert _extract_retry_after(header_resp) == 7.0
    # OpenRouter embeds retry_after_seconds in the error JSON body (with a headers map).
    body_resp = httpx.Response(429, json={"error": {"message": "Provider returned error", "metadata": {
        "retry_after_seconds": 5, "headers": {"Retry-After": "5"},
    }}})
    assert _extract_retry_after(body_resp) == 5.0
    no_header = httpx.Response(429, json={"error": {"metadata": {"retry_after_seconds": 4}}})
    assert _extract_retry_after(no_header) == 4.0
    assert _extract_retry_after(httpx.Response(429, text="not json")) is None
    # Exponential growth, zero backoff, and Retry-After as a minimum with a hard cap.
    assert _retry_delay(1, 1.0) == 1.0
    assert _retry_delay(2, 1.0) == 2.0
    assert _retry_delay(3, 1.0) == 4.0
    assert _retry_delay(4, 1.0) == 8.0
    assert _retry_delay(8, 1.0) == 60.0
    assert _retry_delay(1, 0.0) == 0.0
    assert _retry_delay(1, 1.0, 5.0) == 5.0
    assert _retry_delay(2, 1.0, 5.0) == 5.0
    assert _retry_delay(4, 1.0, 5.0) == 8.0
    assert _retry_delay(1, 1.0, 999.0) == 60.0

def test_llm_provider_and_endpoint_validation():
    with pytest.raises(ValidationError):
        LLMConfig(provider="mystery")
    with pytest.raises(ValidationError):
        LLMConfig(provider="ollama", baseUrl="")
    with pytest.raises(ValidationError):
        LLMConfig(provider="ollama", baseUrl="ftp://127.0.0.1:11434")
    with pytest.raises(ValidationError):
        LLMConfig(provider="ollama", model="")
    with pytest.raises(ValidationError):
        LLMConfig(provider="openai", timeoutSeconds=1)
    with pytest.raises(ValidationError):
        LLMConfig(maxRetries=6)
    with pytest.raises(ValidationError):
        LLMConfig(maxRetries=True)
    with pytest.raises(ValidationError):
        LLMConfig(retryBackoffSeconds=-1)
    with pytest.raises(ValidationError):
        LLMConfig(reasoningEffort="off")
    assert LLMConfig(reasoningEffort=" AUTO ").reasoningEffort == "auto"
    assert LLMConfig(reasoningEffort="omit").reasoningEffort == "omit"
    # Codex CLI manages its own session; model and baseUrl are optional there.
    codex = LLMConfig(provider="codex", baseUrl="", model="")
    assert codex.provider == "codex"
    # The old provider set is gone; these are the only accepted providers.
    for provider in ("openai", "opencode-go", "openai-compatible", "anthropic", "ollama", "codex"):
        assert LLMConfig(provider=provider, baseUrl="http://127.0.0.1:1", model="m").provider == provider
    go = LLMConfig(provider="opencode-go", baseUrl="https://opencode.ai/zen/go/v1", model="deepseek-v4.1-flash")
    assert go.provider == "opencode-go" and go.model == "deepseek-v4.1-flash"


def test_llm_key_resolution_and_redaction(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("REDTEAM_TEST_LLM_KEY", raising=False)
    cfg = load_config(write_config(tmp_path))
    assert cfg.llm_public()["configured"] is False
    assert cfg.llm_public()["keyRequired"] is True
    secret = "sk-super-secret-value-123456"
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "llm.key").write_text(secret + "\n", encoding="utf-8")
    public = cfg.llm_public()
    assert public["configured"] is True and public["keyPresent"] is True
    assert secret not in str(cfg.public_config())
    assert "apiKey" not in public

    # env fallback when the file is absent
    (tmp_path / "secrets" / "llm.key").unlink()
    monkeypatch.setenv("REDTEAM_TEST_LLM_KEY", "sk-env-secret-value")
    assert cfg.llm_api_key() == "sk-env-secret-value"
    assert cfg.llm_public()["configured"] is True


def test_ollama_is_keyless_and_configured(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("REDTEAM_TEST_LLM_KEY", raising=False)
    cfg = load_config(write_config(tmp_path, llm={
        "provider": "ollama", "baseUrl": "http://127.0.0.1:11434", "model": "local-model",
    }))
    public = cfg.llm_public()
    assert public["configured"] is True
    assert public["keyRequired"] is False and public["keyPresent"] is False
    assert "apiKey" not in public


def test_load_config_rejects_non_mapping_yaml(tmp_path: Path):
    path = tmp_path / "config.yaml"
    path.write_text("- just\n- a\n- list\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)


def test_reporting_config_defaults_validation_and_settings_save(tmp_path: Path):
    import yaml

    from app.settings import SettingsManager

    reporting = ReportingConfig()
    assert reporting.model_dump() == {
        "proofframeServer": "proofframe",
        "chromiumPath": "",
        "browserProxy": "",
        "browserUserAgent": "",
        "captureTimeoutSeconds": 45.0,
        "maxTokens": 6000,
        "autoDraft": True,
        "maxParallelDrafts": 2,
    }
    cfg = load_config(write_config(tmp_path, reporting=reporting.model_dump()))
    assert cfg.public_config()["reporting"] == reporting.model_dump()
    assert "reporting" in cfg.redacted()

    custom = load_config(write_config(tmp_path, reporting={
        "proofframeServer": " proof-frame ",
        "chromiumPath": " /usr/bin/chromium ",
        "browserProxy": " http://127.0.0.1:8118 ",
        "browserUserAgent": " Mozilla/5.0 Test ",
        "captureTimeoutSeconds": 30,
        "maxTokens": 4000,
        "autoDraft": False,
        "maxParallelDrafts": 3,
    }))
    assert custom.reporting.proofframeServer == "proof-frame"
    assert custom.reporting.chromiumPath == "/usr/bin/chromium"
    assert custom.reporting.browserProxy == "http://127.0.0.1:8118"
    assert custom.reporting.browserUserAgent == "Mozilla/5.0 Test"
    assert custom.reporting.captureTimeoutSeconds == 30.0
    assert custom.reporting.maxTokens == 4000
    assert custom.reporting.autoDraft is False
    assert custom.reporting.maxParallelDrafts == 3
    assert custom.public_config()["reporting"]["maxTokens"] == 4000
    # Blank proofframeServer disables ProofFrame integration without breaking config loading.
    assert load_config(write_config(tmp_path, reporting={"proofframeServer": ""})).reporting.proofframeServer == ""

    for bad in (
        {"proofframeServer": "Bad Name"},
        {"proofframeServer": 123},
        {"chromiumPath": "x\ny"},
        {"chromiumPath": 5},
        {"browserProxy": "http://a b"},
        {"browserUserAgent": "x\x00y"},
        {"browserUserAgent": True},
        {"captureTimeoutSeconds": 4},
        {"captureTimeoutSeconds": 181},
        {"captureTimeoutSeconds": True},
        {"captureTimeoutSeconds": "45"},
        {"maxTokens": 999},
        {"maxTokens": 32001},
        {"maxTokens": True},
        {"maxTokens": 4000.0},
        {"maxTokens": "6000"},
        {"autoDraft": "true"},
        {"autoDraft": 1},
        {"autoDraft": None},
        {"maxParallelDrafts": 0},
        {"maxParallelDrafts": 5},
        {"maxParallelDrafts": True},
        {"maxParallelDrafts": "2"},
        {"unknown": 1},
    ):
        with pytest.raises(ConfigError):
            load_config(write_config(tmp_path, reporting=bad))

    # SettingsManager revalidates the full AppConfig and preserves reporting on disk/applied config.
    path = write_config(tmp_path, reporting={"proofframeServer": "pf", "maxTokens": 3000})
    live = load_config(path)
    manager = SettingsManager(live)
    manager.upsert_target(target_payload("lab", "http://127.0.0.1:8080/"))
    saved = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert saved["reporting"]["proofframeServer"] == "pf"
    assert saved["reporting"]["maxTokens"] == 3000
    assert saved["reporting"]["captureTimeoutSeconds"] == 45.0
    assert live.reporting.maxTokens == 3000 and live.reporting.proofframeServer == "pf"
    assert live.target("lab") is not None


def test_program_grouping_normalization_and_public_config(tmp_path: Path):
    from app.config import AppConfig, normalize_program_id, TargetConfig

    assert normalize_program_id("") == ""
    assert normalize_program_id("  Acme Bounty! ") == "acme-bounty"
    assert normalize_program_id("acme_prod.v1") == "acme_prod.v1"
    assert normalize_program_id("   ") == ""
    with pytest.raises((ValueError, TypeError)):
        normalize_program_id("!!!")

    cfg = load_config(write_config(tmp_path, targets=[
        target_payload("acme-web", "https://app.acme.test/", program="Acme Bounty"),
        target_payload("acme-api", "https://api.acme.test/v1", kind="api", program="acme-bounty"),
        target_payload("acme-wild", "*.acme.test", kind="wildcard", program="acme-bounty"),
        target_payload("standalone", "https://other.test/"),
    ]))
    assert cfg.target("acme-web").program == "acme-bounty"
    assert cfg.target("acme-api").program == "acme-bounty"
    assert cfg.target("standalone").program == ""
    programs = cfg.programs_public()
    assert len(programs) == 1
    prog = programs[0]
    assert prog["id"] == "acme-bounty" and prog["targetCount"] == 3
    assert prog["targetIds"] == ["acme-web", "acme-api", "acme-wild"]
    assert prog["kinds"] == ["api", "web", "wildcard"]
    assert [t.id for t in cfg.program_targets("Acme Bounty")] == [
        "acme-web", "acme-api", "acme-wild",
    ]
    public = cfg.public_config()
    assert public["programs"] == programs
    assert {t["id"]: t["program"] for t in public["targets"]} == {
        "acme-web": "acme-bounty", "acme-api": "acme-bounty",
        "acme-wild": "acme-bounty", "standalone": "",
    }

    # TargetConfig validates explicitly and preserves program normalization.
    t = TargetConfig.model_validate({
        "id": "x", "kind": "web", "url": "https://x.test/", "program": " My Program ",
    })
    assert t.program == "my-program"
    assert t.public_dict()["program"] == "my-program"
    assert AppConfig().programs_public() == []


def cfg_phase_defaults() -> tuple[int, str]:
    from app.config import AppConfig
    cfg = AppConfig()
    return cfg.phase, cfg.phaseName


def test_engine_limits_accept_unlimited_and_high_ceilings(tmp_path: Path):
    engine = EngineConfig(maxStepsPerAgent=0, maxAgentsPerTarget=0, maxDepth=0,
                          maxParallelAgents=256, maxSandboxSeconds=86400)
    assert engine.maxStepsPerAgent == 0 and engine.maxAgentsPerTarget == 0
    assert engine.maxDepth == 0 and engine.maxParallelAgents == 256
    assert engine.maxSandboxSeconds == 86400
    cfg = load_config(write_config(tmp_path, phase=3, phaseName="Custom Red Team Phase"))
    public = cfg.public_config()
    assert public["phase"] == 3 and public["phaseName"] == "Custom Red Team Phase"
