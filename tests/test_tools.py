"""Unit tests for run tool-inventory/usage aggregation (no live execution)."""
from __future__ import annotations

from app.toolusage import (
    detect_installed_packages,
    extract_tool_mentions,
    summarize_run_tools,
)


def test_extract_tool_mentions_separates_checks_from_real_usage():
    used, checked = extract_tool_mentions("curl -sS https://example.test | jq .")
    assert set(used) == {"curl", "jq"} and checked == []
    used, checked = extract_tool_mentions("which ffuf feroxbuster nuclei 2>/dev/null")
    assert used == [] and set(checked) == {"ffuf", "feroxbuster", "nuclei"}
    used, checked = extract_tool_mentions(
        'for t in nuclei ffuf; do command -v "$t" >/dev/null 2>&1 && echo "$t"; done'
    )
    assert used == [] and set(checked) == {"nuclei", "ffuf"}
    used, checked = extract_tool_mentions(
        "curl -sS https://example.test/robots.txt && nuclei -u https://example.test -silent"
    )
    assert {"curl", "nuclei"} <= set(used) and checked == []


def test_detect_installed_packages_across_package_managers():
    assert detect_installed_packages(
        "apt-get update && apt-get install -y --no-install-recommends dalfox python3-bs4"
    ) == ["dalfox", "python3-bs4"]
    assert detect_installed_packages(
        "pip3 install --no-cache-dir requests==2.31.0 httpx>=0.28"
    ) == ["requests", "httpx"]
    assert detect_installed_packages("npm install -g @playwright/mcp@0.0.86") == ["@playwright/mcp"]
    assert detect_installed_packages("curl -sS https://example.test/") == []


def test_summarize_run_tools_groups_inventory_used_installed_mcp_and_skills():
    run = {
        "id": "run-tools", "status": "completed",
        "targets": [{
            "targetId": "lab",
            "summary": {"sandboxInventory": {
                "availableTools": ["nuclei", "ffuf", "curl"],
                "wordlists": ["common.txt"],
                "nucleiTemplates": True,
            }},
        }],
    }
    agents = [{"id": "a1", "name": "orchestrator"}, {"id": "a2", "name": "recon"}]
    actions = [
        {"id": 1, "tool": "sandbox.exec", "agentId": "a1", "ok": True,
         "createdAt": "2026-01-01T00:00:01Z",
         "arguments": {"agentName": "orchestrator", "step": 1,
                       "command": "which ffuf feroxbuster nuclei 2>/dev/null"},
         "result": {"exitCode": 0}},
        {"id": 2, "tool": "sandbox.exec", "agentId": "a2", "ok": True,
         "createdAt": "2026-01-01T00:00:02Z",
         "arguments": {"agentName": "recon", "step": 2,
                       "command": "curl -sS https://lab.test/ | jq ."},
         "result": {"exitCode": 0}},
        {"id": 3, "tool": "sandbox.exec", "agentId": "a2", "ok": True,
         "createdAt": "2026-01-01T00:00:03Z",
         "arguments": {"agentName": "recon", "step": 3,
                       "command": "apt-get install -y --no-install-recommends ffuf feroxbuster"},
         "result": {"exitCode": 0}},
        {"id": 4, "tool": "sandbox.exec", "agentId": "a2", "ok": True,
         "createdAt": "2026-01-01T00:00:04Z",
         "arguments": {"agentName": "recon", "step": 4,
                       "command": "wfuzz -w /usr/share/wordlists/common.txt https://lab.test/FUZZ"},
         "result": {"exitCode": 0}},
        {"id": 5, "tool": "mcp.call", "agentId": "a1", "ok": True,
         "arguments": {"agentName": "orchestrator", "step": 1,
                       "server": "cybersecurity-tool-enforcer", "tool": "check_installed",
                       "arguments": {"tool": "ffuf"}},
         "result": {"textPreview": "installed=true"}, "outputText": "ffuf installed=true"},
        {"id": 6, "tool": "skill.call", "agentId": "a2", "ok": True,
         "arguments": {"agentName": "recon", "step": 1, "action": "load", "input": "hunt-sqli"},
         "result": {"id": "hunt-sqli", "name": "SQLi hunting"}},
    ]
    out = summarize_run_tools(run, actions, agents)
    assert out["runId"] == "run-tools"
    assert out["summary"] == {
        "sandboxCommands": 4, "mcpCalls": 1, "skillCalls": 1,
        "distinctToolsUsed": 3, "distinctToolsChecked": 3,
        "installedCommands": 1, "availableToolCount": 3, "wordlistCount": 1,
        "nucleiTemplates": True,
    }
    assert out["inventory"]["targets"][0]["targetId"] == "lab"
    assert out["inventory"]["availableTools"] == ["curl", "ffuf", "nuclei"]
    assert out["inventory"]["wordlists"] == ["common.txt"]
    used = {t["tool"]: t for t in out["usedTools"]}
    assert set(used) == {"curl", "jq", "wfuzz"}
    assert used["curl"]["count"] == 1 and used["curl"]["agents"] == ["recon"]
    assert used["curl"]["samples"][0]["actionId"] == 2
    assert {t["tool"] for t in out["checkedTools"]} == {"ffuf", "feroxbuster", "nuclei"}
    assert out["installedDuringRun"] == [{
        "actionId": 3, "agentId": "a2", "agentName": "recon", "step": 3,
        "createdAt": "2026-01-01T00:00:03Z",
        "command": "apt-get install -y --no-install-recommends ffuf feroxbuster",
        "ok": True, "exitCode": 0, "packages": ["ffuf", "feroxbuster"],
    }]
    assert out["mcpTools"][0]["server"] == "cybersecurity-tool-enforcer"
    assert out["mcpTools"][0]["tool"] == "check_installed"
    assert out["mcpTools"][0]["count"] == 1 and out["mcpTools"][0]["okCount"] == 1
    assert out["skills"] == [{
        "action": "load", "input": "hunt-sqli", "id": "hunt-sqli",
        "count": 1, "okCount": 1, "agents": ["recon"],
    }]
