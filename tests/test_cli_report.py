"""The CLI `validate-config` / `run` subcommands and markdown->HTML export sanity checks."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from app.report import markdown_to_html, render_report_html
from conftest import target_payload, write_config, write_key

ROOT = Path(__file__).resolve().parents[1]
SECRET = "sk-test-llm-key-123456"


def test_markdown_to_html_renders_tables_lists_code_and_escapes_html():
    md = "\n".join([
        "# Title <script>alert(1)</script>",
        "",
        "Paragraph with **bold**, `code`, and [link](https://example.test/x?a=1&b=2).",
        "",
        "| Col A | Col B |",
        "| --- | --- |",
        "| a\\|b | <img src=x onerror=alert(1)> |",
        "",
        "- item one",
        "- item two",
        "",
        "1. first",
        "2. second",
        "",
        "```json",
        '{"k": "<b>"}',
        "```",
    ])
    html = markdown_to_html(md)
    assert "<h1>Title &lt;script&gt;alert(1)&lt;/script&gt;</h1>" in html
    assert "<strong>bold</strong>" in html and "<code>code</code>" in html
    assert 'href="https://example.test/x?a=1&amp;b=2"' in html
    assert "<table>" in html and "<td>a|b</td>" in html
    assert "<img src=x" not in html  # raw HTML in cells is escaped
    assert html.count("<ul>") == 1 and html.count("<ol>") == 1
    assert "<pre><code class=\"lang-json\">" in html
    assert "&lt;b&gt;" in html
    assert "<script>" not in html
    full = render_report_html({"title": "T <x>", "markdown": md})
    assert "<title>T &lt;x&gt;</title>" in full
    assert full.startswith("<!doctype html>")


def _env(tmp_path: Path) -> dict[str, str]:
    return {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}


def test_cli_validate_config_with_and_without_llm_key(lab_server, tmp_path):
    cfg_path = write_config(tmp_path, targets=[target_payload("lab", lab_server.url + "/")])
    proc = subprocess.run([sys.executable, str(ROOT / "run.py"), "validate-config", "-c", str(cfg_path)],
                          capture_output=True, text=True, timeout=30, env=_env(tmp_path))
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["ok"] is True and out["targets"][0]["id"] == "lab"
    assert out["phaseName"] == "Agentic Red Team"
    assert out["authorizationBasis"] == "Signed SoW (auto-applied)"
    assert "mode" not in out and "policy" not in out
    assert out["llm"]["provider"] == "openai-compatible"
    assert out["llm"]["configured"] is False
    assert out["llm"]["keyRequired"] is True and out["llm"]["keyPresent"] is False
    assert "apiKey" not in out["llm"]
    assert out["engine"] == {
        "unrestrictedAuthorization": True, "redTeamMode": False, "dataIntegrityRule": True,
        "maxStepsPerAgent": 0, "maxAgentsPerTarget": 0, "maxParallelAgents": 8, "maxDepth": 0,
        "maxSandboxSeconds": 3600, "planEverySteps": 5,
        "childTokenBudget": 2500000, "rootTokenBudget": 4000000, "coverageTriage": True,
        "coverageReview": True, "maxCoverageRounds": 0, "maxGapAgentsPerRound": 0,
        "sandboxBackend": "docker", "instaboxMachine": "", "instaboxAccount": "", "instaboxScript": "",
        "mitmStudioMcpCommand": "", "mitmStudioUrl": "", "extraMcpServers": {},
    }
    assert any("LLM API key" in w for w in out["warnings"])
    assert any("runs will fail" in w for w in out["warnings"])
    assert not any("mode" in w.lower() or "authoris" in w.lower() or "policy" in w.lower()
                   for w in out["warnings"])
    assert "requestBudget" not in proc.stdout and "rateLimit" not in proc.stdout

    # with a key file the LLM is configured and no warnings remain
    write_key(tmp_path, SECRET)
    proc = subprocess.run([sys.executable, str(ROOT / "run.py"), "validate-config", "-c", str(cfg_path)],
                          capture_output=True, text=True, timeout=30, env=_env(tmp_path))
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["llm"]["configured"] is True and out["llm"]["keyPresent"] is True
    assert out["warnings"] == []
    assert SECRET not in proc.stdout and SECRET not in proc.stderr


def test_cli_run_llm_driven_against_lab(lab_server, fake_llm, tmp_path):
    cfg_path = write_config(tmp_path, llm_url=fake_llm.url,
                            engine={"maxParallelAgents": 1},
                            reporting={"autoDraft": False},
                            targets=[target_payload("lab", lab_server.url + "/")])
    write_key(tmp_path, SECRET)
    proc = subprocess.run(
        [sys.executable, str(ROOT / "run.py"), "run", "-c", str(cfg_path), "--target", "lab", "--timeout", "30"],
        capture_output=True, text=True, timeout=60, env=_env(tmp_path),
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert SECRET not in proc.stdout and SECRET not in proc.stderr
    res = json.loads(proc.stdout)
    assert res["status"] == "completed", res
    assert res["error"] is None
    assert res["targets"][0]["requests"] == 5
    assert res["targets"][0]["findings"] == 5
    assert res["summary"]["phaseName"] == "Agentic Red Team"
    assert res["summary"]["llm"] == {"provider": "openai-compatible", "model": "fake-llm"}
    assert res["summary"]["agentCount"] == 4 and res["summary"]["spawnedAgentCount"] == 3
    assert res["summary"]["reportAvailable"] is True
    assert (tmp_path / "data" / "redteam.db").is_file()
    reqs = [(r["method"], r["path"]) for r in lab_server.requests]
    assert reqs == [("GET", "/"), ("GET", "/robots.txt"), ("GET", "/.well-known/security.txt"),
                    ("POST", "/login"), ("GET", "/admin")]
    assert [c["kind"] for c in fake_llm.calls] == ["agent"] * 8 + ["coverage", "report"]
    assert res["summary"]["coverageComplete"] is True and res["summary"]["coveragePercent"] == 100.0
    assert res["summary"]["coverage"]["evaluations"] == 1

    # run again via CLI -> same findings, none new
    proc = subprocess.run(
        [sys.executable, str(ROOT / "run.py"), "run", "-c", str(cfg_path), "--target", "lab", "--timeout", "30"],
        capture_output=True, text=True, timeout=60, env=_env(tmp_path),
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    res = json.loads(proc.stdout)
    assert res["status"] == "completed"
    assert res["summary"]["newFindings"] == 0
    assert res["summary"]["findings"] == 5
    assert res["summary"]["agentCount"] == 4
    assert res["summary"]["coverageComplete"] is True
    assert len(fake_llm.calls) == 20


def test_cli_run_fails_clearly_when_llm_missing(lab_server, tmp_path):
    cfg_path = write_config(tmp_path, targets=[target_payload("lab", lab_server.url + "/")])
    proc = subprocess.run(
        [sys.executable, str(ROOT / "run.py"), "run", "-c", str(cfg_path), "--target", "lab", "--timeout", "30"],
        capture_output=True, text=True, timeout=60, env=_env(tmp_path),
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    res = json.loads(proc.stdout)
    assert res["status"] == "failed", res
    assert "LLM API key is not configured" in (res["error"] or "")
    assert lab_server.requests == []
