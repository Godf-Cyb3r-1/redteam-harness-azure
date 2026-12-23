"""Shared fixtures for RedTeam Harness tests.

Tests run against real local HTTP lab servers and a real local fake LLM server. The fake
LLM implements both the OpenAI-compatible chat-completions shape and the native Ollama
``/api/chat`` shape so the live provider code paths are exercised end to end. There is no
mock of the application's own modules.
"""
from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import load_config  # noqa: E402


# --------------------------------------------------------------------------- local HTTP lab server
class _LabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LabServer/1.0"

    def version_string(self) -> str:  # single clean Server header
        return self.server_version

    def log_message(self, *args: Any) -> None:
        pass

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length > 0 else b""

    def _handle(self, method: str) -> None:
        raw = self._read_body()
        entry = {
            "method": method,
            "path": self.path,
            "body": raw.decode("utf-8", errors="replace"),
        }
        self.server.requests.append(entry)  # type: ignore[attr-defined]
        self.server.requested.append(self.path)  # type: ignore[attr-defined]
        routes: dict[str, Any] = self.server.routes  # type: ignore[attr-defined]
        route = routes.get(self.path)
        if route is None:
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(body)
            return
        status, headers, body, delay = route() if callable(route) else route
        if delay:
            time.sleep(delay)
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        if not any(k.lower() == "content-length" for k, _ in headers):
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if method != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle("HEAD")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._handle("PUT")

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle("DELETE")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._handle("OPTIONS")


class LabServer:
    def __init__(self, routes: dict[str, Any] | None = None):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
        self.httpd.routes = routes if routes is not None else lab_routes()  # type: ignore[attr-defined]
        self.httpd.requested = []  # type: ignore[attr-defined]
        self.httpd.requests = []  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def requested(self) -> list[str]:
        return list(self.httpd.requested)  # type: ignore[attr-defined]

    @property
    def requests(self) -> list[dict[str, Any]]:
        return list(self.httpd.requests)  # type: ignore[attr-defined]

    def routes(self) -> dict[str, Any]:
        return self.httpd.routes  # type: ignore[attr-defined]

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


def lab_html() -> bytes:
    return (
        b"<!doctype html><html><head><title>Lab App</title>"
        b'<meta name="generator" content="WordPress 6.4">'
        b'<script src="/wp-content/themes/demo/app.js"></script></head>'
        b'<body><h1>Local lab</h1><form action="/login" method="post"><input name="user"></form></body></html>'
    )


def lab_routes(*, slow: float = 0.0) -> dict[str, Any]:
    return {
        "/": (200, [
            ("Content-Type", "text/html; charset=utf-8"),
            ("X-Powered-By", "PHP/8.1"),
            ("Set-Cookie", "sessionid=super-secret-value; Path=/"),
            ("Set-Cookie", "theme=dark; Path=/; HttpOnly; SameSite=Lax"),
        ], lab_html(), slow),
        "/robots.txt": (200, [("Content-Type", "text/plain")],
                        b"User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\nAllow: /public\n", slow),
        "/.well-known/security.txt": (200, [("Content-Type", "text/plain")],
                                      b"Contact: mailto:security@example.test\nPolicy: /security-policy\nExpires: 2030-01-01T00:00:00Z\n", slow),
        "/admin": (200, [("Content-Type", "text/plain")], b"admin surface", 0),
        "/backup.zip": (200, [("Content-Type", "application/zip")], b"PK-lab-archive", 0),
        "/login": (200, [("Content-Type", "text/plain")], b"login accepted", 0),
    }


@pytest.fixture
def lab_server():
    server = LabServer()
    try:
        yield server
    finally:
        server.close()


@pytest.fixture
def make_server():
    servers: list[LabServer] = []

    def _make(routes: dict[str, Any] | None = None) -> LabServer:
        s = LabServer(routes)
        servers.append(s)
        return s

    try:
        yield _make
    finally:
        for s in servers:
            s.close()


# --------------------------------------------------------------------------- local fake LLM server
DEFAULT_FINDING_TEMPLATES = [
    {
        "fingerprint": "llm:missing-csp",
        "title": "Content-Security-Policy header is missing",
        "severity": "medium", "category": "headers", "confidence": "high",
        "description": "The headers observed through the sandbox tool did not include a Content-Security-Policy header.",
        "evidence": {"header": "content-security-policy", "observed": "missing"},
        "remediation": "Send a restrictive Content-Security-Policy header on every response.",
        "references": ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"],
    },
    {
        "fingerprint": "llm:missing-clickjacking",
        "title": "Clickjacking protection is missing",
        "severity": "medium", "category": "headers", "confidence": "high",
        "description": "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed.",
        "evidence": {"x-frame-options": "missing", "csp-frame-ancestors": "missing"},
        "remediation": "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
        "references": [],
    },
    {
        "fingerprint": "llm:technology-disclosure",
        "title": "Server technology disclosed in response headers",
        "severity": "low", "category": "disclosure", "confidence": "high",
        "description": "The X-Powered-By header discloses the backend technology.",
        "evidence": {"x-powered-by": "PHP/8.1"},
        "remediation": "Remove the X-Powered-By header.",
        "references": [],
    },
    {
        "fingerprint": "llm:cookie-missing-httponly",
        "title": "Cookie missing the HttpOnly flag",
        "severity": "low", "category": "cookies", "confidence": "high",
        "description": "Cookie(s) sessionid were observed without the HttpOnly flag.",
        "evidence": {"cookies": [{"name": "sessionid", "httpOnly": False}]},
        "remediation": "Set the HttpOnly flag on session cookies.",
        "references": [],
    },
    {
        "fingerprint": "llm:admin-path-exposed",
        "title": "Administrative path disclosed by robots.txt is reachable",
        "severity": "high", "category": "exposure", "confidence": "high",
        "description": "robots.txt disclosed /admin and an agent sandbox probe returned HTTP 200.",
        "evidence": {"path": "/admin", "statusCode": 200},
        "remediation": "Remove sensitive paths from robots.txt and require authentication on /admin.",
        "references": [],
    },
]


def _fake_findings(server: Any, user: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    override = getattr(server, "agent_findings_override", None)
    if override is not None:
        return f"LLM agents returned {len(override)} configured finding(s).", list(override)
    target = user.get("target") or {}
    base_url = str(target.get("url") or "http://127.0.0.1/")
    findings: list[dict[str, Any]] = []
    for template in DEFAULT_FINDING_TEMPLATES:
        item = dict(template)
        item["location"] = base_url.rstrip("/") + "/admin" if item["fingerprint"] == "llm:admin-path-exposed" else base_url
        item["references"] = list(template.get("references") or [])
        findings.append(item)
    return f"LLM agents recorded {len(findings)} evidence-backed finding(s).", findings


def _mcp_call(action: str, *, input: str = "") -> dict[str, Any]:
    return {"action": action, "input": input}


def _sandbox_cmd(command: str, timeout_seconds: int = 60) -> dict[str, Any]:
    return {"command": command, "timeoutSeconds": timeout_seconds}


def _empty_agent_step(thought: str = "") -> dict[str, Any]:
    return {"thought": thought, "spawn": [], "mcp": [], "sandbox": [], "findings": [],
            "done": False, "summary": ""}


def _fake_agent(server: Any, user: dict[str, Any]) -> dict[str, Any]:
    mode = getattr(server, "agent_mode", "default")
    agent = user.get("agent") or {}
    name = str(agent.get("name") or "")
    is_root = bool(agent.get("isRoot")) or agent.get("parentId") in (None, "")
    step = int(user.get("agentStep") or 1)
    target = user.get("target") or {}
    base = str(target.get("url") or "http://127.0.0.1/")
    parts = urlsplit(base)
    origin = f"{parts.scheme}://{parts.netloc}"
    if user.get("finalStep"):
        if mode == "never_done":
            return {"findings": [], "done": False, "summary": ""}
        if mode == "missing_done_finalize":
            return {"summary": "Finalized without an explicit done field.", "findings": []}
        return {"findings": [], "done": True, "summary": "Finalized within the step limit."}

    # Coverage gap agents dispatched by the engine after an incomplete evaluation.
    if name.startswith("gap-"):
        coverage = user.get("coverage") or {}
        tracked = [a for a in (coverage.get("assets") or [])
                   if isinstance(a, dict) and a.get("asset")]
        if step == 1:
            out = _empty_agent_step("Pick a tool with the MCP and verify the assigned gap asset in the sandbox.")
            out["mcp"] = [_mcp_call("check_installed", input="curl")]
            out["sandbox"] = [_sandbox_cmd(
                f"curl -sS -o /dev/null -w '%{{http_code}}' {origin}/robots.txt", 30)]
            return out
        out = _empty_agent_step("Gap verification finished with recorded sandbox evidence.")
        out.update({
            "done": True,
            "summary": "Closed the assigned coverage gap using recorded sandbox output.",
            "coverage": [{
                "asset": a["asset"],
                "type": a.get("type") or "host",
                "status": "covered",
                "checks": "Sandbox probe output recorded for this asset.",
            } for a in tracked],
        })
        return out

    if mode == "message_probe" and is_root:
        if step == 1:
            out = _empty_agent_step("Spawn two agents and start a conversation through main.")
            out["spawn"] = [
                {"name": "talker-1", "role": "communicator",
                 "objective": "Share findings with talker-2 through main."},
                {"name": "talker-2", "role": "responder",
                 "objective": "Acknowledge the message from talker-1."},
            ]
            out["messages"] = [{"to": "talker-1", "message": "Coordinate with talker-2 via main."}]
            out["mcp"] = [_mcp_call("check_installed", input="curl")]
            out["sandbox"] = [_sandbox_cmd("echo root-msg", 10)]
            return out
        out = _empty_agent_step("Read messages and finish.")
        out.update({"done": True, "summary": "Message exchange finished."})
        return out

    if mode == "message_probe" and name == "talker-1":
        out = _empty_agent_step("Send findings to talker-2 through main.")
        out["messages"] = [{"to": "talker-2", "message": "Talker-1 findings: target ready."}]
        out.update({"done": True, "summary": "Talker-1 sent its message."})
        return out

    if mode == "message_probe" and name == "talker-2":
        inbox = user.get("inboxMessages") or []
        got = "; ".join(str(m.get("message") or "") for m in inbox)
        out = _empty_agent_step("Acknowledge message to main.")
        out["messages"] = [{"to": "main", "message": f"Talker-2 received: {got}"}]
        out.update({"done": True, "summary": f"Talker-2 saw: {got}"})
        return out

    if mode == "skill_probe" and is_root:
        if step == 1:
            out = _empty_agent_step("Search for a relevant skill and load it.")
            out["skills"] = [
                {"action": "search", "input": "sql injection"},
                {"action": "load", "input": "demo-skill"},
            ]
            return out
        out = _empty_agent_step("Skill loaded.")
        out.update({"done": True, "summary": "Searched and loaded a skill."})
        return out

    if mode == "missing_done_probe" and is_root:
        if step == 1:
            finding = dict(DEFAULT_FINDING_TEMPLATES[0])
            finding["location"] = base
            finding["references"] = list(finding.get("references") or [])
            return {
                "thought": "Return a finding while omitting done and the tool arrays.",
                "findings": [finding],
            }
        out = _empty_agent_step("Recovered from the missing done field.")
        out.update({"done": True, "summary": "Recovered from missing done field."})
        return out

    if mode == "missing_done_finalize":
        return _empty_agent_step("Wait for the finalize turn.")

    if mode == "binary_output_probe" and is_root:
        if step == 1:
            out = _empty_agent_step("Run a command that emits non-UTF-8 bytes.")
            out["sandbox"] = [_sandbox_cmd("printf 'ok\\370\\n'", 10)]
            return out
        out = _empty_agent_step("Binary output handled.")
        out.update({"done": True, "summary": "Handled non-UTF-8 sandbox output."})
        return out

    if mode == "operator_task_probe":
        tasks = user.get("operatorTasks") or []
        if tasks:
            out = _empty_agent_step("Execute the operator-assigned task.")
            out["sandbox"] = [_sandbox_cmd("echo operator-task-executed", 10)]
            if is_root:
                finding = dict(DEFAULT_FINDING_TEMPLATES[0])
                finding["fingerprint"] = "llm:operator-task-result"
                finding["title"] = "Operator task verification finding"
                finding["location"] = base
                finding["references"] = list(finding.get("references") or [])
                out["findings"] = [finding]
            out.update({
                "done": True,
                "summary": f"Operator task executed: {tasks[-1].get('message')}",
            })
            return out
        if is_root and step == 1:
            out = _empty_agent_step("Wait briefly for an operator-assigned task.")
            out["sandbox"] = [_sandbox_cmd("sleep 1.5; echo awaiting-operator-task", 15)]
            return out
        out = _empty_agent_step("No operator task received.")
        out.update({"done": True, "summary": "No operator task received."})
        return out

    if mode == "extra_tool_probe" and is_root:
        if step == 1:
            bad_finding = {
                "fingerprint": "llm:invalid-severity", "title": "Finding with invalid severity",
                "severity": "urgent", "category": "test", "confidence": "high",
                "description": "Invalid severity should be normalized, not abort the run.",
                "location": base, "evidence": "observed", "remediation": "none", "references": [],
            }
            out = _empty_agent_step("Use an extra MCP tool with raw string input and malformed items.")
            out["mcp"] = [
                {"action": "browser_evaluate", "input": "() => document.cookie"},
                {"action": "browser_evaluate", "input": ""},
                {"action": "unknown_tool_xyz", "input": "ignored"},
                {"action": "check_installed", "input": ""},
            ]
            out["sandbox"] = [{"timeoutSeconds": 10}]
            out["findings"] = [bad_finding]
            out["knowledge"] = [{"kind": "note"}, {"kind": "asset", "name": "api.lab.test", "note": "valid item"}]
            out["skills"] = [{"action": "load", "input": ""}]
            return out
        out = _empty_agent_step("Malformed items were normalized and flow continued.")
        out.update({"done": True, "summary": "Recovered from malformed tool calls."})
        return out

    if mode == "mcp_runtime_error_probe" and is_root:
        if step == 1:
            out = _empty_agent_step("Call a tool that returns an MCP error, then continue.")
            out["mcp"] = [{"action": "browser_evaluate", "input": "() => fail"}]
            return out
        out = _empty_agent_step("Continued after the MCP error.")
        out.update({"done": True, "summary": "Continued after MCP tool error."})
        return out

    if mode == "multi_mcp_probe" and is_root:
        if step == 1:
            out = _empty_agent_step("Call the browser and MITM Studio MCP servers.")
            out["mcp"] = [
                _mcp_call("check_installed", input="curl"),
                {"action": "browser_navigate", "input": "https://example.test/playwright"},
                {"action": "navigate_page", "input": "{\"pageId\":1,\"url\":\"https://example.test/devtools\"}"},
                {"action": "mitm_studio", "input": "{\"action\":\"status\"}"},
            ]
            out["sandbox"] = [_sandbox_cmd("echo multi-mcp", 10)]
            return out
        out = _empty_agent_step("All extra MCP servers were called.")
        out.update({"done": True, "summary": "Used tool-enforcer and multiple extra MCP servers."})
        return out

    if mode == "knowledge_probe" and is_root:
        if step == 1:
            out = _empty_agent_step("Use skills and record knowledge across multiple graph boards.")
            out["skills"] = [
                {"action": "search", "input": "web api sql injection"},
                {"action": "load", "input": "demo-skill"},
            ]
            out["knowledge"] = [
                {"graph": "knowledge", "kind": "asset", "key": "api.lab.test",
                 "name": "api.lab.test", "note": "Discovered API host", "confidence": "high"},
                {"graph": "knowledge", "kind": "endpoint", "key": "/api/v1",
                 "name": "/api/v1", "note": "API endpoint exposed by the host"},
                {"graph": "attack-surface", "kind": "service", "key": "http|lab",
                 "name": "HTTP service", "note": "Port 80 service"},
                {"graph": "cloud", "kind": "bucket", "key": "lab-assets",
                 "name": "lab-assets", "note": "Public bucket candidate"},
            ]
            out["links"] = [
                {"graph": "knowledge", "from": "api.lab.test", "fromKind": "asset",
                 "relation": "serves", "to": "/api/v1", "toKind": "endpoint"},
                {"graph": "attack-surface", "from": "target", "fromKind": "target",
                 "relation": "has_service", "to": "HTTP service", "toKind": "service"},
                {"graph": "cloud", "from": "target", "fromKind": "target",
                 "relation": "owns", "to": "lab-assets", "toKind": "bucket"},
            ]
            finding = dict(DEFAULT_FINDING_TEMPLATES[0])
            finding["location"] = base
            finding["references"] = list(finding.get("references") or [])
            out["findings"] = [finding]
            return out
        out = _empty_agent_step("Knowledge recorded.")
        out.update({"done": True, "summary": "Used skills and recorded knowledge across multiple graphs."})
        return out

    if mode == "mitm_probe" and is_root:
        if step == 1:
            out = _empty_agent_step("Use both MCP servers and delegate a worker.")
            out["mcp"] = [
                _mcp_call("recommend_tool", input="choose the best tool for web assessment"),
                {"action": "mitm_studio",
                 "input": "{\"action\":\"send\",\"payload\":{\"method\":\"GET\",\"url\":\"http://example.test/\"}}"},
            ]
            out["sandbox"] = [_sandbox_cmd("echo mitm-root", 10)]
            out["spawn"] = [{"name": "mitm-worker", "role": "worker",
                             "objective": "Run a sandbox check and report back."}]
            return out
        out = _empty_agent_step("Done.")
        out.update({"done": True, "summary": "Tool-enforcer and MITM Studio MCP used."})
        return out

    if mode == "mitm_probe" and name == "mitm-worker":
        if step == 1:
            out = _empty_agent_step("Run a sandbox check.")
            out["mcp"] = [_mcp_call("check_installed", input="curl")]
            out["sandbox"] = [_sandbox_cmd("echo mitm-worker", 10)]
            return out
        out = _empty_agent_step("Worker done.")
        out.update({"done": True, "summary": "Worker completed."})
        return out

    if mode == "parallel_probe" and is_root:
        if step == 1:
            out = _empty_agent_step("Spawn four workers to probe concurrently and bound them by maxParallelAgents.")
            out["spawn"] = [{
                "name": f"par-{i}", "role": f"parallel specialist {i}",
                "objective": f"Probe assigned slice {i} in your own sandbox.",
            } for i in range(1, 5)]
            return out
        summary, findings = _fake_findings(server, user)
        out = _empty_agent_step("All parallel workers finished; record supported findings.")
        out.update({"done": True, "summary": f"Parallel workers completed; {summary}", "findings": findings})
        return out

    if mode == "parallel_probe" and name.startswith("par-"):
        if step == 1:
            with server.agent_lock:
                server.active_agents += 1
                server.max_active_agents = max(server.max_active_agents, server.active_agents)
            try:
                time.sleep(0.45)
            finally:
                with server.agent_lock:
                    server.active_agents -= 1
            out = _empty_agent_step("Run the assigned probe in my own sandbox.")
            out["mcp"] = [_mcp_call("check_installed", input="curl")]
            out["sandbox"] = [_sandbox_cmd(f"echo {name}-ok", 10)]
            return out
        out = _empty_agent_step("Parallel worker done.")
        out.update({"done": True, "summary": f"{name} completed its parallel probe."})
        return out

    if mode == "eager_spawn" and is_root:
        if step == 1:
            out = _empty_agent_step("Start two workers immediately while I run my own sandbox probe.")
            out["mcp"] = [_mcp_call("recommend_tool", input="map web application surface")]
            out["sandbox"] = [_sandbox_cmd("sleep 4; echo parent-probe-done", 15)]
            out["spawn"] = [{
                "name": f"eager-{i}", "role": f"eager worker {i}",
                "objective": "Finish your quick task right away.",
            } for i in (1, 2)]
            return out
        out = _empty_agent_step("Workers and my own probe are complete.")
        out.update({"done": True, "summary": "Eager spawn verification finished."})
        return out

    if mode == "eager_spawn" and name.startswith("eager-"):
        out = _empty_agent_step("Quick worker task finished immediately.")
        out.update({"done": True, "summary": f"{name} finished its task."})
        return out

    if mode == "late_spawn" and is_root:
        if step == 1:
            out = _empty_agent_step(
                "Consult the MCP and probe the base page before deciding whether delegation is useful.")
            out["mcp"] = [_mcp_call("recommend_tool", input="map web application surface")]
            out["sandbox"] = [_sandbox_cmd(f"curl -sS -o /dev/null -w '%{{http_code}}' {origin}/", 30)]
            return out
        if step == 2:
            out = _empty_agent_step(
                "The evidence shows a distinct follow-up task, so spawn a focused child now, not on turn one.")
            out["spawn"] = [{
                "name": "late-delegate", "role": "follow-up verifier",
                "objective": "Verify robots.txt and the security.txt policy path in your own sandbox.",
            }]
            return out
        summary, findings = _fake_findings(server, user)
        out = _empty_agent_step("The late-spawned child returned results; record supported findings and finish.")
        out.update({"done": True, "summary": f"Late delegation finished; {summary}", "findings": findings})
        return out

    if mode == "long_runner" and is_root:
        if step == 1:
            out = _empty_agent_step("Start the long run: consult the MCP, probe the base page and delegate a worker.")
            out["mcp"] = [_mcp_call("recommend_tool", input="map web application surface")]
            out["sandbox"] = [_sandbox_cmd("echo root-turn-1", 10)]
            out["spawn"] = [{
                "name": "long-worker", "role": "long-run verifier",
                "objective": "Verify the discovery files in your sandbox and report back.",
            }]
            return out
        if step <= 4:
            out = _empty_agent_step(f"Continue scoped probing on turn {step}; the run must not stop at four steps.")
            out["sandbox"] = [_sandbox_cmd(f"echo root-turn-{step}", 10)]
            return out
        summary, findings = _fake_findings(server, user)
        out = _empty_agent_step("Five root turns completed without hitting a fixed step cutoff; record findings.")
        out["sandbox"] = [_sandbox_cmd("echo root-turn-5", 10)]
        out.update({"done": True, "summary": f"Long run completed across five turns; {summary}",
                    "findings": findings})
        return out

    if name == "late-delegate":
        if step == 1:
            out = _empty_agent_step("Select a tool via the MCP and check the discovery files in the sandbox.")
            out["mcp"] = [_mcp_call("check_installed", input="curl")]
            out["sandbox"] = [_sandbox_cmd(
                f"curl -sS {origin}/robots.txt >/dev/null; "
                f"curl -sS {origin}/.well-known/security.txt >/dev/null; echo late-delegate-ok", 30)]
            return out
        out = _empty_agent_step("Follow-up verification done.")
        out.update({"done": True, "summary": "Verified the discovery files in the sandbox."})
        return out

    if name == "long-worker":
        if step == 1:
            out = _empty_agent_step("Select a tool via the MCP and probe robots.txt in the sandbox.")
            out["mcp"] = [_mcp_call("check_installed", input="curl")]
            out["sandbox"] = [_sandbox_cmd(
                f"curl -sS -o /dev/null -w '%{{http_code}}' {origin}/robots.txt", 30)]
            return out
        out = _empty_agent_step("Long-run worker done.")
        out.update({"done": True, "summary": "Probed robots.txt while the root continued its long run."})
        return out
    slow_sandbox = bool(getattr(server, "slow_sandbox", False))
    sandbox_task_cmd = (f"curl -sSL {base} >/tmp/root.html; curl -sS {origin}/robots.txt >/tmp/robots.txt; "
                        f"curl -sS {origin}/.well-known/security.txt >/tmp/security.txt; "
                        f"curl -sS -X POST -d 'username=admin&password=admin' {origin}/login -o /tmp/login.html "
                        f"-w '%{{http_code}}'")

    if is_root:
        if mode == "empty_done" and step == 1:
            out = _empty_agent_step("Nothing to do.")
            out.update({"done": True, "summary": "Nothing to do."})
            return out
        if mode == "never_done":
            out = _empty_agent_step("Keep running a harmless sandbox command and never finish.")
            out["sandbox"] = [_sandbox_cmd("echo tick", 10)]
            return out
        if step <= 1:
            if mode == "no_spawn":
                out = _empty_agent_step("Consult the MCP and run a sandbox command without delegating.")
                out["mcp"] = [_mcp_call("recommend_tool", input="map web application security headers")]
                out["sandbox"] = [_sandbox_cmd("echo direct-agent-run", 10)]
                return out
            if mode == "lazy":
                out = _empty_agent_step("Delegate to a lazy worker that does nothing.")
                out["spawn"] = [{"name": "lazy-worker", "role": "lazy",
                                 "objective": "Wait without consulting the MCP or running any command."}]
                return out
            if mode == "spawn_chain":
                out = _empty_agent_step("Start a nested agent chain.")
                out["spawn"] = [{"name": "chain-worker-1", "role": "chain-prober",
                                 "objective": "Delegate deeper until the runtime depth guard is reached."}]
                return out
            out = _empty_agent_step(
                "First turn: delegate reconnaissance to specialist child agents with their own sandboxes."
            )
            out["spawn"] = [
                {"name": "surface-mapper", "role": "surface-mapper",
                 "objective": "Use the tool-enforcer MCP to pick tools and map the base page, robots.txt, "
                              "security.txt and login form inside your sandbox."},
                {"name": "exposure-prober", "role": "exposure-prober",
                 "objective": "Review exposed paths and delegate the /admin check to a sub-agent."},
            ]
            return out
        thought = "Child agents returned results; review the evidence and record supported findings."
        if mode == "invalid_finding":
            bad = {
                "fingerprint": "llm:invalid-severity", "title": "Finding with invalid severity",
                "severity": "urgent", "category": "test", "confidence": "high",
                "description": "Invalid severity for validation testing.", "location": base,
                "evidence": "observed", "remediation": "none", "references": [],
            }
            out = _empty_agent_step(thought)
            out.update({"done": True, "summary": "Recorded an invalid finding.", "findings": [bad]})
            return out
        summary, findings = _fake_findings(server, user)
        if mode in ("lazy", "no_sandbox"):
            summary, findings = "No MCP/sandbox workflow completed.", []
        if mode == "duplicate_findings":
            shared = {
                "fingerprint": "llm:shared-observation",
                "title": "Shared observation recorded by two agents",
                "severity": "low", "category": "test", "confidence": "high",
                "description": "Recorded first by surface-mapper and again by the orchestrator.",
                "location": base, "evidence": {"observed": "shared"}, "remediation": "n/a",
                "references": [],
            }
            findings = list(findings) + [shared]
        out = _empty_agent_step(thought)
        out.update({
            "done": True, "summary": f"Recon orchestration finished; {summary}", "findings": findings,
        })
        return out

    if mode == "spawn_chain" and name.startswith("chain-worker"):
        if user.get("canSpawn") and step == 1:
            n = int(name.rsplit("-", 1)[-1]) + 1 if name.rsplit("-", 1)[-1].isdigit() else 1
            out = _empty_agent_step("Spawn a deeper child agent.")
            out["spawn"] = [{"name": f"chain-worker-{n}", "role": "chain-prober",
                             "objective": "Continue delegating until the depth guard blocks spawning."}]
            return out
        if step == 1:
            n = int(name.rsplit("-", 1)[-1]) + 1 if name.rsplit("-", 1)[-1].isdigit() else 1
            out = _empty_agent_step("Depth guard prevents more spawning; use the MCP and sandbox instead.")
            out["mcp"] = [_mcp_call("recommend_tool", input="map web application surface")]
            out["sandbox"] = [_sandbox_cmd(f"curl -sSL {base} >/dev/null; echo chain-leaf-ok", 30)]
            out["spawn"] = [{"name": f"chain-worker-{n}", "role": "chain-prober",
                             "objective": "This spawn is beyond the depth guard and must be rejected."}]
            return out
        out = _empty_agent_step("Chain leaf finished.")
        out.update({"done": True, "summary": "Chain leaf ran the MCP and sandbox and finished."})
        return out

    if name == "surface-mapper":
        if step == 1:
            out = _empty_agent_step("Choose a web mapping tool via the MCP and run it in the sandbox.")
            out["mcp"] = [_mcp_call("recommend_tool", input="map web application endpoints and discovery files")]
            if mode == "no_sandbox":
                return out
            command = "echo starting; sleep 30; echo finished" if slow_sandbox else sandbox_task_cmd
            out["sandbox"] = [_sandbox_cmd(command, 60 if slow_sandbox else 30)]
            if mode == "duplicate_findings":
                out["findings"] = [{
                    "fingerprint": "llm:shared-observation",
                    "title": "Shared observation recorded by two agents",
                    "severity": "low", "category": "test", "confidence": "high",
                    "description": "Recorded first by surface-mapper and again by the orchestrator.",
                    "location": base, "evidence": {"observed": "shared"}, "remediation": "n/a",
                    "references": [],
                }]
            return out
        out = _empty_agent_step("Surface mapping done.")
        out.update({"done": True, "summary": "Mapped the base page, robots.txt, security.txt and login form."})
        return out

    if name == "exposure-prober":
        if step == 1:
            out = _empty_agent_step("Choose an exposure-check tool via the MCP and delegate /admin.")
            out["mcp"] = [_mcp_call("recommend_tool", input="discover exposed web paths and admin panels")]
            out["spawn"] = [{"name": "admin-prober", "role": "path-prober",
                             "objective": "Check the /admin path disclosed by robots.txt in your sandbox."}]
            return out
        out = _empty_agent_step("Exposure review done.")
        out.update({"done": True, "summary": "Reviewed exposure paths; the spawned path-prober checked /admin."})
        return out

    if name == "admin-prober":
        if step == 1:
            out = _empty_agent_step("Select a tool with the MCP and probe /admin in the sandbox.")
            out["mcp"] = [_mcp_call("check_installed", input="curl")]
            if mode == "no_sandbox":
                return out
            out["sandbox"] = [_sandbox_cmd(f"curl -sS -o /dev/null -w '%{{http_code}}' {origin}/admin", 30)]
            return out
        out = _empty_agent_step("Admin path probe done.")
        out.update({"done": True, "summary": "Requested /admin in the sandbox and captured the response."})
        return out

    if name == "lazy-worker":
        out = _empty_agent_step("No tools needed.")
        out.update({"done": True, "summary": "Did nothing."})
        return out

    out = _empty_agent_step("Nothing further to do.")
    out.update({"done": True, "summary": "Finished."})
    return out


def _fake_coverage(server: Any, user: dict[str, Any]) -> dict[str, Any]:
    """Tool-free coverage self-evaluation used by the engine's coverage gate."""
    mode = getattr(server, "coverage_mode", "default")
    server.coverage_call_count = int(getattr(server, "coverage_call_count", 0)) + 1  # type: ignore[attr-defined]
    call_no = int(server.coverage_call_count)  # type: ignore[attr-defined]
    coverage = user.get("coverage") or {}
    scope_root = str(user.get("scopeRoot") or coverage.get("scopeRoot") or "scope")
    if mode == "decision_only":
        return {
            "coverageComplete": True,
            "coveragePercent": 100.0,
            "gaps": [],
            "summary": "All tracked assets are covered by recorded evidence.",
        }
    tracked = [a for a in (coverage.get("assets") or [])
               if isinstance(a, dict) and a.get("asset")]
    if not tracked:
        tracked = [{"asset": scope_root, "type": "host", "status": "discovered"}]
    covered_assets = [{
        "asset": a["asset"],
        "type": a.get("type") or ("host" if a["asset"] == scope_root else "subdomain"),
        "status": "covered",
        "checks": "Recorded sandbox probe output confirms this asset was checked.",
        "note": "Confirmed covered by the fake coverage evaluator.",
    } for a in tracked]
    incomplete = mode == "always_incomplete" or (mode == "gap_once" and call_no == 1)
    if not incomplete:
        return {
            "coverageComplete": True,
            "coveragePercent": 100.0,
            "assets": covered_assets,
            "gaps": [],
            "summary": (f"All {len(covered_assets)} tracked scope asset(s) under {scope_root} "
                        "are covered by recorded sandbox evidence."),
        }
    if mode == "always_incomplete":
        gap_text = f"Deep verification of {scope_root} remains incomplete (round {call_no})."
        next_action = f"Run another scoped sandbox verification against {scope_root} and record its output."
        role = "scope verification specialist"
        objective = f"Deep-verify {scope_root} in the sandbox and mark every tracked asset covered."
        percent = 0.0
    else:
        gap_text = f"Recorded checks do not yet cover {scope_root} with explicit verification evidence."
        next_action = f"Run a scoped sandbox probe against {scope_root} and mark the asset covered."
        role = "evaluator-directed gap closer"
        objective = f"Verify {scope_root} using a recorded sandbox probe, then declare it covered."
        percent = 50.0
    gap_assets = [{**a, "status": "gap",
                   "checks": "Coverage not yet confirmed by recorded sandbox evidence."}
                  for a in covered_assets]
    return {
        "coverageComplete": False,
        "coveragePercent": percent,
        "assets": gap_assets,
        "gaps": [{
            "asset": scope_root,
            "gap": gap_text,
            "nextAction": next_action,
            "suggestedRole": role,
            "suggestedObjective": objective,
        }],
        "summary": f"Coverage of {scope_root} is incomplete: {gap_text}",
    }


def _fake_report(server: Any, user: dict[str, Any]) -> dict[str, Any]:
    run = user.get("run") or {}
    findings = user.get("findings") or []
    targets = user.get("targets") or []
    agents = user.get("agents") or []
    steps = user.get("agentSteps") or []
    mcp_calls = user.get("mcpCalls") or []
    sandbox_calls = user.get("sandboxCommands") or []
    status = run.get("status")
    if findings:
        finding_text = "The LLM agents recorded: " + "; ".join(
            f"{f.get('id')} ({f.get('severity')}, {f.get('status')})" for f in findings[:10]
        ) + "."
    else:
        finding_text = "The LLM agents recorded no findings for this run."
    spawned = sum(1 for a in agents if a.get("parentId"))
    return {
        "executiveSummary": (
            f"Run {run.get('id')} finished with status {status}. The harness drove "
            f"{len(agents)} agent(s) ({spawned} spawned) through {len(mcp_calls)} MCP tool call(s) and "
            f"{len(sandbox_calls)} Docker sandbox command(s) across {len(targets)} target(s) and "
            f"recorded {run.get('findings')} finding(s) ({run.get('newFindings')} new)."
        ),
        "targetsNarrative": (
            f"The run covered {len(targets)} configured target(s), each covered by the always-signed "
            "Statement of Work (auto-applied)."
        ),
        "methodology": (
            "The configured LLM drove a multi-agent run: a root orchestrator agent spawned child "
            "agents, each agent chose security tools through the cybersecurity-tool-enforcer MCP "
            "server and executed them in its own Docker sandbox shell; the engine recorded the agent "
            "tree, MCP calls, sandbox commands and findings and assembled this report from that trace."
        ),
        "coverageNarrative": (
            f"{len(agents)} agent(s), {len(steps)} agent step(s), {len(mcp_calls)} MCP tool call(s) and "
            f"{len(sandbox_calls)} sandbox command(s) are recorded in the tables below."
        ),
        "findingsNarrative": finding_text,
        "controlsNarrative": (
            "The tables below list any security controls, technologies, cookies and referenced paths "
            "captured from findings and agent observations."
        ),
        "recommendations": [
            "Review the recorded findings and validate their impact before external reporting.",
            "Re-run the agentic recon after remediation to confirm the fixes.",
        ],
        "limitations": [
            "Only the agent-chosen MCP tools and sandbox commands were executed; the full attack surface may not be covered.",
            "Findings are LLM agent output based on sandbox tool results and require operator validation.",
        ],
    }


def _fake_ask(server: Any, user: dict[str, Any]) -> dict[str, Any]:
    ctx = user.get("runContext") or {}
    run = ctx.get("run") or {}
    agents = ctx.get("agents") or []
    findings = ctx.get("findings") or []
    progress = ctx.get("progress") or {}
    focus = user.get("focus") or {}
    question = str(user.get("question") or "").strip()
    agent_names = ", ".join(str(a.get("name") or "") for a in agents[:4] if a.get("name"))
    status = str(run.get("status") or "unknown")
    parts = [
        f"Run `{run.get('id', '?')}` is **{status}** with {len(agents)} recorded agent(s) "
        f"and {len(findings)} finding(s) in scope.",
    ]
    if agent_names:
        parts.append(f"Agents include: {agent_names}.")
    if progress.get("inProgress"):
        parts.append(
            f"The run is still live: {progress.get('failedActionCount', 0)} failed action(s) so far; "
            "recent actions and events are recorded in the trace."
        )
    if focus.get("agentName"):
        parts.append(f"Focus agent: {focus.get('agentName')}.")
    if ctx.get("report"):
        parts.append("A stored run report was available and included in the evidence.")
    if ctx.get("previousRuns"):
        parts.append("Earlier-run context was included for this target.")
    if question:
        parts.append(f"Question: {question[:160]}")
    citations = [f"run {run.get('id', '?')}", f"{len(findings)} finding(s)"]
    if progress.get("lastActionAt"):
        citations.append(f"last action {progress.get('lastActionAt')}")
    return {
        "answer": " ".join(parts),
        "citations": citations,
        "suggestedFollowUps": [
            "What is the current progress?",
            "What should be checked next?",
        ],
    }


def _request_kind(payload: dict[str, Any]) -> str:
    schema = payload.get("format")
    if isinstance(schema, dict):
        props = schema.get("properties") or {}
        if "cvssVector" in props and "title" in props and "summary" in props:
            return "vuln_report"
        if "suggestedFollowUps" in props and "citations" in props:
            return "ask"
        if "coverageComplete" in props:
            return "coverage"
        if "executiveSummary" in props:
            return "report"
        if "mcp" in props and "sandbox" in props and "spawn" in props:
            return "agent"
        if "ok" in props:
            return "test"
    messages = payload.get("messages") or []
    system = ""
    for message in messages:
        if isinstance(message, dict) and message.get("role") == "system":
            system = str(message.get("content") or "")
            break
    if "verifying a live LLM connection" in system:
        return "test"
    if "run analyst for the RedTeam Harness" in system:
        return "ask"
    if "coverage self-evaluation reviewer" in system:
        return "coverage"
    if "vulnerability report writer" in system:
        return "vuln_report"
    if "reporting analyst" in system:
        return "report"
    if "multi-agent" in system or "agent_step" in system:
        return "agent"
    return "unknown"


def _fake_vuln_report(server: Any, user: dict[str, Any]) -> dict[str, Any]:
    """Grounded per-finding vulnerability report used by the fake OpenAI/Ollama server."""
    override = getattr(server, "vuln_report_override", None)
    if override is not None:
        if callable(override):
            return override(user)
        return override
    finding = user.get("finding") or {}
    target = user.get("target") or {}
    screenshots = user.get("screenshots") or []
    actions = user.get("runActions") or []
    response_mode = str(user.get("responseMode") or "full")
    title = str(finding.get("title") or "Recorded finding")
    fid = str(finding.get("id") or "RT-UNKNOWN")
    target_id = str(finding.get("targetId") or target.get("id") or "")
    location = str(finding.get("location") or "")
    description = str(finding.get("description") or "")
    remediation = str(finding.get("remediation") or "Review and remediate the recorded issue.")
    references = finding.get("references") if isinstance(finding.get("references"), list) else []
    evidence = finding.get("evidence")
    severity = str(finding.get("severity") or "medium").strip().lower()
    vectors = {
        "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "low": "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
    }
    vector = vectors.get(severity, vectors["medium"])
    shot_count = len(screenshots)
    action_count = len(actions)
    affected_asset = str(target.get("url") or target.get("host") or target_id or "unknown asset")
    core = {
        "title": title,
        "summary": (
            f"Finding {fid} was recorded on {target_id or 'the target'} at "
            f"{location or 'the affected asset'}: {description[:220]}"
        ),
        "affectedAsset": affected_asset,
        "affectedLocation": location or affected_asset,
        "description": description or "No description was recorded.",
        "impact": f"The recorded severity is {severity}. {description[:300]}",
        "proofOfConcept": (
            "Recorded finding evidence supports this observation: "
            + json.dumps(evidence, ensure_ascii=False, default=str)[:500]
        ),
        "remediation": remediation,
        "cvssVector": vector,
    }
    if response_mode == "compact":
        return dict(core)
    core.update({
        # Deliberately wrong model-supplied values; production code must ignore them and
        # compute CVSS score/severity from cvssVector itself.
        "cvssScore": 0.0,
        "severity": "low",
        "stepsToReproduce": [
            f"Open the recorded location: {location or affected_asset}",
            f"Use the recorded evidence for {fid} within the authorized target scope.",
            "Observe the behavior described in the finding (recorded observation, not replayed by the reporter).",
        ],
        "references": [str(r) for r in references if isinstance(r, str)],
        "evidenceNotes": (
            f"{shot_count} verified screenshot(s) and {action_count} relevant recorded action(s) were supplied. "
            + ("Screenshots are backed by ProofFrame provenance." if shot_count else "No verified screenshot was attached.")
        ),
        "limitations": [
            "The narrative is grounded only in recorded harness data; live re-verification may require target credentials or state.",
        ],
    })
    return core


def _fake_response(server: Any, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
    user: dict[str, Any] = {}
    for message in payload.get("messages") or []:
        if isinstance(message, dict) and message.get("role") == "user":
            try:
                user = json.loads(str(message.get("content") or "{}"))
            except Exception:
                user = {}
            break
    if kind == "agent":
        return _fake_agent(server, user)
    if kind == "coverage":
        return _fake_coverage(server, user)
    if kind == "report":
        return _fake_report(server, user)
    if kind == "vuln_report":
        return _fake_vuln_report(server, user)
    if kind == "ask":
        return _fake_ask(server, user)
    if kind == "test":
        return {"ok": True, "message": "fake LLM connection ok"}
    return {"ok": True, "message": "unknown request"}


def _default_vendor_usage() -> dict[str, Any]:
    return {
        "usage": {
            "rolling": {"status": "ok", "percent": 16, "resetsAt": "2026-12-22T06:20:01.000Z"},
            "weekly": {"status": "ok", "percent": 18, "resetsAt": "2026-12-28T00:00:00.000Z"},
            "monthly": {"status": "ok", "percent": 93, "resetsAt": "2027-01-08T04:45:29.000Z"},
        }
    }


def _default_vendor_models() -> dict[str, Any]:
    return {
        "data": [{
            "id": "deepseek-v4.1-flash",
            "name": "DeepSeek V4.1 Flash 1214",
            "cost": {
                "text": {
                    "input": {"price": 0.15, "cache": {"read": 0.003}},
                    "output": {"price": 0.6},
                },
            },
            "go": {"monthly_usage": {"go": 100, "go-plus": 200, "go-teams": 105}},
        }]
    }


class _FakeLLMHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: Any) -> None:
        pass

    def _send(self, status: int, body: bytes, content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        server = self.server
        path = self.path.split("?", 1)[0]
        if hasattr(server, "get_calls"):
            server.get_calls.append(self.path)  # type: ignore[attr-defined]
        if path.endswith("/usage"):
            self._send(200, json.dumps(getattr(server, "vendor_usage", _default_vendor_usage())).encode())
            return
        if path.endswith("/models"):
            self._send(200, json.dumps(getattr(server, "vendor_models", _default_vendor_models())).encode())
            return
        self._send(404, b'{"error":"not found"}')

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {}
        server = self.server
        kind = _request_kind(payload)
        server.calls.append({  # type: ignore[attr-defined]
            "path": self.path,
            "kind": kind,
            "payload": payload,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        })
        final_step = False
        for _msg in payload.get("messages") or []:
            if isinstance(_msg, dict) and _msg.get("role") == "user":
                try:
                    final_step = bool(json.loads(str(_msg.get("content") or "{}")).get("finalStep"))
                except Exception:
                    final_step = False
                break
        mode = (server.fail or {}).get(kind) or (server.fail or {}).get("all")  # type: ignore[attr-defined]
        mode_key_prefix = kind
        if mode is None and kind == "agent" and final_step:
            mode = getattr(server, "finalize_fail_mode", None)
            mode_key_prefix = "agent:finalize"
        if mode and (mode.endswith("_once") or mode.endswith("_twice")):
            twice = mode.endswith("_twice")
            base_mode = mode[: -len("_twice")] if twice else mode[: -len("_once")]
            limit = 2 if twice else 1
            key = f"{mode_key_prefix}:{base_mode}"
            with server.fail_lock:  # type: ignore[attr-defined]
                seen = server.fail_seen.get(key, 0)  # type: ignore[attr-defined]
                server.fail_seen[key] = seen + 1  # type: ignore[attr-defined]
            mode = base_mode if seen < limit else None
        if mode == "http_error":
            auth = self.headers.get("Authorization") or self.headers.get("x-api-key") or ""
            body = json.dumps({"error": {"message": f"upstream rejected credential: {auth}"}}).encode()
            self._send(500, body)
            return
        finish_reason = "stop"
        if mode == "empty":
            content = ""
        elif mode == "invalid":
            content = "this is not valid json"
        elif mode == "truncated":
            content = '{"thought": "The response was cut off before the JSON object closed'
            finish_reason = "length"
        elif mode == "partial":
            content = json.dumps({"executiveSummary": "partial response only"})
        else:
            content = json.dumps(_fake_response(server, kind, payload), ensure_ascii=False)
        if self.path.endswith("/api/chat"):
            body = json.dumps({
                "model": payload.get("model") or "fake-ollama",
                "message": {"role": "assistant", "content": content},
                "done": True,
                "done_reason": finish_reason,
                "prompt_eval_count": 12,
                "eval_count": 34,
            }).encode()
        else:
            usage = getattr(server, "usage_override", None) or {
                "prompt_tokens": 12, "completion_tokens": 34, "total_tokens": 46,
            }
            body = json.dumps({
                "id": "chatcmpl-fake",
                "object": "chat.completion",
                "model": payload.get("model") or "fake-llm",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": content},
                    "finish_reason": finish_reason,
                }],
                "usage": usage,
            }).encode()
        self._send(200, body)


class FakeLLM:
    """A real local HTTP server that behaves like an OpenAI-compatible or Ollama LLM."""

    def __init__(self) -> None:
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _FakeLLMHandler)
        self.httpd.fail = {}  # type: ignore[attr-defined]
        self.httpd.finalize_fail_mode = None  # type: ignore[attr-defined]
        self.httpd.fail_seen = {}  # type: ignore[attr-defined]
        self.httpd.fail_lock = threading.Lock()  # type: ignore[attr-defined]
        self.httpd.agent_mode = "default"  # type: ignore[attr-defined]
        self.httpd.coverage_mode = "default"  # type: ignore[attr-defined]
        self.httpd.coverage_call_count = 0  # type: ignore[attr-defined]
        self.httpd.agent_lock = threading.Lock()  # type: ignore[attr-defined]
        self.httpd.active_agents = 0  # type: ignore[attr-defined]
        self.httpd.max_active_agents = 0  # type: ignore[attr-defined]
        self.httpd.slow_sandbox = False  # type: ignore[attr-defined]
        self.httpd.agent_findings_override = None  # type: ignore[attr-defined]
        self.httpd.vuln_report_override = None  # type: ignore[attr-defined]
        self.httpd.calls = []  # type: ignore[attr-defined]
        self.httpd.get_calls = []  # type: ignore[attr-defined]
        self.httpd.usage_override = None  # type: ignore[attr-defined]
        self.httpd.vendor_usage = _default_vendor_usage()  # type: ignore[attr-defined]
        self.httpd.vendor_models = _default_vendor_models()  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{int(self.httpd.server_address[1])}"

    @property
    def calls(self) -> list[dict[str, Any]]:
        return list(self.httpd.calls)  # type: ignore[attr-defined]

    @property
    def coverage_mode(self) -> str:
        return str(self.httpd.coverage_mode)  # type: ignore[attr-defined]

    @coverage_mode.setter
    def coverage_mode(self, value: str) -> None:
        self.httpd.coverage_mode = value  # type: ignore[attr-defined]

    @property
    def finalize_fail_mode(self) -> str | None:
        return getattr(self.httpd, "finalize_fail_mode", None)

    @finalize_fail_mode.setter
    def finalize_fail_mode(self, value: str | None) -> None:
        self.httpd.finalize_fail_mode = value  # type: ignore[attr-defined]

    @property
    def coverage_call_count(self) -> int:
        return int(self.httpd.coverage_call_count)  # type: ignore[attr-defined]

    @property
    def vuln_report_override(self) -> Any:
        return getattr(self.httpd, "vuln_report_override", None)

    @vuln_report_override.setter
    def vuln_report_override(self, value: Any) -> None:
        self.httpd.vuln_report_override = value  # type: ignore[attr-defined]

    def fail(self, kind: str, mode: str = "http_error") -> None:
        self.httpd.fail[kind] = mode  # type: ignore[attr-defined]

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


@pytest.fixture
def fake_llm():
    server = FakeLLM()
    try:
        yield server
    finally:
        server.close()


# --------------------------------------------------------------------------- config / app helpers
def base_config_data(llm_url: str | None = None, **overrides: Any) -> dict[str, Any]:
    llm_overrides = dict(overrides.pop("llm", {}) or {})
    llm: dict[str, Any] = {
        "provider": "openai-compatible",
        "baseUrl": (llm_url.rstrip("/") + "/v1") if llm_url else "http://127.0.0.1:9/v1",
        "model": "fake-llm",
        "apiKeyFile": "secrets/llm.key",
        "apiKeyEnv": "REDTEAM_TEST_LLM_KEY",
        "timeoutSeconds": 20.0,
    }
    llm.update(llm_overrides)
    data: dict[str, Any] = {
        "version": 1,
        "name": "RedTeam Harness",
        "phase": 1,
        "dataDir": "./data",
        "llm": llm,
        "targets": [],
    }
    data.update(overrides)
    return data


def target_payload(target_id: str, url: str, **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": target_id,
        "kind": "web",
        "url": url,
        "description": "Local test lab",
        "tags": ["lab", "test"],
    }
    payload.update(overrides)
    return payload


def write_config(tmp_path: Path, *, llm_url: str | None = None, **overrides: Any) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(base_config_data(llm_url=llm_url, **overrides), sort_keys=False), encoding="utf-8")
    return path


def write_key(tmp_path: Path, value: str = "sk-test-llm-key-123456") -> Path:
    secrets = tmp_path / "secrets"
    secrets.mkdir(parents=True, exist_ok=True)
    path = secrets / "llm.key"
    path.write_text(value, encoding="utf-8")
    path.chmod(0o600)
    return path


@pytest.fixture
def make_app(tmp_path: Path, fake_llm: FakeLLM):
    """Factory: writes a config file in tmp_path and builds the FastAPI app + TestClient."""
    from fastapi.testclient import TestClient
    from app.api import create_app

    clients: list[TestClient] = []

    def _make(*, config_overrides: dict[str, Any] | None = None, targets: list[dict[str, Any]] | None = None,
              secrets: dict[str, str] | None = None) -> tuple[TestClient, Any, Path]:
        overrides = dict(config_overrides or {})
        # Most integration tests assert deterministic event/request ordering; parallel execution
        # has dedicated tests that override maxParallelAgents explicitly.
        overrides["engine"] = {
            "maxParallelAgents": 1,
            **dict(overrides.get("engine") or {}),
        }
        if targets is not None:
            overrides["targets"] = targets
        cfg_path = write_config(tmp_path, llm_url=fake_llm.url, **overrides)
        cfg = load_config(cfg_path)
        for name, value in ({"llm.key": "sk-test-llm-key-123456"} if secrets is None else secrets).items():
            secrets_dir = tmp_path / "secrets"
            secrets_dir.mkdir(parents=True, exist_ok=True)
            p = secrets_dir / name
            p.write_text(value, encoding="utf-8")
            p.chmod(0o600)
        app = create_app(cfg)
        client = TestClient(app)
        client.__enter__()
        clients.append(client)
        return client, app, cfg_path

    try:
        yield _make
    finally:
        for c in clients:
            try:
                c.__exit__(None, None, None)
            except Exception:
                pass


def wait_for_status(client: Any, run_id: str, timeout: float = 20.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        res = client.get(f"/api/runs/{run_id}")
        assert res.status_code == 200
        last = res.json()["run"]
        if last["status"] in ("completed", "failed", "stopped"):
            return last
        time.sleep(0.05)
    raise AssertionError(f"run {run_id} did not finish within {timeout}s; last status={last.get('status')}")
