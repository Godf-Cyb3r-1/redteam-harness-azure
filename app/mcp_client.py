"""Minimal stdio client for MCP servers (default: the cybersecurity-tool-enforcer
server, or the command in ``REDTEAM_TOOL_ENFORCER_MCP``). Agents call the real MCP
server to discover/recommend/check/plan/verify tools, then execute the chosen tools
inside their own execution sandbox shell.
"""
from __future__ import annotations

import collections
import json
import os
import select
import shlex
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

DEFAULT_MCP_COMMAND = "/usr/local/bin/cyber-tool-enforcer-mcp"
MCP_TOOL_NAMES = (
    "environment_info",
    "list_categories",
    "list_tools",
    "search_tools",
    "recommend_tool",
    "get_tool",
    "compare_tools",
    "check_installed",
    "install_plan",
    "verify_install",
    "catalogue_stats",
)
# install_tool installs on the harness host; agents must select/plan with the MCP
# and run/install the chosen tool inside their own Docker sandbox instead.
AGENT_MCP_TOOLS = MCP_TOOL_NAMES
EXTRA_MCP_TOOL_NAMES = ("mitm_studio",)


class MCPError(Exception):
    """Raised when the tool-enforcer MCP server cannot be started or fails a request."""


def _command() -> list[str]:
    override = os.environ.get("REDTEAM_TOOL_ENFORCER_MCP", "").strip()
    if override:
        return shlex.split(override)
    return [DEFAULT_MCP_COMMAND]


class MCPClient:
    """Spawns the MCP server over stdio and forwards ``tools/list`` / ``tools/call``."""

    def __init__(self, command: list[str] | None = None, *, timeout: float = 45.0,
                 env: dict[str, str] | None = None):
        self.command = list(command or _command())
        self.timeout = float(timeout)
        self.env = dict(env or {})
        self._proc: subprocess.Popen[str] | None = None
        self._lock = threading.RLock()
        self._next_id = 0
        self._stderr: collections.deque[str] = collections.deque(maxlen=80)
        self._stderr_thread: threading.Thread | None = None
        self.server_info: dict[str, Any] = {}
        self.instructions: str = ""
        self.tools: list[dict[str, Any]] = []

    # ------------------------------------------------------------------ process lifecycle
    def _alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _drain_stderr(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            return
        try:
            for line in proc.stderr:
                text = str(line).strip()
                if text:
                    self._stderr.append(text[:500])
        except Exception:
            pass

    def _start_locked(self) -> None:
        if self._alive():
            return
        executable = self.command[0] if Path(self.command[0]).exists() else (shutil.which(self.command[0]) or "")
        if not executable:
            raise MCPError(f"Tool-enforcer MCP command not found: {self.command[0]}")
        argv = [executable, *self.command[1:]]
        proc_env = os.environ.copy()
        if self.env:
            proc_env.update(self.env)
        try:
            self._proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=proc_env,
            )
        except Exception as exc:
            raise MCPError(f"Could not start tool-enforcer MCP server: {type(exc).__name__}: {exc}") from None
        self._stderr.clear()
        self._stderr_thread = threading.Thread(target=self._drain_stderr, name="rt-mcp-stderr", daemon=True)
        self._stderr_thread.start()
        self._next_id = 0
        try:
            init = self._request_locked(
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "redteam-harness", "version": "0.1.0"},
                },
                timeout=min(20.0, self.timeout),
            )
            self.server_info = dict(init.get("serverInfo") or {})
            self.instructions = str(init.get("instructions") or "")
            self._notify_locked("notifications/initialized", {})
            listed = self._request_locked("tools/list", {}, timeout=min(20.0, self.timeout))
            self.tools = list(listed.get("tools") or [])
            if not self.tools:
                raise MCPError("Tool-enforcer MCP server returned no tools.")
        except Exception:
            self.stop()
            raise

    def start(self) -> None:
        with self._lock:
            self._start_locked()

    def stop(self) -> None:
        with self._lock:
            proc = self._proc
            self._proc = None
            if proc is None:
                return
            try:
                if proc.stdin:
                    proc.stdin.close()
            except Exception:
                pass
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except Exception:
                    pass

    def __enter__(self) -> "MCPClient":
        self.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.stop()

    # ------------------------------------------------------------------ JSON-RPC plumbing
    def _send_locked(self, payload: dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise MCPError("Tool-enforcer MCP server is not running.")
        try:
            proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
            proc.stdin.flush()
        except Exception as exc:
            raise MCPError(f"Failed writing to tool-enforcer MCP: {type(exc).__name__}: {exc}") from None

    def _notify_locked(self, method: str, params: dict[str, Any]) -> None:
        self._send_locked({"jsonrpc": "2.0", "method": method, "params": params})

    def _stderr_tail(self) -> str:
        tail = " | ".join(list(self._stderr)[-6:])
        return tail[:500]

    def _request_locked(self, method: str, params: dict[str, Any], *, timeout: float | None = None) -> dict[str, Any]:
        if not self._alive():
            raise MCPError(f"Tool-enforcer MCP server exited. {self._stderr_tail()}".strip())
        self._next_id += 1
        req_id = self._next_id
        self._send_locked({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params})
        proc = self._proc
        assert proc is not None and proc.stdout is not None
        deadline = time.monotonic() + float(timeout or self.timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise MCPError(f"MCP request '{method}' timed out after {timeout or self.timeout:g}s.")
            ready, _, _ = select.select([proc.stdout], [], [], min(remaining, 0.25))
            if not ready:
                if proc.poll() is not None:
                    raise MCPError(f"Tool-enforcer MCP server exited during '{method}': {self._stderr_tail()}")
                continue
            line = proc.stdout.readline()
            if line == "":
                if proc.poll() is not None:
                    raise MCPError(f"Tool-enforcer MCP server exited during '{method}': {self._stderr_tail()}")
                continue
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                # Ignore stray non-JSON stdout noise, keep waiting until deadline.
                continue
            if not isinstance(msg, dict):
                continue
            if msg.get("id") != req_id:
                continue
            if "error" in msg:
                err = msg.get("error") or {}
                message = err.get("message") if isinstance(err, dict) else str(err)
                raise MCPError(f"MCP error on '{method}': {message}")
            result = msg.get("result")
            return result if isinstance(result, dict) else {"result": result}

    # ------------------------------------------------------------------ public calls
    def list_tools(self) -> list[dict[str, Any]]:
        with self._lock:
            self._start_locked()
            return [self._tool_brief(t) for t in self.tools]

    @staticmethod
    def _tool_brief(tool: dict[str, Any]) -> dict[str, Any]:
        schema = tool.get("inputSchema")
        return {
            "name": str(tool.get("name") or ""),
            "description": str(tool.get("description") or "")[:400],
            "inputSchema": schema if isinstance(schema, dict) else {},
        }

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None,
                  *, timeout: float | None = None) -> dict[str, Any]:
        if name == "install_tool":
            wait = max(self.timeout, 180.0)
        else:
            wait = self.timeout
        with self._lock:
            self._start_locked()
            available = {str(t.get("name") or "") for t in self.tools}
            if name not in MCP_TOOL_NAMES and name not in available:
                raise MCPError(f"Unknown MCP tool '{name}'.")
            raw = self._request_locked("tools/call", {"name": name, "arguments": arguments or {}}, timeout=wait)
        is_error = bool(raw.get("isError"))
        texts: list[str] = []
        for item in raw.get("content") or []:
            if isinstance(item, dict) and item.get("type") == "text":
                texts.append(str(item.get("text") or ""))
        text = "\n".join(texts).strip()
        parsed: Any = None
        if text:
            try:
                parsed = json.loads(text)
            except Exception:
                parsed = None
        if parsed is None and isinstance(raw.get("structuredContent"), (dict, list)):
            parsed = raw.get("structuredContent")
        return {"isError": is_error, "text": text, "parsed": parsed}
