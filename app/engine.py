"""Background live-LLM multi-agent run engine.

One run can cover several configured targets. Every target is treated as covered by the
always-signed SoW; runs never reject a target for authorization or scope reasons.

Per target the engine starts a root orchestrator agent and hands control to the live LLM.
Agents are spawned dynamically by other agents through tool calls; every agent gets its
own LLM loop and the same tools:

  * spawn   — create child agents with a name, role and objective (recursive, depth-limited)
  * mcp     — call the cybersecurity-tool-enforcer MCP server to choose/check/plan/verify
              the best security tool for a task (no built-in recon/scanner tools exist)
  * sandbox — run shell commands inside the agent's own Docker sandbox container
  * findings— record evidence-backed findings (upserted by fingerprint, triage preserved)
  * done    — finish with a summary returned to the parent agent

There is no deterministic fallback: if the configured LLM, the tool-enforcer MCP or the
Docker sandbox fails, or the team never spawns an agent / never consults the MCP / never
runs a sandbox command, the target and run fail with the real error recorded in the
trace, events and report.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import threading
import time
from concurrent.futures import CancelledError, ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

from . import PHASE_NAME
from .config import AUTHORIZATION_BASIS, AppConfig, TargetConfig
from .db import Database
from .kg import BOARD_KEY, KNOWLEDGE_BOARD, KnowledgeGraph
from .llm import LLMClient, LLMError
from .mcp_client import AGENT_MCP_TOOLS, EXTRA_MCP_TOOL_NAMES, MCPClient, MCPError
from .report import generate_failure_report, generate_report
from .runcontext import brief_history, build_target_history
from .sandbox import AgentSandbox, SandboxError, sandbox_image
from .skills import SkillLibrary

MAX_SANDBOX_SECONDS = 300
MAX_MCP_HISTORY_CHARS = 3000
MAX_SANDBOX_HISTORY_CHARS = 3500
MAX_SKILL_HISTORY_CHARS = 9000
MAX_COVERAGE_ASSETS = 300
MAX_EXTRACTED_HOSTS_PER_COMMAND = 50
MAX_AGENT_STEP_TOKENS = 6000
MAX_AGENT_FINAL_TOKENS = 16000
MAX_AGENT_FINAL_COMPACT_TOKENS = 4000
_SEVERITIES = ("critical", "high", "medium", "low", "unknown")
_COVERAGE_TYPES = ("host", "subdomain", "vhost", "url", "path", "api", "port", "scope")
_COVERAGE_STATUSES = ("discovered", "in_progress", "covered", "gap")
_COVERAGE_TYPES_SET = frozenset(_COVERAGE_TYPES)
_COVERAGE_STATUSES_SET = frozenset(_COVERAGE_STATUSES)
_HOST_LIKE_TYPES = frozenset({"host", "subdomain", "vhost", "scope", "port"})
_SCOPE_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"((?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+"
    r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)"
    r"(?![A-Za-z0-9_-])"
)

_SPAWN_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "role": {"type": "string"},
        "objective": {"type": "string"},
    },
    "required": ["name", "role", "objective"],
    "additionalProperties": False,
}

_MCP_CALL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "action": {
            "type": "string",
            "description": (
                "Tool-enforcer actions (environment_info, list_categories, list_tools, "
                "search_tools, recommend_tool, get_tool, compare_tools, check_installed, "
                "install_plan, verify_install, catalogue_stats), or any tool name listed "
                "under extraMcpServers (for example mitm_studio, Playwright browser_* "
                "tools, Chrome DevTools tools)."
            ),
        },
        "input": {
            "type": "string",
            "description": (
                "Tool-enforcer actions: task text or catalogue tool id. "
                "Extra MCP tools: JSON object string of arguments, or the raw value "
                "(for example a URL or script). mitm_studio: JSON string like "
                "{\"action\":\"status\"} or {\"action\":\"send\",\"payload\":{...}}."
            ),
        },
        "server": {
            "type": "string",
            "description": (
                "Optional MCP server name from extraMcpServers (for example mitm-studio, "
                "playwright, chrome-devtools). Usually inferred from the tool name."
            ),
        },
    },
    "required": ["action", "input"],
    "additionalProperties": False,
}

_MESSAGE_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "to": {"type": "string", "description": "Agent name/id, main, parent, or all."},
        "message": {"type": "string"},
    },
    "required": ["to", "message"],
    "additionalProperties": False,
}

_SKILL_CALL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "action": {"type": "string", "enum": ["search", "load"]},
        "input": {"type": "string", "description": "Search query or exact skill id."},
    },
    "required": ["action", "input"],
    "additionalProperties": False,
}

_KNOWLEDGE_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "graph": {"type": "string", "description": "Board name: attack-surface, knowledge, or a custom graph name."},
        "kind": {"type": "string", "description": "Entity kind, e.g. asset, endpoint, service, port, technology, finding, agent, insight, note, technique, tool, credential-source."},
        "key": {"type": "string", "description": "Optional stable unique key; defaults to name. Reuse the existing key/name to extend a node instead of duplicating it."},
        "name": {"type": "string", "description": "Entity name as observed (host, URL/path, service, technology, artifact, insight…)."},
        "note": {"type": "string", "description": "Concise observation/fact learned, including what was tested and what it means."},
        "confidence": {"type": "string", "description": "Confidence in this observation (e.g. high, medium, low)."},
        "source": {"type": "string", "description": "Where the observation came from (agent/step, tool, URL, command, previous run)."},
        "evidence": {"type": "string", "description": "Optional short observed evidence excerpt (header/value, response fragment, command output) grounding this node."},
    },
    "required": ["kind", "name"],
    "additionalProperties": False,
}

_LINK_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "graph": {"type": "string", "description": "Board name; defaults to knowledge."},
        "from": {"type": "string", "description": "Source node key/name (or target id/host)."},
        "fromKind": {"type": "string", "description": "Optional source node kind."},
        "to": {"type": "string", "description": "Destination node key/name."},
        "toKind": {"type": "string", "description": "Optional destination node kind."},
        "relation": {"type": "string", "description": "Short relationship label such as serves, exposes, uses, discovered_from, tested_with, leads_to, blocked_by."},
        "note": {"type": "string", "description": "Why these nodes are related and any observed evidence."},
        "evidence": {"type": "string", "description": "Optional short evidence excerpt supporting the relation."},
    },
    "required": ["from", "to", "relation"],
    "additionalProperties": False,
}

_SANDBOX_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "command": {"type": "string"},
        "timeoutSeconds": {"type": "number"},
    },
    "required": ["command", "timeoutSeconds"],
    "additionalProperties": False,
}

_FINDING_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "fingerprint": {"type": "string"},
        "title": {"type": "string"},
        "severity": {"type": "string", "enum": list(_SEVERITIES)},
        "category": {"type": "string"},
        "confidence": {"type": "string"},
        "description": {"type": "string"},
        "location": {"type": "string"},
        "evidence": {"type": "string"},
        "remediation": {"type": "string"},
        "references": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["fingerprint", "title", "severity", "category", "confidence",
                 "description", "location", "evidence", "remediation", "references"],
    "additionalProperties": False,
}

_FINAL_FINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "fingerprint": {"type": "string"},
        "title": {"type": "string"},
        "severity": {"type": "string", "enum": list(_SEVERITIES)},
        "description": {"type": "string"},
        "location": {"type": "string"},
        "evidence": {"type": "string"},
    },
    "required": ["fingerprint", "title", "severity", "description", "location", "evidence"],
    "additionalProperties": False,
}

_COVERAGE_ITEM_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "asset": {"type": "string"},
        "type": {"type": "string", "enum": list(_COVERAGE_TYPES)},
        "status": {"type": "string", "enum": list(_COVERAGE_STATUSES)},
        "checks": {"type": "string"},
        "note": {"type": "string"},
    },
    "required": ["asset", "type", "status"],
    "additionalProperties": False,
}

_COVERAGE_GAP_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "asset": {"type": "string"},
        "gap": {"type": "string"},
        "nextAction": {"type": "string"},
        "suggestedRole": {"type": "string"},
        "suggestedObjective": {"type": "string"},
    },
    "required": ["asset", "gap", "nextAction"],
    "additionalProperties": False,
}

AGENT_FINAL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "findings": {"type": "array", "items": _FINAL_FINDING_SCHEMA},
        "summary": {"type": "string"},
        "done": {"type": "boolean"},
        "coverage": {"type": "array", "items": _COVERAGE_ITEM_SCHEMA},
        "messages": {"type": "array", "items": _MESSAGE_ITEM_SCHEMA},
        "knowledge": {"type": "array", "items": _KNOWLEDGE_ITEM_SCHEMA},
        "links": {"type": "array", "items": _LINK_ITEM_SCHEMA},
    },
    "required": ["findings", "summary", "done"],
    "additionalProperties": False,
}

# Compact fallback for the finalize turn when the full reply is truncated or invalid.
AGENT_FINAL_COMPACT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "findings": {"type": "array", "items": _FINAL_FINDING_SCHEMA},
        "summary": {"type": "string"},
        "done": {"type": "boolean"},
    },
    "required": ["summary", "done"],
    "additionalProperties": False,
}

AGENT_STEP_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "thought": {
            "type": "string",
            "description": (
                "Brief rationale for this step (one or two short sentences, at most about 600 "
                "characters). Do not put long chain-of-thought here; keep the JSON compact."
            ),
        },
        "spawn": {"type": "array", "items": _SPAWN_ITEM_SCHEMA},
        "mcp": {"type": "array", "items": _MCP_CALL_SCHEMA},
        "sandbox": {"type": "array", "items": _SANDBOX_ITEM_SCHEMA},
        "findings": {"type": "array", "items": _FINDING_ITEM_SCHEMA},
        "done": {"type": "boolean"},
        "summary": {"type": "string"},
        "coverage": {"type": "array", "items": _COVERAGE_ITEM_SCHEMA},
        "messages": {"type": "array", "items": _MESSAGE_ITEM_SCHEMA},
        "skills": {"type": "array", "items": _SKILL_CALL_SCHEMA},
        "knowledge": {"type": "array", "items": _KNOWLEDGE_ITEM_SCHEMA},
        "links": {"type": "array", "items": _LINK_ITEM_SCHEMA},
    },
    "required": ["thought", "spawn", "mcp", "sandbox", "findings", "done", "summary"],
    "additionalProperties": False,
}

_COVERAGE_REVIEW_ASSET_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "asset": {"type": "string"},
        "type": {"type": "string", "enum": list(_COVERAGE_TYPES)},
        "status": {"type": "string", "enum": list(_COVERAGE_STATUSES)},
        "checks": {"type": "string", "description": "Optional, one short sentence (max 120 chars)."},
    },
    "required": ["asset", "type", "status"],
    "additionalProperties": False,
}

# Compact coverage review: keep the reply tiny so long asset checklists cannot
# truncate the JSON at the model output limit. Assets are optional and only
# needed to add/update a specific tracked asset; when coverageComplete=true the
# engine marks all tracked ledger assets covered.
COVERAGE_REVIEW_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "coverageComplete": {"type": "boolean"},
        "coveragePercent": {"type": "number"},
        "assets": {"type": "array", "items": _COVERAGE_REVIEW_ASSET_SCHEMA},
        "gaps": {"type": "array", "items": _COVERAGE_GAP_SCHEMA},
        "summary": {"type": "string"},
    },
    "required": ["coverageComplete", "gaps", "summary"],
    "additionalProperties": False,
}

# Ultra-compact fallback used when the first review call is truncated/invalid.
COVERAGE_DECISION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "coverageComplete": {"type": "boolean"},
        "coveragePercent": {"type": "number"},
        "gaps": {"type": "array", "items": _COVERAGE_GAP_SCHEMA},
        "summary": {"type": "string"},
    },
    "required": ["coverageComplete", "gaps", "summary"],
    "additionalProperties": False,
}


class RunConflictError(Exception):
    """Raised when a run is requested while another run is still active."""


class _AgentStopped(Exception):
    """Raised internally when the operator stops the run."""


class _AgentFailed(Exception):
    """Raised internally when an agent cannot continue; the run fails with its message."""

    def __init__(self, message: str, *, agent: dict[str, Any] | None = None,
                 phase: str = "agent", emit_event: bool = True):
        super().__init__(message)
        self.message = message
        self.agent = agent
        self.phase = phase
        self.emit_event = emit_event


def _new_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"run-{stamp}-{secrets.token_hex(2)}"


def resolve_host(host: str, timeout: float = 3.0) -> dict[str, Any]:
    """Resolve a hostname with a hard timeout (used by the operator target-test endpoint)."""
    started = time.monotonic()
    result: dict[str, Any] = {"host": host, "addresses": [], "names": [], "error": None, "durationMs": 0}

    def work() -> None:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            addrs: list[str] = []
            for info in infos:
                addr = str(info[4][0])
                if addr not in addrs:
                    addrs.append(addr)
            result["addresses"] = addrs[:16]
            names: list[str] = []
            for addr in addrs[:2]:
                try:
                    name = socket.gethostbyaddr(addr)[0]
                    if name and name not in names:
                        names.append(name)
                except Exception:
                    pass
            result["names"] = names[:4]
        except Exception as exc:  # resolver failure is a recorded observation, not a crash
            result["error"] = f"{type(exc).__name__}: {exc}"[:240]

    worker = threading.Thread(target=work, name=f"dns-{host}", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        result["error"] = f"DNS lookup timed out after {timeout:g}s"
    result["durationMs"] = int((time.monotonic() - started) * 1000)
    return result


# --------------------------------------------------------------------------- LLM output validation
def _warn(warnings: list[str] | None, message: str) -> None:
    if warnings is not None and len(warnings) < 40:
        warnings.append(message)


def _normalize_findings(raw_findings: Any, *, owner: str = "LLM agent",
                        warnings: list[str] | None = None) -> list[dict[str, Any]]:
    if raw_findings is None:
        return []
    if not isinstance(raw_findings, list):
        _warn(warnings, f"{owner} response 'findings' was not an array; ignored.")
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for i, item in enumerate(raw_findings, start=1):
        if not isinstance(item, dict):
            _warn(warnings, f"{owner} finding #{i} was not a JSON object; skipped.")
            continue
        fingerprint = str(item.get("fingerprint") or "").strip()[:200]
        title = str(item.get("title") or "").strip()[:300]
        if not fingerprint:
            _warn(warnings, f"{owner} finding #{i} was missing a fingerprint; skipped.")
            continue
        if fingerprint in seen:
            continue
        if not title:
            _warn(warnings, f"{owner} finding #{i} was missing a title; skipped.")
            continue
        severity_raw = str(item.get("severity") or "").strip().lower()
        if severity_raw in _SEVERITIES:
            severity = severity_raw
        else:
            severity = "unknown"
            _warn(warnings, f"{owner} finding #{i} had invalid severity {severity_raw[:30]!r}; normalized to 'unknown'.")
        category = str(item.get("category") or "").strip()[:80] or "general"
        description = str(item.get("description") or "").strip()[:6000]
        location = str(item.get("location") or "").strip()[:600]
        remediation = str(item.get("remediation") or "").strip()[:4000]
        confidence = str(item.get("confidence") or "medium").strip().lower()[:20] or "medium"
        evidence_raw = item.get("evidence")
        if isinstance(evidence_raw, dict):
            evidence = evidence_raw
        elif isinstance(evidence_raw, list):
            evidence = {"observed": evidence_raw[:50]}
        elif evidence_raw is None:
            evidence = {}
        else:
            evidence = {"observed": str(evidence_raw)[:4000]}
        refs_raw = item.get("references")
        if refs_raw is None:
            references: list[str] = []
        elif isinstance(refs_raw, str):
            references = [refs_raw[:500]] if refs_raw.strip() else []
        elif isinstance(refs_raw, list):
            references = [str(x)[:500] for x in refs_raw if str(x).strip()][:20]
        else:
            references = [str(refs_raw)[:500]]
        seen.add(fingerprint)
        out.append({
            "fingerprint": fingerprint, "title": title, "severity": severity, "category": category,
            "confidence": confidence, "description": description, "location": location,
            "evidence": evidence, "remediation": remediation, "references": references,
        })
    return out


def _validate_skill_calls(raw_calls: Any, *, warnings: list[str] | None = None) -> list[dict[str, str]]:
    if raw_calls is None:
        return []
    if not isinstance(raw_calls, list):
        _warn(warnings, "LLM agent 'skills' was not an array; ignored.")
        return []
    out: list[dict[str, str]] = []
    for i, item in enumerate(raw_calls, start=1):
        if not isinstance(item, dict):
            _warn(warnings, f"LLM agent skill call #{i} was not a JSON object; skipped.")
            continue
        action = str(item.get("action") or "").strip().lower()
        if action not in ("search", "load"):
            _warn(warnings, f"LLM agent skill call #{i} had unsupported action {action[:30]!r}; skipped.")
            continue
        text = str(item.get("input") or item.get("query") or item.get("id") or "").strip()[:1000]
        if action == "load" and not text:
            _warn(warnings, f"LLM agent skill call #{i} 'load' was missing a skill id; skipped.")
            continue
        out.append({"action": action, "input": text})
    return out[:30]


def _validate_knowledge_items(raw_items: Any, *, warnings: list[str] | None = None) -> list[dict[str, Any]]:
    if raw_items is None:
        return []
    if not isinstance(raw_items, list):
        _warn(warnings, "LLM agent 'knowledge' was not an array; ignored.")
        return []
    out: list[dict[str, Any]] = []
    for i, item in enumerate(raw_items, start=1):
        if not isinstance(item, dict):
            _warn(warnings, f"LLM agent knowledge item #{i} was not a JSON object; skipped.")
            continue
        kind = str(item.get("kind") or "entity").strip().lower()[:60] or "entity"
        name = str(item.get("name") or item.get("key") or "").strip()[:300]
        if not name:
            _warn(warnings, f"LLM agent knowledge item #{i} was missing a name; skipped.")
            continue
        key = str(item.get("key") or name).strip()[:500] or name
        graph = str(item.get("graph") or "").strip().lower()[:40]
        props: dict[str, Any] = {}
        raw_props = item.get("properties")
        if isinstance(raw_props, dict):
            for k, v in list(raw_props.items())[:30]:
                if v is None or isinstance(v, (str, int, float, bool)):
                    props[str(k)[:80]] = v[:2000] if isinstance(v, str) else v
        for field in ("note", "confidence", "source", "evidence"):
            value = item.get(field)
            if value is not None and str(value).strip():
                limit = 2000 if field == "note" else (1200 if field == "evidence" else 120)
                props[field] = str(value).strip()[:limit]
        out.append({"graph": graph, "kind": kind, "key": key, "name": name, "properties": props})
    return out[:60]


def _validate_links(raw_links: Any, *, warnings: list[str] | None = None) -> list[dict[str, Any]]:
    if raw_links is None:
        return []
    if not isinstance(raw_links, list):
        _warn(warnings, "LLM agent 'links' was not an array; ignored.")
        return []
    out: list[dict[str, Any]] = []
    for i, item in enumerate(raw_links, start=1):
        if not isinstance(item, dict):
            _warn(warnings, f"LLM agent link #{i} was not a JSON object; skipped.")
            continue
        src = str(item.get("from") or item.get("source") or "").strip()[:500]
        dst = str(item.get("to") or item.get("target") or "").strip()[:500]
        if not src or not dst:
            _warn(warnings, f"LLM agent link #{i} was missing 'from'/'to'; skipped.")
            continue
        relation = str(item.get("relation") or "related_to").strip().lower()[:80] or "related_to"
        graph = str(item.get("graph") or "").strip().lower()[:40]
        props: dict[str, Any] = {}
        raw_props = item.get("properties")
        if isinstance(raw_props, dict):
            for k, v in list(raw_props.items())[:30]:
                if v is None or isinstance(v, (str, int, float, bool)):
                    props[str(k)[:80]] = v[:2000] if isinstance(v, str) else v
        for field in ("note", "evidence"):
            if item.get(field) is not None and str(item.get(field)).strip():
                props[field] = str(item.get(field)).strip()[:2000 if field == "note" else 1200]
        out.append({
            "graph": graph, "from": src, "fromKind": str(item.get("fromKind") or "entity").strip().lower()[:60],
            "to": dst, "toKind": str(item.get("toKind") or "entity").strip().lower()[:60],
            "relation": relation, "properties": props,
        })
    return out[:60]


def _normalize_messages(raw_messages: Any, *, owner: str = "LLM agent",
                        warnings: list[str] | None = None) -> list[dict[str, str]]:
    if raw_messages is None:
        return []
    if not isinstance(raw_messages, list):
        _warn(warnings, f"{owner} response 'messages' was not an array; ignored.")
        return []
    out: list[dict[str, str]] = []
    for i, item in enumerate(raw_messages, start=1):
        if not isinstance(item, dict):
            _warn(warnings, f"{owner} message #{i} was not a JSON object; skipped.")
            continue
        to = str(item.get("to") or "main").strip()[:160] or "main"
        message = str(item.get("message") or "").strip()[:4000]
        if not message:
            _warn(warnings, f"{owner} message #{i} was missing a message body; skipped.")
            continue
        out.append({"to": to, "message": message})
    return out[:50]


def _normalize_extra_tool_args(tool: str, raw: Any, schema: dict[str, Any] | None = None) -> dict[str, Any]:
    """Coerce an extra-MCP tool input into a JSON object of arguments.

    LLMs frequently send a raw string (a JS function, URL or JSON-encoded string) for
    extra MCP tools. Never fail the run over this: map the value onto the tool's schema
    property when possible, otherwise wrap it in a sensible object.
    """
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, list):
        return {"input": raw}
    if raw is None:
        return {}
    text = str(raw).strip()
    if not text:
        return {}
    parsed: Any = None
    try:
        parsed = json.loads(text)
    except Exception:
        parsed = None
    if isinstance(parsed, dict):
        return parsed
    if parsed is not None and not isinstance(parsed, str):
        return {"input": parsed}
    if isinstance(parsed, str) and parsed.strip() != text:
        text = parsed.strip()
    props = (schema or {}).get("properties") if isinstance(schema, dict) else None
    required = (schema or {}).get("required") if isinstance(schema, dict) else None
    prop_names = [str(k) for k in (props.keys() if isinstance(props, dict) else [])]
    required_names = [str(k) for k in (required if isinstance(required, list) else [])]

    def pick(*names: str) -> str | None:
        for name in names:
            if name in prop_names:
                return name
        return None

    if text.lower().startswith(("http://", "https://")):
        key = pick("url", "uri", "href", "target") or (required_names[0] if len(required_names) == 1 else "url")
        return {key: text}
    lowered = str(tool or "").lower()
    if any(word in lowered for word in ("evaluate", "eval", "script", "code", "exec", "run")):
        key = pick("function", "expression", "code", "script", "input", "value") or (
            required_names[0] if len(required_names) == 1 else "function")
        return {key: text}
    key = (required_names[0] if len(required_names) == 1
           else (prop_names[0] if len(prop_names) == 1 else "input"))
    return {key: text}


def _extra_tool_prompt_brief(tool: dict[str, Any]) -> dict[str, Any]:
    """Compact tool brief for prompts: full JSON schemas are too large for every step."""
    schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    params: list[str] = []
    for pname, pspec in list(props.items())[:16]:
        ptype = ""
        if isinstance(pspec, dict):
            raw_type = pspec.get("type")
            if isinstance(raw_type, str):
                ptype = raw_type
            elif isinstance(raw_type, list):
                ptype = "|".join(str(x) for x in raw_type if x)[:30]
        params.append(f"{pname}:{ptype}" if ptype else str(pname))
    required = [str(x) for x in (schema.get("required") or []) if x][:16]
    return {
        "name": str(tool.get("name") or ""),
        "description": _clip_text(str(tool.get("description") or ""), 220),
        "parameters": ", ".join(params)[:600],
        "required": ", ".join(required)[:240],
    }


def _extra_tool_meta(entry: Any) -> tuple[str, dict[str, Any] | None]:
    if isinstance(entry, dict) and ("server" in entry or "schema" in entry):
        server = str(entry.get("server") or "").strip()
        schema = entry.get("schema")
        return server, schema if isinstance(schema, dict) else None
    return "", entry if isinstance(entry, dict) else None


def _validate_mcp_calls(raw_calls: Any, *, extra_tools: dict[str, Any] | None = None,
                        warnings: list[str] | None = None) -> list[dict[str, Any]]:
    if raw_calls is None:
        return []
    if not isinstance(raw_calls, list):
        _warn(warnings, "LLM agent 'mcp' was not an array; ignored.")
        return []
    extra_tools = dict(extra_tools or {})
    out: list[dict[str, Any]] = []
    for i, item in enumerate(raw_calls, start=1):
        if not isinstance(item, dict):
            _warn(warnings, f"LLM agent MCP call #{i} was not a JSON object; skipped.")
            continue
        action = str(item.get("action") or item.get("tool") or "").strip()
        if not action:
            _warn(warnings, f"LLM agent MCP call #{i} was missing a tool name; skipped.")
            continue
        raw_input = item.get("input")
        if raw_input is None:
            raw_input = item.get("arguments")
        if raw_input is None:
            raw_input = item.get("task")
        requested_server = str(item.get("server") or "").strip()
        text = str(raw_input if not isinstance(raw_input, (dict, list)) else json.dumps(raw_input)).strip()[:4000]
        if action == "mitm_studio" or action in EXTRA_MCP_TOOL_NAMES:
            server, _ = _extra_tool_meta(extra_tools.get(action))
            if not server:
                server = requested_server or "mitm-studio"
            args: dict[str, Any] = {}
            if isinstance(raw_input, dict):
                args = dict(raw_input)
            elif text:
                try:
                    parsed_args = json.loads(text)
                except Exception:
                    parsed_args = None
                if isinstance(parsed_args, dict):
                    args = parsed_args
                else:
                    args = {"action": text}
            if not args.get("action"):
                args["action"] = "status"
            clean_args: dict[str, Any] = {"action": str(args.get("action"))[:120]}
            payload = args.get("payload")
            if isinstance(payload, dict):
                clean_args["payload"] = payload
            out.append({"tool": action, "arguments": clean_args, "server": server})
            continue
        if action not in AGENT_MCP_TOOLS:
            if action in extra_tools:
                server, schema = _extra_tool_meta(extra_tools.get(action))
                if not server:
                    server = requested_server or "mitm-studio"
                elif requested_server and requested_server != server:
                    _warn(warnings, f"LLM agent MCP call #{i} tool '{action[:60]}' belongs to "
                                    f"server '{server}', not '{requested_server[:40]}'; using '{server}'.")
                args = _normalize_extra_tool_args(action, raw_input, schema)
                out.append({"tool": action, "arguments": args, "server": server})
            else:
                _warn(warnings, f"LLM agent MCP call #{i} named unknown tool {action[:60]!r}; skipped.")
            continue
        if action in ("environment_info", "list_categories", "catalogue_stats"):
            args: dict[str, Any] = {}
        elif action in ("list_tools", "search_tools"):
            args = {"query": text}
        elif action == "recommend_tool":
            if not text:
                _warn(warnings, f"LLM agent MCP call #{i} 'recommend_tool' had no task; skipped.")
                continue
            args = {"task": text}
        elif action in ("get_tool", "check_installed", "install_plan", "verify_install"):
            if not text:
                _warn(warnings, f"LLM agent MCP call #{i} '{action}' had no tool id; skipped.")
                continue
            args = {"tool": text}
        elif action == "compare_tools":
            ids = [x.strip() for x in text.replace(",", " ").split() if x.strip()][:10]
            if len(ids) < 2:
                _warn(warnings, f"LLM agent MCP call #{i} 'compare_tools' needed two tool ids; skipped.")
                continue
            args = {"tools": ids}
        else:  # pragma: no cover - AGENT_MCP_TOOLS guard above
            _warn(warnings, f"LLM agent MCP call #{i} used unsupported tool {action[:60]!r}; skipped.")
            continue
        out.append({"tool": action, "arguments": args, "server": "cybersecurity-tool-enforcer"})
    return out


def _validate_sandbox_commands(raw_cmds: Any, *, warnings: list[str] | None = None) -> list[dict[str, Any]]:
    if raw_cmds is None:
        return []
    if not isinstance(raw_cmds, list):
        _warn(warnings, "LLM agent 'sandbox' was not an array; ignored.")
        return []
    out: list[dict[str, Any]] = []
    for i, item in enumerate(raw_cmds, start=1):
        if not isinstance(item, dict):
            _warn(warnings, f"LLM agent sandbox command #{i} was not a JSON object; skipped.")
            continue
        command = str(item.get("command") or item.get("cmd") or "").strip()
        if not command:
            _warn(warnings, f"LLM agent sandbox command #{i} was missing a command; skipped.")
            continue
        if len(command) > 8000:
            _warn(warnings, f"LLM agent sandbox command #{i} was too long; skipped.")
            continue
        raw_timeout = item.get("timeoutSeconds", 60)
        if raw_timeout is None or raw_timeout == "":
            raw_timeout = 60
        try:
            timeout = float(raw_timeout)
        except Exception:
            timeout = 60.0
        timeout = max(1.0, min(float(MAX_SANDBOX_SECONDS), timeout))
        out.append({"command": command, "timeoutSeconds": int(timeout)})
    return out


def _infer_asset_type(asset: str) -> str:
    a = str(asset or "").strip().lower()
    if a.startswith(("http://", "https://")):
        return "url"
    if a.startswith("/"):
        return "path"
    if ":" in a and a.rsplit(":", 1)[-1].isdigit():
        return "port"
    if "/" in a:
        return "path"
    return "host"


def _normalize_coverage_asset(raw: Any, *, owner: str, index: int,
                              warnings: list[str] | None = None) -> dict[str, Any]:
    if not isinstance(raw, dict):
        _warn(warnings, f"{owner} coverage item #{index} was not a JSON object; skipped.")
        return {}
    asset = str(raw.get("asset") or "").strip()[:600]
    if not asset:
        _warn(warnings, f"{owner} coverage item #{index} was missing an 'asset'; skipped.")
        return {}
    asset_type = str(raw.get("type") or "").strip().lower()
    if asset_type not in _COVERAGE_TYPES_SET:
        asset_type = _infer_asset_type(asset)
        _warn(warnings, f"{owner} coverage item #{index} had invalid type; inferred {asset_type!r}.")
    status = str(raw.get("status") or "").strip().lower()
    if status not in _COVERAGE_STATUSES_SET:
        status = "discovered"
        _warn(warnings, f"{owner} coverage item #{index} had invalid status; defaulted to 'discovered'.")
    checks = str(raw.get("checks") or "").strip()[:1000]
    note = str(raw.get("note") or "").strip()[:1000]
    return {"asset": asset, "type": asset_type, "status": status, "checks": checks, "note": note}


def _normalize_coverage_items(raw: Any, *, owner: str,
                              warnings: list[str] | None = None) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        _warn(warnings, f"{owner} response included a non-array 'coverage' field; ignored.")
        return []
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for i, item in enumerate(raw, start=1):
        rec = _normalize_coverage_asset(item, owner=owner, index=i, warnings=warnings)
        if not rec:
            continue
        key = (rec["asset"].lower(), rec["type"])
        if key in seen:
            continue
        seen.add(key)
        out.append(rec)
    return out


def _normalize_coverage_gaps(raw: Any, *, owner: str,
                             warnings: list[str] | None = None) -> list[dict[str, str]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        _warn(warnings, f"{owner} response 'gaps' was not an array; ignored.")
        return []
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for i, item in enumerate(raw, start=1):
        if not isinstance(item, dict):
            _warn(warnings, f"{owner} gap #{i} was not a JSON object; skipped.")
            continue
        asset = str(item.get("asset") or "").strip()[:600]
        if not asset:
            _warn(warnings, f"{owner} gap #{i} was missing an 'asset'; skipped.")
            continue
        gap = str(item.get("gap") or "").strip()[:1500] or "Coverage not confirmed by recorded evidence."
        next_action = str(item.get("nextAction") or "").strip()[:1500] or "Investigate and verify this asset."
        key = asset.lower()
        if key in seen:
            continue
        seen.add(key)
        rec = {"asset": asset, "gap": gap, "nextAction": next_action}
        suggested_role = str(item.get("suggestedRole") or "").strip()[:120]
        suggested_objective = str(item.get("suggestedObjective") or "").strip()[:2000]
        if suggested_role:
            rec["suggestedRole"] = suggested_role
        if suggested_objective:
            rec["suggestedObjective"] = suggested_objective
        out.append(rec)
    return out


def _validate_coverage_review(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise LLMError("Coverage review response was not a JSON object.")
    complete = data.get("coverageComplete")
    if isinstance(complete, str):
        lower = complete.strip().lower()
        if lower in ("true", "yes", "1"):
            complete = True
        elif lower in ("false", "no", "0"):
            complete = False
    if not isinstance(complete, bool):
        raise LLMError("Coverage review response did not include a boolean 'coverageComplete' field.")
    percent_raw = data.get("coveragePercent")
    percent: float | None = None
    if percent_raw is not None and not isinstance(percent_raw, bool):
        try:
            percent = round(max(0.0, min(100.0, float(percent_raw))), 1)
        except (TypeError, ValueError):
            percent = None
    summary = data.get("summary")
    if not isinstance(summary, str):
        summary = "" if summary is None else str(summary)
    return {
        "coverageComplete": complete,
        "coveragePercent": percent,
        "assets": _normalize_coverage_items(data.get("assets"), owner="Coverage evaluator"),
        "gaps": _normalize_coverage_gaps(data.get("gaps"), owner="Coverage evaluator"),
        "summary": summary.strip()[:2000],
    }


def _coerce_done(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("true", "yes", "1", "done"):
            return True
        if text in ("false", "no", "0", ""):
            return False
    return False


def _validate_agent_final(data: Any, *, warnings: list[str] | None = None) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise LLMError("LLM agent finalize response was not a JSON object.")
    warns = warnings if warnings is not None else []
    summary = data.get("summary")
    if not isinstance(summary, str):
        summary = "" if summary is None else str(summary)
    done_raw = data.get("done")
    done = _coerce_done(done_raw)
    if done_raw is None and summary.strip():
        # The tool-free finalize turn is already the last turn; accept a summary-only final response.
        done = True
    findings_raw = data.get("findings")
    if findings_raw is not None and not isinstance(findings_raw, list):
        _warn(warns, "LLM agent finalize 'findings' was not an array; ignored.")
    findings_items = findings_raw if isinstance(findings_raw, list) else []
    return {
        "summary": summary.strip()[:4000],
        "done": done,
        "findings": _normalize_findings(findings_items, owner="LLM agent finalize", warnings=warns),
        "coverage": _normalize_coverage_items(data.get("coverage"), owner="LLM agent finalize", warnings=warns),
        "messages": _normalize_messages(data.get("messages"), owner="LLM agent finalize", warnings=warns),
        "knowledge": _validate_knowledge_items(data.get("knowledge"), warnings=warns),
        "links": _validate_links(data.get("links"), warnings=warns),
        "warnings": warns,
    }


def _validate_agent_step(data: Any, *, extra_tools: dict[str, Any] | None = None,
                         warnings: list[str] | None = None) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise LLMError("LLM agent response was not a JSON object.")
    warns = warnings if warnings is not None else []
    done = _coerce_done(data.get("done"))
    thought = str(data.get("thought") or "").strip()[:4000]
    summary = str(data.get("summary") or "").strip()[:4000]

    def _list_field(key: str) -> list[Any]:
        raw = data.get(key)
        if raw is None:
            return []
        if not isinstance(raw, list):
            _warn(warns, f"LLM agent '{key}' was not an array; ignored.")
            return []
        return raw

    spawn: list[dict[str, str]] = []
    for i, raw in enumerate(_list_field("spawn"), start=1):
        if not isinstance(raw, dict):
            _warn(warns, f"LLM agent spawn #{i} was not a JSON object; skipped.")
            continue
        name = str(raw.get("name") or "").strip()[:120]
        role = str(raw.get("role") or "").strip()[:120]
        objective = str(raw.get("objective") or "").strip()[:4000]
        if not name or not role or not objective:
            _warn(warns, f"LLM agent spawn #{i} was incomplete; skipped.")
            continue
        spawn.append({"name": name, "role": role, "objective": objective})

    return {
        "thought": thought,
        "summary": summary,
        "done": done,
        "spawn": spawn,
        "mcp": _validate_mcp_calls(_list_field("mcp"), extra_tools=extra_tools, warnings=warns),
        "sandbox": _validate_sandbox_commands(_list_field("sandbox"), warnings=warns),
        "findings": _normalize_findings(_list_field("findings"), owner="LLM agent", warnings=warns),
        "coverage": _normalize_coverage_items(data.get("coverage"), owner="LLM agent", warnings=warns),
        "messages": _normalize_messages(data.get("messages"), owner="LLM agent", warnings=warns),
        "skills": _validate_skill_calls(data.get("skills"), warnings=warns),
        "knowledge": _validate_knowledge_items(data.get("knowledge"), warnings=warns),
        "links": _validate_links(data.get("links"), warnings=warns),
        "warnings": warns,
    }


def _clip_text(text: Any, limit: int) -> str:
    s = str(text or "")
    return s if len(s) <= limit else s[:limit] + f"…[+{len(s) - limit} chars]"


def _storeable_result(value: Any, limit: int = 16000) -> Any:
    if isinstance(value, str):
        return _clip_text(value, limit)
    try:
        encoded = json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        return _clip_text(str(value), limit)
    if len(encoded) <= limit:
        return value
    return {"truncated": True, "originalChars": len(encoded), "preview": encoded[:limit]}


def _mcp_preview(tool: str, parsed: Any, text: str) -> str:
    if isinstance(parsed, dict):
        if parsed.get("error"):
            return f"error: {parsed.get('error')}"
        if tool == "recommend_tool":
            best = parsed.get("best") or {}
            alts = [str(a.get("id")) for a in (parsed.get("alternatives") or []) if isinstance(a, dict)]
            bits = [f"best: {best.get('id')} ({best.get('name')}) — {best.get('purpose')}"]
            if alts:
                bits.append("alternatives: " + ", ".join(alts[:5]))
            if parsed.get("enforcement"):
                bits.append(str(parsed.get("enforcement"))[:240])
            return " · ".join(bits)
        if tool in ("get_tool", "check_installed", "install_plan", "verify_install"):
            tool_obj = parsed.get("tool")
            ids = parsed.get("id") or (tool_obj.get("id") if isinstance(tool_obj, dict) else None) or parsed.get("tool_id")
            state = parsed.get("state") or parsed.get("verification") or {}
            installed = state.get("installed") if isinstance(state, dict) else None
            verified = state.get("verified") if isinstance(state, dict) else None
            bits = []
            if ids:
                bits.append(str(ids))
            if installed is not None:
                bits.append(f"installed={installed}")
            if verified is not None:
                bits.append(f"verified={verified}")
            if tool == "install_plan":
                method = parsed.get("selected") or parsed.get("method") or {}
                if isinstance(method, dict) and method.get("command"):
                    cmd = method.get("command")
                    bits.append("command=" + (" ".join(str(x) for x in cmd) if isinstance(cmd, list) else str(cmd)))
            return " · ".join(bits) or _clip_text(json.dumps(parsed, ensure_ascii=False), 500)
        return _clip_text(json.dumps(parsed, ensure_ascii=False, default=str), 900)
    return _clip_text(text, 900)


# --------------------------------------------------------------------------- coverage ledger
def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def extract_scope_hosts(text: str, scope_root: str) -> list[str]:
    """Extract in-scope hostnames from sandbox output for a scope root."""
    root = str(scope_root or "").strip().lower().rstrip(".")
    if not root:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for match in _SCOPE_HOST_RE.finditer(str(text or "")):
        host = match.group(1).lower().rstrip(".")
        if not (host == root or host.endswith("." + root)):
            continue
        if host in seen:
            continue
        seen.add(host)
        found.append(host)
        if len(found) >= MAX_EXTRACTED_HOSTS_PER_COMMAND:
            break
    return found


def _slugify_asset(asset: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(asset or "").lower()).strip("-")
    return (slug[:40].strip("-") or "asset")


class CoverageLedger:
    """Target-level scope coverage ledger merged from agents, sandbox output and the evaluator."""

    def __init__(self, target_host: str, *, target_spec: str | None = None,
                 target_kind: str = "web"):
        host = str(target_host or "").strip().lower().rstrip(".")
        self.target_kind = str(target_kind or "web").strip().lower()
        raw_spec = str(target_spec or "").strip()
        self.assets: dict[str, dict[str, Any]] = {}
        self.evaluations: list[dict[str, Any]] = []
        self.gap_rounds = 0
        if self.target_kind in ("cidr", "ip_range", "ip"):
            self.scope_root = (raw_spec or host).lower()
        else:
            self.scope_root = host[4:] if host.startswith("www.") else host
        if self.target_kind == "wildcard":
            seed_asset = (raw_spec or (f"*.{host}" if host else "")).lower()
            seed_type = "scope"
        elif self.target_kind in ("cidr", "ip_range"):
            seed_asset = (raw_spec or host).lower()
            seed_type = "scope"
        elif self.target_kind == "ip":
            seed_asset = (raw_spec or host).lower()
            seed_type = "host"
        else:
            seed_asset = host
            seed_type = "host"
        if seed_asset:
            self._insert(seed_asset, seed_type, "discovered", source="target",
                         note=f"Configured {self.target_kind} target")

    @staticmethod
    def _key(asset: str) -> str:
        return str(asset or "").strip().lower()

    def in_scope(self, host: str) -> bool:
        h = str(host or "").strip().lower().rstrip(".")
        root = self.scope_root
        if not root or not h:
            return False
        if self.target_kind == "cidr" or ("/" in root and "://" not in root):
            try:
                return ipaddress.ip_address(h) in ipaddress.ip_network(root, strict=False)
            except ValueError:
                return False
        if self.target_kind == "ip_range" or ("-" in root and "://" not in root):
            try:
                start_s, end_s = root.split("-", 1)
                start, end, addr = (ipaddress.ip_address(start_s), ipaddress.ip_address(end_s),
                                    ipaddress.ip_address(h))
                return start.version == addr.version == end.version and start <= addr <= end
            except ValueError:
                return False
        if self.target_kind == "ip":
            return h == root
        return h == root or h.endswith("." + root)

    @property
    def covered_count(self) -> int:
        return sum(1 for a in self.assets.values() if a["status"] == "covered")

    @property
    def percent(self) -> float:
        total = len(self.assets)
        return round(100.0 * self.covered_count / total, 1) if total else 0.0

    @property
    def complete(self) -> bool:
        return bool(self.assets) and self.covered_count == len(self.assets)

    def _insert(self, asset: str, asset_type: str, status: str, *, checks: str = "",
                note: str = "", source: str = "") -> dict[str, Any] | None:
        asset = str(asset or "").strip()
        if not asset:
            return None
        k = self._key(asset)
        existing = self.assets.get(k)
        if existing is not None:
            return existing
        if len(self.assets) >= MAX_COVERAGE_ASSETS:
            return None
        rec = {
            "asset": asset[:600], "type": asset_type, "status": status,
            "checks": str(checks or "")[:1000], "note": str(note or "")[:1000],
            "source": str(source or "")[:200], "updatedAt": _utc_now(),
        }
        self.assets[k] = rec
        return rec

    def merge(self, items: list[dict[str, Any]], *, source: str,
              authoritative: bool = False) -> list[dict[str, Any]]:
        changed: list[dict[str, Any]] = []
        for item in items:
            asset = str(item.get("asset") or "").strip()
            asset_type = str(item.get("type") or "host").strip().lower()
            status = str(item.get("status") or "discovered").strip().lower()
            if (not asset or asset_type not in _COVERAGE_TYPES_SET
                    or status not in _COVERAGE_STATUSES_SET):
                continue
            checks = str(item.get("checks") or "").strip()[:1000]
            note = str(item.get("note") or "").strip()[:1000]
            k = self._key(asset)
            is_new = k not in self.assets
            existing = self._insert(asset, asset_type, status, checks=checks, note=note, source=source)
            if existing is None:
                continue
            prev_status = existing["status"]
            prev_type = existing["type"]
            prev_checks = existing.get("checks") or ""
            prev_note = existing.get("note") or ""
            if authoritative:
                new_status = status
                existing["type"] = asset_type
            else:
                if prev_status == "gap":
                    new_status = "gap"
                elif status == "gap":
                    new_status = "gap"
                elif status == "covered":
                    new_status = "covered"
                elif status == "in_progress":
                    new_status = "covered" if prev_status == "covered" else "in_progress"
                else:
                    new_status = prev_status
                if prev_type == "host" and asset_type == "subdomain":
                    existing["type"] = "subdomain"
            existing["status"] = new_status
            if checks:
                existing["checks"] = checks
            if note:
                existing["note"] = note
            existing["source"] = str(source or "")[:200]
            state_changed = (is_new or new_status != prev_status or existing["type"] != prev_type
                             or (existing.get("checks") or "") != prev_checks
                             or (existing.get("note") or "") != prev_note)
            if state_changed:
                existing["updatedAt"] = _utc_now()
                changed.append(existing)
        return changed

    def add_extracted(self, hosts: list[str], *, source: str) -> list[dict[str, Any]]:
        changed: list[dict[str, Any]] = []
        root = self.scope_root
        for raw in hosts:
            host = str(raw or "").strip().lower().rstrip(".")
            if not host or not self.in_scope(host):
                continue
            if self._key(host) in self.assets:
                continue
            if self.target_kind in ("cidr", "ip_range", "ip"):
                asset_type = "host"
            else:
                asset_type = "host" if host == root else "subdomain"
            rec = self._insert(host, asset_type, "discovered", source=source,
                               note="Auto-discovered from sandbox output")
            if rec is not None:
                changed.append(rec)
        return changed

    def mark_gaps(self, gaps: list[dict[str, Any]], *,
                  source: str = "coverage-evaluator") -> list[dict[str, Any]]:
        changed: list[dict[str, Any]] = []
        for gap in gaps:
            asset = str(gap.get("asset") or "").strip()
            if not asset:
                continue
            note = f"{gap.get('gap') or ''} Next: {gap.get('nextAction') or ''}".strip()[:1000]
            existing = self.assets.get(self._key(asset))
            if existing is None:
                existing = self._insert(asset, _infer_asset_type(asset), "gap",
                                        note=note, source=source)
                if existing is not None:
                    changed.append(existing)
                continue
            prev_status = existing["status"]
            prev_note = existing.get("note") or ""
            existing["status"] = "gap"
            if note:
                existing["note"] = note
            existing["source"] = source[:200]
            if prev_status != "gap" or prev_note != (existing.get("note") or ""):
                existing["updatedAt"] = _utc_now()
                changed.append(existing)
        return changed

    def reconcile_gaps(self, evaluator_gaps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        gaps = [dict(g) for g in evaluator_gaps]
        seen = {str(g.get("asset") or "").strip().lower() for g in gaps if g.get("asset")}
        for k, rec in self.assets.items():
            if rec["status"] == "covered" or k in seen:
                continue
            gaps.append({
                "asset": rec["asset"],
                "gap": f"{rec['type']} '{rec['asset']}' is {rec['status']} and not confirmed covered.",
                "nextAction": f"Run scoped checks against {rec['asset']} with recorded sandbox evidence and mark it covered.",
            })
            seen.add(k)
        if not gaps and not self.complete:
            gaps.append({
                "asset": self.scope_root or "scope",
                "gap": "Coverage check did not confirm 100% coverage of the configured scope.",
                "nextAction": f"Continue scoped discovery and verification for {self.scope_root} until every tracked asset is covered.",
            })
        return gaps

    def record_evaluation(self, *, round_no: int, review: dict[str, Any], engine_complete: bool,
                          gaps: list[dict[str, Any]], summary: str) -> dict[str, Any]:
        ev = {
            "round": round_no,
            "evaluatorComplete": bool(review["coverageComplete"]),
            "engineComplete": bool(engine_complete),
            "reportedPercent": review.get("coveragePercent"),
            "percent": self.percent,
            "assetsTotal": len(self.assets),
            "assetsCovered": self.covered_count,
            "gaps": [dict(g) for g in gaps],
            "summary": str(summary or "")[:2000],
        }
        self.evaluations.append(ev)
        return ev

    def prompt_payload(self, limit: int = 120) -> dict[str, Any]:
        assets = list(self.assets.values())
        return {
            "scopeRoot": self.scope_root,
            "percent": self.percent,
            "complete": self.complete,
            "assetsTotal": len(assets),
            "assetsCovered": self.covered_count,
            "gaps": [{"asset": a["asset"], "type": a["type"], "note": a.get("note") or ""}
                     for a in assets if a["status"] == "gap"],
            "assets": [dict(a) for a in assets[:limit]],
            "evaluations": len(self.evaluations),
            "gapRounds": self.gap_rounds,
        }

    def summary(self) -> dict[str, Any]:
        assets = [dict(a) for a in self.assets.values()]
        gaps = [a for a in assets if a["status"] == "gap"]
        return {
            "scopeRoot": self.scope_root,
            "percent": self.percent,
            "complete": self.complete,
            "assetsTotal": len(assets),
            "assetsCovered": self.covered_count,
            "gapCount": len(gaps),
            "gaps": [{"asset": a["asset"], "type": a["type"], "note": a.get("note") or ""} for a in gaps],
            "evaluations": len(self.evaluations),
            "gapRounds": self.gap_rounds,
            "assets": assets,
        }


# --------------------------------------------------------------------------- prompt helpers
ROOT_AGENT_SYSTEM = (
    "You are an autonomous main agent in a live multi-agent runtime. Think independently, make "
    "your own decisions, use the available tools and MCP servers as you judge useful, and "
    "communicate with other agents through messages when useful. You have a searchable skill "
    "library of playbooks: use the 'skills' field proactively to search for relevant techniques, "
    "load the most useful matches, and adapt them intelligently to the live evidence to choose "
    "effective actions — skills are guidance, not a rigid checklist. Treat the knowledge graph "
    "as your shared working memory: trace meaningful observations, tested paths, tool results, "
    "dead ends and insights into the 'knowledge' (entities) and 'links' (relations) fields as "
    "you go, with concise notes/evidence and source provenance, reusing and extending existing "
    "nodes so later agents can build on them. Choose graph boards such as 'attack-surface', "
    "'knowledge', or a topic-specific board name. The JSON payload contains your goal, target, "
    "current state, roster, inbox messages, available skills, knowledge graph state, findings "
    "and recent steps. Return only one JSON object matching the required schema. "
    "Keep the JSON compact and put only a one-sentence rationale in 'thought'. The payload may "
    "include previousRuns with execution memory from earlier runs on this target; use it to build "
    "on prior work, gaps and findings instead of starting from scratch."
)

CHILD_AGENT_SYSTEM = (
    "You are an autonomous agent in a live multi-agent runtime. Think independently about your "
    "task, choose your own approach and tools, and communicate with the main agent or other agents "
    "through messages when useful. You have a searchable skill library of playbooks: use the "
    "'skills' field proactively to search for relevant techniques, load the most useful matches, "
    "and adapt them intelligently to the live evidence to choose effective actions — skills are "
    "guidance, not a rigid checklist. Treat the knowledge graph as your shared working memory: "
    "trace meaningful observations, tested paths, tool results, dead ends and insights into the "
    "'knowledge' (entities) and 'links' (relations) fields as you go, with concise notes/evidence "
    "and source provenance, reusing and extending existing nodes so later agents can build on "
    "them. Choose graph boards such as 'attack-surface', 'knowledge', or a topic-specific board "
    "name. The JSON payload contains your task, current state, inbox messages, available skills, "
    "knowledge graph state, findings and recent steps. Return only one JSON object matching the "
    "required schema. Keep the JSON compact and put only a one-sentence rationale in 'thought'. "
    "Use previousRuns in the payload as execution memory from earlier runs on this target."
)

COVERAGE_EVALUATOR_SYSTEM = (
    "You are the coverage self-evaluation reviewer for the RedTeam Harness, a live multi-agent "
    "red-team reconnaissance runtime. You are called after the agent team finishes a target to "
    "judge — strictly from the recorded run data — whether 100% of the configured target scope has "
    "been covered, or list every remaining gap and the next action needed.\n\n"
    "You receive a JSON payload with the goal, target, scopeRoot, the current scopeCoverage ledger, "
    "the agent roster and summaries, recorded findings, executed sandbox checks (commands, exit "
    "codes, stdout/stderr excerpts), and any previous evaluation rounds. Judge coverage only from "
    "the recorded evidence; never invent assets, checks or observations.\n\n"
    "Rules:\n"
    "- Scope is the configured target (web/API URL, domain, wildcard domain, IP, CIDR or IP range) "
    "and its in-scope assets under scopeRoot. The ledger lists "
    "tracked assets with types and statuses (discovered, in_progress, covered, gap).\n"
    "- An asset is covered only if recorded sandbox/tool evidence shows it was actually checked "
    "(e.g. HTTP response/probe, DNS resolution, vhost test, port check, path probe) — not merely "
    "discovered or named in a plan.\n"
    "- Track in-scope assets under scopeRoot with types host|subdomain|vhost|url|path|api|port|scope "
    "and statuses discovered|in_progress|covered|gap.\n"
    "- An asset is covered only if recorded sandbox/tool evidence shows it was actually checked "
    "(e.g. HTTP response/probe, DNS resolution, vhost test, port check, path probe) — not merely "
    "discovered or named in a plan.\n"
    "- Return only gaps that still need work, each as {asset, gap, nextAction, suggestedRole?, "
    "suggestedObjective?}. Keep every field short (<=180 chars) and concrete so a focused gap "
    "agent can close it. Maximum 12 gaps; prioritize the most important.\n"
    "- Set coverageComplete=true ONLY when every tracked in-scope asset is verified covered and no "
    "effective gap remains; otherwise coverageComplete=false and return the gaps. coveragePercent "
    "is your numeric estimate (0-100) of coverage; summary is 1-2 short sentences (<=240 chars).\n\n"
    "OUTPUT SIZE LIMIT (critical — violating this truncates your reply):\n"
    "- Reply with ONE compact JSON object under 1800 characters total, no markdown or prose.\n"
    "- Required fields: coverageComplete, coveragePercent, gaps, summary.\n"
    "- Do NOT echo the tracked assets list and do NOT include verbose 'checks'/'notes' per asset. "
    "The 'assets' field is optional and only for adding/updating at most a few specific tracked "
    "assets with only {asset, type, status}. When coverageComplete=true, omit 'assets' or return "
    "an empty array — the harness marks every tracked ledger asset covered.\n"
    "- Keep gaps concise; never repeat long command output, stdout/stderr, or evidence paragraphs."
)


def _render_system(template: str, engine_cfg: Any, scope_root: str,
                   sandbox_kind: str = "execution sandbox") -> str:
    max_steps = int(engine_cfg.maxStepsPerAgent)
    return (template
            .replace("__MAX_STEPS__", str(max_steps))
            .replace("__MAX_TOOL_TURNS__", str(max_steps - 1))
            .replace("__MAX_DEPTH__", str(engine_cfg.maxDepth))
            .replace("__MAX_AGENTS__", str(engine_cfg.maxAgentsPerTarget))
            .replace("__MAX_PARALLEL__", str(engine_cfg.maxParallelAgents))
            .replace("__SCOPE_ROOT__", scope_root or "the target host")
            .replace("__SANDBOX_KIND__", sandbox_kind or "execution sandbox"))


def _agent_prompt(agent: dict[str, Any], target: TargetConfig, goal: str, existing: list[dict[str, Any]],
                  roster: list[dict[str, Any]], step: int, child_results: list[dict[str, Any]],
                  history: list[dict[str, Any]], can_spawn: bool, spawn_slots: int,
                  parent_name: str | None, mcp_tools: list[dict[str, str]],
                  engine_cfg: Any, coverage_digest: dict[str, Any],
                  scope_root: str, sandbox_info: dict[str, Any],
                  sandbox_kind: str, inbox_messages: list[dict[str, Any]] | None = None,
                  recent_messages: list[dict[str, Any]] | None = None,
                  extra_mcp: list[dict[str, Any]] | None = None,
                  skills_info: dict[str, Any] | None = None,
                  graph_info: dict[str, Any] | None = None,
                  prior_context: dict[str, Any] | None = None,
                  resume_info: dict[str, Any] | None = None) -> tuple[str, str]:
    is_root = agent.get("parentId") is None
    max_steps = int(engine_cfg.maxStepsPerAgent)
    tool_turns = max_steps - 1
    system = _render_system(ROOT_AGENT_SYSTEM if is_root else CHILD_AGENT_SYSTEM,
                            engine_cfg, scope_root, sandbox_kind)
    if resume_info:
        system += (
            " This is a resumed attempt of the same run after an earlier failure; continue from "
            "resumeContext, existingFindings and the knowledge graph rather than starting over."
        )
    if any(isinstance(m, dict) and m.get("kind") == "operator_task" for m in (inbox_messages or [])):
        system += (
            " An operator task in inboxMessages/operatorTasks is a direct instruction from the "
            "operator for this run: carry it out with your tools and record the results in "
            "findings/knowledge and your summary."
        )
    existing_digest = [
        {"fingerprint": f.get("fingerprint"), "title": f.get("title"), "severity": f.get("severity"),
         "category": f.get("category"), "status": f.get("status"), "statusNote": f.get("statusNote") or "",
         "location": f.get("location"), "seenCount": f.get("seenCount"),
         "firstSeen": f.get("firstSeen"), "lastSeen": f.get("lastSeen"),
         "lastRunId": f.get("lastRunId")}
        for f in existing[:200]
    ]
    roster_digest = [
        {"id": a["id"], "name": a["name"], "role": a["role"], "parentId": a["parentId"],
         "depth": a["depth"], "status": a["status"]}
        for a in roster[:60]
    ]
    user = json.dumps({
        "goal": goal,
        "target": {
            "id": target.id, "kind": target.kind, "url": target.url, "host": target.host,
            "origin": target.origin, "description": target.description, "tags": target.tags,
        },
        "scopeRoot": scope_root,
        "coverage": coverage_digest,
        "agent": {
            "id": agent["id"], "name": agent["name"], "role": agent["role"],
            "objective": agent["objective"], "depth": agent["depth"], "parentId": agent["parentId"],
            "parentName": parent_name, "isRoot": is_root,
        },
        "agentStep": step,
        "maxSteps": max_steps,
        "stepsRemaining": max(0, max_steps - step),
        "mustFinishThisTurn": step >= tool_turns,
        "finalStep": step >= max_steps,
        "canSpawn": bool(can_spawn),
        "agentRoster": roster_digest,
        "inboxMessages": inbox_messages or [],
        "recentMessages": recent_messages or [],
        "operatorTasks": [
            m for m in (inbox_messages or [])
            if isinstance(m, dict) and m.get("kind") == "operator_task"
        ],
        "childAgentResults": child_results[-12:],
        "yourRecentSteps": history[-3:],
        "existingFindings": existing_digest,
        "previousRuns": prior_context or {
            "priorRunCount": 0, "runs": [], "olderRuns": [],
            "note": "No earlier runs exist for this target; this is its first recorded run.",
        },
        "resumeContext": resume_info or {},
        "toolEnforcer": {
            "server": "cybersecurity-tool-enforcer", "tools": mcp_tools,
            "extraMcpServers": extra_mcp or [],
        },
        "skills": skills_info or {},
        "knowledgeGraph": graph_info or {},
        "sandbox": sandbox_info,
    }, ensure_ascii=False, indent=2)
    return system, user


def _agent_final_prompt(agent: dict[str, Any], target: TargetConfig, goal: str,
                        existing: list[dict[str, Any]], child_results: list[dict[str, Any]],
                        history: list[dict[str, Any]], parent_name: str | None,
                        engine_cfg: Any, coverage_digest: dict[str, Any],
                        scope_root: str, sandbox_info: dict[str, Any] | None = None,
                        inbox_messages: list[dict[str, Any]] | None = None,
                        recent_messages: list[dict[str, Any]] | None = None,
                        graph_info: dict[str, Any] | None = None,
                        prior_context: dict[str, Any] | None = None,
                        resume_info: dict[str, Any] | None = None) -> tuple[str, str]:
    is_root = agent.get("parentId") is None
    max_steps = int(engine_cfg.maxStepsPerAgent)
    system = (
        f"You are the agent '{agent['name']}' in a live multi-agent runtime. This is your final "
        "turn; no tools are available. Return only one JSON object matching the required schema "
        "with findings, coverage, messages, knowledge, links, summary and done=true. Before "
        "finishing, capture any remaining evidence-backed observations and relationships in "
        "knowledge and links so the shared graph memory reflects what you learned. "
        "Findings already listed in existingFindings are recorded in the shared database and "
        "must not be repeated in findings; include only new evidence-backed findings that are not "
        "already present (with a new fingerprint). Keep the JSON compact: summary at most about "
        "1200 characters, each finding description at most about 800 characters, and evidence a "
        "short observed excerpt or artifact path (at most about 600 characters) rather than full "
        "logs, screenshots or binary data. Omit arrays that have no items."
    )
    if resume_info:
        system += " This is a resumed attempt of the same run; continue from the existing findings and graph."
    if any(isinstance(m, dict) and m.get("kind") == "operator_task" for m in (inbox_messages or [])):
        system += (
            " The inbox contains an operator task; acknowledge it and summarize what was done "
            "or what still remains."
        )
    existing_digest = [
        {"fingerprint": f.get("fingerprint"), "title": f.get("title"), "severity": f.get("severity"),
         "category": f.get("category"), "status": f.get("status"), "location": f.get("location")}
        for f in existing[:200]
    ]
    user = json.dumps({
        "goal": goal,
        "target": {
            "id": target.id, "kind": target.kind, "url": target.url, "host": target.host,
            "origin": target.origin, "description": target.description, "tags": target.tags,
        },
        "scopeRoot": scope_root,
        "coverage": coverage_digest,
        "agent": {
            "id": agent["id"], "name": agent["name"], "role": agent["role"],
            "objective": agent["objective"], "depth": agent["depth"], "parentId": agent["parentId"],
            "parentName": parent_name, "isRoot": is_root,
        },
        "agentStep": max_steps,
        "maxSteps": max_steps,
        "stepsRemaining": 0,
        "finalStep": True,
        "mustFinishThisTurn": True,
        "inboxMessages": inbox_messages or [],
        "recentMessages": recent_messages or [],
        "operatorTasks": [
            m for m in (inbox_messages or [])
            if isinstance(m, dict) and m.get("kind") == "operator_task"
        ],
        "childAgentResults": child_results[-12:],
        "yourRecentSteps": history[-3:],
        "existingFindings": existing_digest,
        "previousRuns": brief_history(prior_context, max_runs=5),
        "resumeContext": resume_info or {},
        "knowledgeGraph": graph_info or {},
        "sandbox": sandbox_info or {},
    }, ensure_ascii=False, indent=2)
    return system, user


def _coverage_prompt(*, target: TargetConfig, goal: str, ledger: CoverageLedger,
                     agents: list[dict[str, Any]], findings: list[dict[str, Any]],
                     sandbox_checks: list[dict[str, Any]], previous: list[dict[str, Any]],
                     round_no: int, max_rounds: int,
                     prior_context: dict[str, Any] | None = None) -> tuple[str, str]:
    agent_names = {a["id"]: a["name"] for a in agents}
    agents_digest = [{
        "id": a["id"], "name": a["name"], "role": a["role"],
        "parentName": agent_names.get(a.get("parentId")) if a.get("parentId") else None,
        "depth": a["depth"], "status": a["status"], "steps": a.get("steps", 0),
        "requests": a.get("requests", 0), "findings": a.get("findings", 0),
        "objective": _clip_text(a.get("objective") or "", 500),
        "summary": _clip_text(a.get("summary") or "", 600),
        "error": _clip_text(a.get("error") or "", 300),
    } for a in agents[:80]]
    findings_digest = [{
        "id": f.get("id"), "title": f.get("title"), "severity": f.get("severity"),
        "status": f.get("status"), "category": f.get("category"),
        "location": _clip_text(f.get("location") or "", 300),
    } for f in findings[:100]]
    checks_digest = [{
        "agent": c.get("agentName") or "",
        "step": c.get("step"),
        "command": _clip_text(c.get("command") or "", 320),
        "exitCode": c.get("exitCode"),
        "timedOut": bool(c.get("timedOut")),
        "stdout": _clip_text(c.get("stdout") or "", 500),
        "stderr": _clip_text(c.get("stderr") or "", 300),
    } for c in sandbox_checks[-60:]]
    coverage_payload = ledger.prompt_payload(limit=MAX_COVERAGE_ASSETS)
    for asset in coverage_payload.get("assets") or []:
        asset["checks"] = _clip_text(asset.get("checks") or "", 240)
        asset["note"] = _clip_text(asset.get("note") or "", 240)
    user = json.dumps({
        "goal": goal,
        "target": {
            "id": target.id, "kind": target.kind, "url": target.url, "host": target.host,
            "origin": target.origin, "description": target.description, "tags": target.tags,
        },
        "scopeRoot": ledger.scope_root,
        "round": round_no,
        "maxRemediationRounds": max_rounds,
        "coverage": coverage_payload,
        "previousRuns": brief_history(prior_context, max_runs=5),
        "agents": agents_digest,
        "findings": findings_digest,
        "sandboxChecks": checks_digest,
        "previousEvaluations": previous[-10:],
        "instructions": (
            "Evaluate whether 100% of the configured target scope is covered using only the recorded "
            "evidence above. Use previousRuns only as background on earlier attempts and remaining gaps; "
            "this run's coverage must be proven by this run's recorded evidence. Reply with a compact JSON "
            "object only: coverageComplete, coveragePercent, gaps (max 12, concise), summary (<=240 chars). "
            "Omit the assets list unless a specific asset must be added/updated; never echo verbose checks "
            "or notes. When coverageComplete=true, gaps must be empty."
        ),
    }, ensure_ascii=False, indent=2)
    return COVERAGE_EVALUATOR_SYSTEM, user


# --------------------------------------------------------------------------- engine
class RunEngine:
    def __init__(self, get_config: Callable[[], AppConfig], db: Database, kg: KnowledgeGraph):
        self.get_config = get_config
        self.db = db
        self.kg = kg
        self._lock = threading.RLock()
        self._stop_events: dict[str, threading.Event] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._live_runs: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------ public API
    def start_run(self, *, goal: str | None = None, target_ids: list[str] | None = None) -> dict[str, Any]:
        with self._lock:
            active = self.db.get_active_run()
            if active is not None:
                raise RunConflictError(f"Run '{active['id']}' is still {active['status']} — wait for it to finish or stop it first.")
            cfg = self.get_config()
            by_id = {t.id: t for t in cfg.targets}
            if target_ids:
                wanted: list[str] = []
                for tid in target_ids:
                    tid = str(tid).strip()
                    if tid and tid not in wanted:
                        wanted.append(tid)
                unknown = [tid for tid in wanted if tid not in by_id]
                if unknown:
                    raise ValueError(f"Unknown target(s): {', '.join(unknown)}")
                selected = wanted
            else:
                selected = [t.id for t in cfg.targets]
            if not selected:
                raise ValueError("No targets are configured. Add a target before starting a run.")
            run_id = _new_run_id()
            clean_goal = str(goal or "").strip()[:300] or f"Agentic reconnaissance of {len(selected)} target(s)"
            self.db.create_run(run_id, goal=clean_goal, target_ids=selected)
            stop_event = threading.Event()
            self._stop_events[run_id] = stop_event
            thread = threading.Thread(target=self._run, args=(run_id,), name=f"redteam-{run_id}", daemon=True)
            self._threads[run_id] = thread
            thread.start()
            return self.db.get_run(run_id) or {}

    def resume_run(self, run_id: str) -> dict[str, Any] | None:
        """Reopen a failed/stopped run (or one with incomplete targets) on the same run id."""
        with self._lock:
            run = self.db.get_run(run_id)
            if run is None:
                return None
            if run["status"] in ("queued", "running"):
                raise RunConflictError(f"Run '{run_id}' is still {run['status']} — wait for it to finish or stop it first.")
            active = self.db.get_active_run()
            if active is not None:
                raise RunConflictError(f"Run '{active['id']}' is still {active['status']} — wait for it to finish or stop it first.")
            targets = run.get("targets") or []
            incomplete = [t for t in targets if t.get("status") != "completed"]
            if run["status"] not in ("failed", "stopped") and not incomplete:
                raise ValueError(f"Run '{run_id}' is {run['status']} and has no failed or stopped targets to resume.")
            resumed = self.db.prepare_run_resume(run_id)
            if resumed is None:
                return None
            stop_event = threading.Event()
            self._stop_events[run_id] = stop_event
            thread = threading.Thread(target=self._run, args=(run_id,), name=f"redteam-{run_id}", daemon=True)
            self._threads[run_id] = thread
            thread.start()
            return self.db.get_run(run_id) or {}

    def _drain_operator_tasks(self, run_id: str) -> int:
        ctx = self._live_runs.get(run_id)
        deliver = ctx.get("deliver") if isinstance(ctx, dict) else None
        if not callable(deliver):
            return 0
        delivered = 0
        for task in self.db.list_run_tasks(run_id, limit=100, status="queued"):
            try:
                if deliver(task):
                    delivered += 1
            except Exception:
                continue
        return delivered

    def submit_operator_task(self, run_id: str, task: str, *, target_id: str | None = None,
                             agent_id: str | None = None, auto_resume: bool = False) -> dict[str, Any] | None:
        """Assign a live operator task to an agent; queue it for the next active turn."""
        clean_task = str(task or "").strip()
        if not clean_task:
            raise ValueError("task is required")
        if len(clean_task) > 4000:
            raise ValueError("task must be at most 4000 characters")
        with self._lock:
            run = self.db.get_run(run_id)
            if run is None:
                return None
            targets = [str(x) for x in (run.get("targetIds") or [])]
            target_id = str(target_id or "").strip() or None
            if target_id and target_id not in targets:
                raise ValueError(f"Target '{target_id}' is not part of run '{run_id}'.")
            agent: dict[str, Any] | None = None
            agent_id_clean = str(agent_id or "").strip() or None
            if agent_id_clean:
                agent = self.db.get_agent(agent_id_clean)
                if agent is None or str(agent.get("runId")) != run_id:
                    raise ValueError(f"Agent '{agent_id_clean}' is not part of run '{run_id}'.")
                if target_id and str(agent.get("targetId")) != target_id:
                    raise ValueError(
                        f"Agent '{agent_id_clean}' belongs to target '{agent.get('targetId')}', not '{target_id}'."
                    )
                target_id = target_id or str(agent.get("targetId"))
            active = run["status"] in ("queued", "running")
            incomplete_targets = [rt for rt in (run.get("targets") or []) if rt.get("status") != "completed"]
            resumable = run["status"] in ("failed", "stopped") or bool(incomplete_targets)
            if not active and not resumable:
                raise ValueError(f"Run '{run_id}' is {run['status']} with all targets completed; cannot assign a task.")
            if active and target_id:
                rt = next((x for x in (run.get("targets") or []) if x["targetId"] == target_id), None)
                if rt and rt.get("status") == "completed":
                    raise ValueError(f"Target '{target_id}' is already completed in this run.")
            if not target_id:
                live = self._live_runs.get(run_id)
                if isinstance(live, dict) and live.get("targetId") in targets:
                    target_id = str(live.get("targetId"))
            if not target_id:
                incomplete_ids = [str(rt["targetId"]) for rt in incomplete_targets]
                target_id = (incomplete_ids or targets or [None])[0]
            record = self.db.add_run_task(
                run_id, target_id=target_id, agent_id=agent_id_clean,
                agent_name=str(agent.get("name")) if agent else "", task=clean_task,
            )
            resumed = False
            if active:
                self._drain_operator_tasks(run_id)
            elif auto_resume and resumable:
                self.resume_run(run_id)
                resumed = True
            fresh = self.db.get_run_task(record["id"]) or record
            return {"task": fresh, "resumed": resumed, "active": active or resumed}

    def stop_run(self, run_id: str) -> dict[str, Any] | None:
        run = self.db.get_run(run_id)
        if run is None:
            return None
        if run["status"] not in ("queued", "running"):
            return run
        self.db.request_stop(run_id)
        event = self._stop_events.get(run_id)
        if event is not None:
            event.set()
        return self.db.get_run(run_id)

    def wait_for_run(self, run_id: str, timeout: float = 30.0) -> dict[str, Any] | None:
        """Block until a run reaches a terminal status (used by CLI/tests)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            run = self.db.get_run(run_id)
            if run is None:
                return None
            if run["status"] in ("completed", "failed", "stopped"):
                return run
            time.sleep(0.05)
        return self.db.get_run(run_id)

    # ------------------------------------------------------------------ events
    def _event(self, run_id: str, target_id: str | None, stage: str | None, type_: str,
               message: str, payload: dict[str, Any] | None = None) -> None:
        try:
            self.db.add_event(run_id=run_id, target_id=target_id, stage=stage, type=type_,
                              message=message[:900], payload=payload or {})
        except Exception:
            pass  # an event write failure must never abort a run

    # ------------------------------------------------------------------ run loop
    def _run(self, run_id: str) -> None:
        stop_event = self._stop_events[run_id]
        cfg = self.get_config()
        self.db.mark_run_running(run_id)
        run = self.db.get_run(run_id) or {}
        target_ids = list(run.get("targetIds") or [])
        attempt = int(run.get("resumeCount") or 0) + 1
        resumed = attempt > 1
        rt_by_id = {rt["targetId"]: rt for rt in (run.get("targets") or [])}
        completed_to_skip = [tid for tid in target_ids
                             if resumed and (rt_by_id.get(tid) or {}).get("status") == "completed"]
        self._event(
            run_id, None, None, "run.resumed" if resumed else "run.started",
            (f"Agentic recon run {run_id} resumed (attempt {attempt}) for {len(target_ids)} target(s)"
             if resumed else f"Agentic recon run {run_id} started for {len(target_ids)} target(s)"),
            {"runId": run_id, "targetIds": target_ids, "phase": "agentic-recon", "phaseName": PHASE_NAME,
             "goal": run.get("goal") or "",
             "attempt": attempt, "resumed": resumed, "resumeCount": attempt - 1,
             "completedTargetsSkipped": completed_to_skip,
             "llm": {"provider": cfg.llm.provider, "model": cfg.llm.model},
             "engine": cfg.engine.model_dump(),
             "toolEnforcer": "cybersecurity-tool-enforcer", "sandboxImage": sandbox_image()},
        )
        status = "completed"
        error: str | None = None
        try:
            by_id = {t.id: t for t in cfg.targets}
            for tid in target_ids:
                if stop_event.is_set() or self.db.is_stop_requested(run_id):
                    status = "stopped"
                    break
                if resumed and (rt_by_id.get(tid) or {}).get("status") == "completed":
                    continue
                target = by_id.get(tid)
                if target is None:
                    summary = {"error": "Target was removed from the configuration before the run reached it."}
                    self.db.finish_run_target(run_id, tid, "failed", summary=summary)
                    self._event(run_id, tid, None, "target.completed", f"[{tid}] Skipped: target is no longer configured",
                                {"targetId": tid, "status": "failed", "error": summary["error"]})
                    continue
                t_status, _summary = self._run_target(run_id, target, cfg, stop_event, attempt=attempt)
                if t_status == "stopped":
                    status = "stopped"
                    break
            if status != "stopped" and (stop_event.is_set() or self.db.is_stop_requested(run_id)):
                status = "stopped"
            run_now = self.db.get_run(run_id) or {}
            rt_list = run_now.get("targets") or []
            failed = [rt for rt in rt_list if rt["status"] == "failed"]
            if status == "completed" and rt_list and len(failed) == len(rt_list):
                status = "failed"
                details = [str((rt.get("summary") or {}).get("error") or "target failed") for rt in failed]
                error = ("All targets failed: " + "; ".join(details))[:900]
        except Exception as exc:  # engine bug / unexpected error -> run fails cleanly
            status = "failed"
            error = f"{type(exc).__name__}: {exc}"[:900]
        finally:
            report: dict[str, Any] | None = None
            report_error: str | None = None
            try:
                run_now = self.db.get_run(run_id) or {}
                for rt in run_now.get("targets") or []:
                    if rt["status"] in ("queued", "running"):
                        self.db.finish_run_target(run_id, rt["targetId"], "stopped" if status == "stopped" else "failed",
                                                  summary={"error": error or "Run ended before this target started."})
                        self.db.finish_orphan_agents(run_id, rt["targetId"], "stopped" if status == "stopped" else "failed",
                                                     error=error or "Run ended before this target finished.")
                try:
                    report = generate_report(self.db, run_id, self.get_config(), run_status=status)
                    report_meta = (report or {}).get("meta") or {}
                    report_error = str(report_meta.get("reportError") or "") or None
                except Exception as exc:
                    report_error = f"{type(exc).__name__}: {exc}"[:600]
                    try:
                        report = generate_failure_report(self.db, run_id, self.get_config(),
                                                         run_status=status, error=report_error)
                    except Exception:
                        report = None
                if report_error:
                    status = "failed"
                    if not error:
                        error = f"Report generation failed: {report_error}"[:900]
                run_now = self.db.get_run(run_id) or {}
                rt_list = run_now.get("targets") or []
                agents_now = self.db.list_agents(run_id=run_id)
                target_summaries = [rt.get("summary") or {} for rt in rt_list]
                summary: dict[str, Any] = {
                    "phaseName": PHASE_NAME,
                    "attempt": attempt,
                    "resumeCount": attempt - 1,
                    "targetCount": len(rt_list),
                    "completedTargets": sum(1 for rt in rt_list if rt["status"] == "completed"),
                    "failedTargets": sum(1 for rt in rt_list if rt["status"] == "failed"),
                    "stoppedTargets": sum(1 for rt in rt_list if rt["status"] == "stopped"),
                    "requests": int(run_now.get("requests") or 0),
                    "toolCalls": int(run_now.get("requests") or 0),
                    "mcpCalls": sum(int(s.get("mcpCallCount") or 0) for s in target_summaries),
                    "sandboxCommands": sum(int(s.get("sandboxCommandCount") or 0) for s in target_summaries),
                    "findings": int(run_now.get("findings") or 0),
                    "newFindings": int(run_now.get("newFindings") or 0),
                    "agentCount": len(agents_now),
                    "spawnedAgentCount": sum(1 for a in agents_now if a.get("parentId")),
                    "maxAgentDepth": max((int(a.get("depth") or 0) for a in agents_now), default=0),
                    "graphNodes": sum(int(rt.get("graphNodes") or 0) for rt in rt_list),
                    "graphEdges": sum(int(rt.get("graphEdges") or 0) for rt in rt_list),
                    "skillCallCount": sum(int(s.get("skillCallCount") or 0) for s in target_summaries),
                    "knowledgeActionCount": sum(int(s.get("knowledgeActionCount") or 0) for s in target_summaries),
                    "skillsLoaded": sorted({str(x) for s in target_summaries
                                            for x in (s.get("skillsLoaded") or [])}),
                    "reportAvailable": report is not None,
                    "toolEnforcer": "cybersecurity-tool-enforcer",
                    "sandboxImage": sandbox_image(),
                    "sandboxBackend": cfg.engine.sandboxBackend,
                    "llm": {"provider": cfg.llm.provider, "model": cfg.llm.model},
                }
                cov_summaries = [s.get("coverage") for s in target_summaries
                                 if isinstance(s.get("coverage"), dict)]
                cov_assets_total = sum(int(c.get("assetsTotal") or 0) for c in cov_summaries)
                cov_assets_covered = sum(int(c.get("assetsCovered") or 0) for c in cov_summaries)
                cov_evals = sum(int(c.get("evaluations") or 0) for c in cov_summaries)
                cov_gap_rounds = max((int(c.get("gapRounds") or 0) for c in cov_summaries), default=0)
                cov_targets_complete = sum(1 for c in cov_summaries if c.get("complete"))
                cov_percent = (round(100.0 * cov_assets_covered / cov_assets_total, 1)
                               if cov_assets_total else 0.0)
                cov_complete = bool(rt_list) and cov_targets_complete == len(rt_list)
                summary["coveragePercent"] = cov_percent
                summary["coverageComplete"] = cov_complete
                summary["coverage"] = {
                    "percent": cov_percent,
                    "complete": cov_complete,
                    "targetsTotal": len(rt_list),
                    "targetsComplete": cov_targets_complete,
                    "assetsTotal": cov_assets_total,
                    "assetsCovered": cov_assets_covered,
                    "evaluations": cov_evals,
                    "gapRounds": cov_gap_rounds,
                }
                coverage_warnings = [
                    {"targetId": rt["targetId"],
                     "warning": str((rt.get("summary") or {}).get("coverageWarning"))}
                    for rt in rt_list if (rt.get("summary") or {}).get("coverageWarning")
                ]
                if coverage_warnings:
                    summary["coverageWarnings"] = coverage_warnings
                if report_error:
                    summary["reportError"] = report_error
                try:
                    if report is not None:
                        narrative_ok = bool((report.get("meta") or {}).get("narrativeGenerated"))
                        self._event(
                            run_id, None, None, "report.generated",
                            (f"Report generated for {run_id}" if narrative_ok else
                             f"Report generated for {run_id} without an LLM narrative: {report_error or 'narrative generation failed'}"),
                            {"runId": run_id, "title": report["title"], "formats": ["json", "md", "html"],
                             "narrativeGenerated": narrative_ok, "reportError": report_error},
                        )
                    payload = {"runId": run_id, **summary}
                    if status == "completed":
                        self._event(
                            run_id, None, None, "run.completed",
                            f"Run {run_id} completed · {summary['toolCalls']} tool call(s) · {summary['findings']} finding(s) · {summary['agentCount']} agent(s)",
                            payload,
                        )
                    elif status == "stopped":
                        self._event(
                            run_id, None, None, "run.stopped",
                            f"Run {run_id} stopped by operator · {summary['toolCalls']} tool call(s) · {summary['findings']} finding(s) · {summary['agentCount']} agent(s)",
                            payload,
                        )
                    else:
                        self._event(
                            run_id, None, None, "run.failed",
                            f"Run {run_id} failed: {error or 'unknown error'}",
                            {**payload, "error": error},
                        )
                finally:
                    # Terminal status is written last so a reader that sees a terminal run
                    # also sees its report and terminal lifecycle events.
                    self.db.finish_run(run_id, status, error=error, summary=summary)
            finally:
                self._stop_events.pop(run_id, None)
                self._threads.pop(run_id, None)

    # ------------------------------------------------------------------ one target
    def _run_target(self, run_id: str, target: TargetConfig, cfg: AppConfig,
                    stop_event: threading.Event, *, attempt: int = 1) -> tuple[str, dict[str, Any]]:
        tid = target.id
        engine_cfg = cfg.engine
        extra_mcp_config = engine_cfg.effective_extra_mcp_servers()
        backend = engine_cfg.sandboxBackend
        sandbox_label = {"docker": "Docker sandbox", "local": "local shell",
                         "instabox": "Instabox shell"}.get(backend, "sandbox")
        if backend == "docker":
            sandbox_info = {
                "backend": "docker", "image": sandbox_image(), "workdir": "/workspace",
                "network": "host",
                "note": ("Each agent has its own persistent Docker container. Commands run via sh -lc. "
                         "Discover available tools, wordlists and the best tool for each task through "
                         "the cybersecurity-tool-enforcer MCP and the environment itself."),
            }
            sandbox_kind = "Docker sandbox container"
        elif backend == "local":
            sandbox_info = {
                "backend": "local", "image": "", "workdir": str(cfg.data_path() / "workspaces"),
                "network": "host",
                "note": ("Each agent has its own workspace directory on the harness host. Commands run "
                         "via sh -lc; the MCP runs as a local stdio process. Discover available tools, "
                         "wordlists and the best tool for each task through the MCP and the environment."),
            }
            sandbox_kind = "local host shell workspace"
        else:
            sandbox_info = {
                "backend": "instabox", "machine": engine_cfg.instaboxMachine, "image": "",
                "workdir": f"/tmp/rt-sbx-{run_id[-6:]}-<agent>", "network": "remote via Instabox",
                "note": ("Each agent runs shell commands on the configured Instabox machine via "
                         "ibx.sh in its own remote workspace. Discover available tools, wordlists and "
                         "the best tool for each task through the MCP and the remote environment."),
            }
            sandbox_kind = f"Instabox remote shell on {engine_cfg.instaboxMachine} via ibx.sh"
        ledger = CoverageLedger(target.host, target_spec=target.url, target_kind=target.kind)
        prior_context = build_target_history(self.db, tid, exclude_run_id=run_id)
        prior_run_ids = [
            str(r.get("runId"))
            for r in [*(prior_context.get("olderRuns") or []), *(prior_context.get("runs") or [])]
            if r.get("runId")
        ]
        run_before = self.db.get_run(run_id) or {}
        prior_rt = next((rt for rt in (run_before.get("targets") or []) if rt["targetId"] == tid), None)
        prior_summary = dict((prior_rt or {}).get("summary") or {})
        prior_rt_status = (prior_rt or {}).get("status")
        prior_attempt_agents: list[dict[str, Any]] = []
        resume_info: dict[str, Any] | None = None
        if attempt > 1:
            prior_attempt_agents = [
                a for a in self.db.list_agents(run_id=run_id, target_id=tid)
                if int(a.get("attempt") or 1) < attempt
            ]
            resume_info = {
                "attempt": attempt,
                "previousStatus": prior_rt_status,
                "previousError": prior_summary.get("error") or run_before.get("error"),
                "previousRequestCount": int((prior_rt or {}).get("requests") or 0),
                "previousFindingCount": int((prior_rt or {}).get("findings") or 0),
                "previousCoveragePercent": prior_summary.get("coveragePercent"),
                "previousCoverageComplete": prior_summary.get("coverageComplete"),
                "priorAgents": [
                    {"name": a.get("name"), "role": a.get("role"), "status": a.get("status"),
                     "summary": _clip_text(a.get("summary") or "", 800),
                     "error": _clip_text(a.get("error") or "", 500)}
                    for a in prior_attempt_agents[-20:]
                ],
                "existingFindingCount": len(self.db.list_findings(target_id=tid, limit=5000)),
            }
        self.db.start_run_target(run_id, tid)
        self._event(
            run_id, tid, None, "target.started",
            (f"Recon resumed for {tid} ({target.url}) · attempt {attempt}" if attempt > 1
             else f"Recon started for {tid} ({target.url})"),
                    {"targetId": tid, "url": target.url, "kind": target.kind,
                     "attempt": attempt, "resumed": attempt > 1,
                     "scopeRoot": ledger.scope_root,
                     "runNumber": prior_context.get("runNumber"),
                     "priorRunCount": prior_context.get("priorRunCount", 0),
                     "priorRunIds": prior_run_ids,
                     "engine": {"maxStepsPerAgent": engine_cfg.maxStepsPerAgent,
                                "maxAgentsPerTarget": engine_cfg.maxAgentsPerTarget,
                                "maxParallelAgents": engine_cfg.maxParallelAgents,
                                "maxDepth": engine_cfg.maxDepth,
                                "coverageReview": engine_cfg.coverageReview,
                                "maxCoverageRounds": engine_cfg.maxCoverageRounds,
                                "maxGapAgentsPerRound": engine_cfg.maxGapAgentsPerRound,
                                "sandboxBackend": engine_cfg.sandboxBackend,
                                "instaboxMachine": engine_cfg.instaboxMachine,
                                "instaboxAccount": engine_cfg.instaboxAccount,
                                "instaboxScript": engine_cfg.instaboxScript,
                                "mitmStudioMcpCommand": engine_cfg.mitmStudioMcpCommand,
                                "mitmStudioUrl": engine_cfg.mitmStudioUrl,
                                "extraMcpServerNames": sorted(extra_mcp_config)},
                     "toolEnforcer": "cybersecurity-tool-enforcer", "sandboxImage": sandbox_image(),
                     "sandboxBackend": backend,
                     "llm": {"provider": cfg.llm.provider, "model": cfg.llm.model}})
        if prior_context.get("priorRunCount"):
            self._event(
                run_id, tid, None, "context.loaded",
                (f"[{tid}] Loaded context from {prior_context.get('priorRunCount')} previous run(s) "
                 f"(current run #{prior_context.get('runNumber')}): "
                 + ", ".join(prior_run_ids[:6])
                 + (" …" if len(prior_run_ids) > 6 else "")),
                {"targetId": tid, "runNumber": prior_context.get("runNumber"),
                 "priorRunCount": prior_context.get("priorRunCount"),
                 "priorRunIds": prior_run_ids,
                 "includedRunCount": prior_context.get("includedRunCount"),
                 "detailRunCount": prior_context.get("detailRunCount")},
            )

        client = LLMClient(cfg)

        def llm_usage_sink(kind: str, *, agent_id: str | None = None):
            def _sink(record: dict[str, Any]) -> None:
                self.db.add_llm_usage(
                    run_id=run_id, target_id=tid, agent_id=agent_id,
                    kind=kind, usage=record,
                )
            return _sink

        run_goal = str((self.db.get_run(run_id) or {}).get("goal") or "")
        findings_recorded: list[dict[str, Any]] = []
        findings_by_fingerprint: dict[str, dict[str, Any]] = {}
        state: dict[str, int] = {
            "new_findings": 0, "graph_nodes": 0, "graph_edges": 0, "request_count": 0,
            "agent_count": 0, "spawned_count": 0, "max_depth": 0, "step_count": 0,
            "mcp_calls": 0, "sandbox_commands": 0, "spawn_seq": 0, "message_seq": 0,
            "skill_calls": 0, "knowledge_actions": 0,
        }
        prior_skills_loaded: set[str] = set()
        if attempt > 1 and prior_rt:
            state["request_count"] = int(prior_rt.get("requests") or 0)
            state["new_findings"] = int(prior_rt.get("newFindings") or 0)
            state["mcp_calls"] = int(prior_summary.get("mcpCallCount") or 0)
            state["sandbox_commands"] = int(prior_summary.get("sandboxCommandCount") or 0)
            state["agent_count"] = int(prior_summary.get("agentCount") or 0)
            state["spawned_count"] = int(prior_summary.get("spawnedAgentCount") or 0)
            state["max_depth"] = int(prior_summary.get("maxAgentDepth") or 0)
            state["step_count"] = int(prior_summary.get("agentSteps") or 0)
            state["skill_calls"] = int(prior_summary.get("skillCallCount") or 0)
            state["knowledge_actions"] = int(prior_summary.get("knowledgeActionCount") or 0)
            state["spawn_seq"] = max((int(a.get("spawnOrder") or 0) for a in prior_attempt_agents), default=0)
            prior_skills_loaded = {str(x) for x in (prior_summary.get("skillsLoaded") or []) if x}
            for prior_finding in self.db.list_findings(target_id=tid, limit=5000):
                findings_by_fingerprint.setdefault(str(prior_finding["fingerprint"]), prior_finding)
                findings_recorded.append(prior_finding)
        lock = threading.RLock()
        sandboxes: dict[str, AgentSandbox] = {}
        mcp_briefs: list[dict[str, str]] | None = None
        extra_mcp_catalog: list[dict[str, Any]] | None = None
        extra_mcp_schemas: dict[str, dict[str, Any]] | None = None
        extra_mcp_lock = threading.Lock()

        def build_extra_mcp_client(server_name: str, spec: dict[str, Any]) -> MCPClient:
            try:
                command = shlex.split(str(spec.get("command") or "").strip())
            except ValueError as exc:
                raise MCPError(f"Invalid command for extra MCP server '{server_name}': {exc}") from None
            if not command:
                raise MCPError(f"Extra MCP server '{server_name}' has an empty command.")
            raw_env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
            env = {str(k): str(v) for k, v in raw_env.items()}
            return MCPClient(command=command, timeout=float(spec.get("timeoutSeconds") or 60.0), env=env)

        messages_log: list[dict[str, Any]] = []
        inboxes: dict[str, list[dict[str, Any]]] = {}
        skill_library = SkillLibrary()
        skills_info = {"count": skill_library.count(), "actions": ["search", "load"]}
        loaded_skills: dict[str, list[dict[str, str]]] = {}
        self.kg.ensure_target(target, run_id)
        initial_graph = self.kg.stats(tid)
        state["graph_nodes"] = int(initial_graph.get("nodes") or 0)
        state["graph_edges"] = int(initial_graph.get("edges") or 0)
        abort_event = threading.Event()
        max_parallel = max(1, int(engine_cfg.maxParallelAgents))
        parallel_sem = threading.Semaphore(max_parallel)

        def skills_prompt_info(agent: dict[str, Any],
                               recent_steps: list[dict[str, Any]] | None = None) -> dict[str, Any]:
            query_parts = [
                str(part or "").strip() for part in (
                    agent.get("role"), agent.get("objective"), target.kind, target.host,
                    target.description, " ".join(target.tags or []),
                ) if str(part or "").strip()
            ]
            for step in (recent_steps or [])[-2:]:
                if not isinstance(step, dict):
                    continue
                if step.get("thought"):
                    query_parts.append(str(step["thought"])[:500])
                for item in (step.get("knowledge") or [])[:3]:
                    if isinstance(item, dict) and item.get("name"):
                        query_parts.append(str(item["name"])[:120])
            query = " ".join(query_parts)
            suggested: list[dict[str, Any]] = []
            if skill_library.count() and query.strip():
                try:
                    suggested = skill_library.search(query, limit=10).get("results", [])[:8]
                except Exception:
                    suggested = []
            with lock:
                loaded = list(loaded_skills.get(agent["id"], []))
            return {
                **skills_info,
                "usage": (
                    "Skills are optional playbooks. Proactively use action='search' with a topic, "
                    "tool, observation or objective to discover relevant techniques, then action='load' "
                    "with an exact skill id to read the best matches and adapt them intelligently to "
                    "the live evidence. Let the current observations guide which skill/tool is effective; "
                    "do not force a skill that does not fit."
                ),
                "suggested": suggested,
                "loaded": loaded,
            }

        def graph_prompt_info() -> dict[str, Any]:
            try:
                return self.kg.prompt_info(target)
            except Exception:
                return {"boards": [], "actions": ["knowledge", "links"]}

        def emit_graph_update(action: str, agent: dict[str, Any] | None = None,
                              board: str | None = None) -> dict[str, Any]:
            stats = self.kg.stats(tid)
            views = self.kg.target_views(tid)
            with lock:
                state["graph_nodes"] = int(stats.get("nodes") or 0)
                state["graph_edges"] = int(stats.get("edges") or 0)
            self._event(
                run_id, tid, None, "graph.updated",
                (f"[{tid}] Knowledge graph updated ({action}): {stats['nodes']} node(s), "
                 f"{stats['edges']} edge(s) across {len(views)} board(s)"),
                {"targetId": tid, "action": action, "board": board,
                 "nodeCount": stats["nodes"], "edgeCount": stats["edges"],
                 "boards": views,
                 "agentId": agent["id"] if agent else None,
                 "agentName": agent["name"] if agent else None},
            )
            return stats

        def should_stop() -> bool:
            return stop_event.is_set() or self.db.is_stop_requested(run_id)

        def should_halt() -> bool:
            return abort_event.is_set() or should_stop()

        def deliver_operator_task(task: dict[str, Any]) -> bool:
            if str(task.get("targetId") or tid) != tid:
                return False
            message = str(task.get("task") or "").strip()
            if not message:
                return False
            agents_now = self.db.list_agents(run_id=run_id, target_id=tid, attempt=attempt)
            active_agents = [a for a in agents_now if a.get("status") in ("queued", "running")]
            if not active_agents:
                return False
            chosen: dict[str, Any] | None = None
            if task.get("agentId"):
                chosen = next((a for a in active_agents if str(a.get("id")) == str(task.get("agentId"))), None)
            if chosen is None and task.get("agentName"):
                chosen = next((a for a in active_agents if str(a.get("name")) == str(task.get("agentName"))), None)
            if chosen is None:
                chosen = next((a for a in active_agents if not a.get("parentId")), active_agents[0])
            task_id = int(task["id"])
            rec = {
                "id": f"op-{task_id}", "fromId": "operator", "fromName": "Operator",
                "fromRole": "operator", "to": chosen["name"], "deliveredTo": [chosen["name"]],
                "message": message, "kind": "operator_task", "taskId": task_id,
                "viaMain": False, "viaMainName": None, "step": 0, "finalize": False,
                "createdAt": _utc_now(),
            }
            with lock:
                messages_log.append(rec)
                if len(messages_log) > 500:
                    del messages_log[:-500]
                inboxes.setdefault(chosen["id"], []).append(rec)
            self.db.update_run_task(
                task_id, status="delivered", target_id=tid, agent_id=chosen["id"],
                agent_name=chosen["name"], result=f"Delivered to {chosen['name']} ({chosen['id']})",
            )
            self.db.add_action(
                run_id=run_id, target_id=tid, agent_id=chosen["id"], tool="operator.task",
                category="message",
                label=f"Operator task #{task_id} → {chosen['name']}: {_clip_text(message, 100)}",
                arguments={"taskId": task_id, "operator": True, "task": message,
                           "targetId": tid, "agentId": chosen["id"], "agentName": chosen["name"]},
                result={"status": "delivered", "agentId": chosen["id"], "agentName": chosen["name"]},
                output_text=f"Operator task #{task_id} delivered to {chosen['name']}"[:600], ok=True,
            )
            self._event(
                run_id, tid, None, "operator.task",
                f"[Operator → {chosen['name']}] task #{task_id}: {_clip_text(message, 200)}",
                {"targetId": tid, "taskId": task_id, "agentId": chosen["id"],
                 "agentName": chosen["name"], "task": message[:2000], "status": "delivered"},
            )
            return True

        live_token = object()
        self._live_runs[run_id] = {
            "token": live_token, "targetId": tid, "attempt": attempt,
            "deliver": deliver_operator_task,
        }

        def take_inbox(agent_id: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
            try:
                self._drain_operator_tasks(run_id)
            except Exception:
                pass
            with lock:
                items = inboxes.pop(agent_id, [])
                recent = list(messages_log[-20:])
            return items, recent

        def route_messages(agent: dict[str, Any], messages: list[dict[str, str]],
                           step_no: int, *, finalize: bool = False) -> None:
            if not messages:
                return
            roster = self.db.list_agents(run_id=run_id, target_id=tid, attempt=attempt)
            root_agent = next((a for a in roster if not a.get("parentId")), None)
            by_name = {str(a.get("name") or "").lower(): a for a in roster}
            by_id = {str(a.get("id") or ""): a for a in roster}
            for item in messages:
                to_raw = str(item.get("to") or "main").strip()[:160] or "main"
                message = str(item.get("message") or "").strip()[:4000]
                if not message:
                    continue
                key = to_raw.lower().lstrip("@")
                targets: list[dict[str, Any]] = []
                if key in ("", "main", "root", "orchestrator", "parent", "meta"):
                    if root_agent:
                        targets = [root_agent]
                elif key in ("all", "*", "everyone", "broadcast"):
                    targets = [a for a in roster if a.get("id") != agent.get("id")]
                elif key in by_name:
                    targets = [by_name[key]]
                elif to_raw in by_id:
                    targets = [by_id[to_raw]]
                elif root_agent:
                    targets = [root_agent]
                with lock:
                    state["message_seq"] += 1
                    mid = f"msg-{state['message_seq']}"
                    rec = {
                        "id": mid, "fromId": agent["id"], "fromName": agent["name"],
                        "fromRole": agent.get("role") or "", "to": to_raw,
                        "deliveredTo": [t["name"] for t in targets],
                        "message": message,
                        "viaMain": bool(root_agent and agent.get("id") != root_agent.get("id")),
                        "viaMainName": root_agent.get("name") if root_agent else None,
                        "step": step_no, "finalize": bool(finalize),
                        "createdAt": _utc_now(),
                    }
                    messages_log.append(rec)
                    if len(messages_log) > 500:
                        del messages_log[:-500]
                    delivered_ids = set()
                    for target in targets:
                        inboxes.setdefault(target["id"], []).append(rec)
                        delivered_ids.add(target["id"])
                    if root_agent and agent.get("id") != root_agent.get("id"):
                        if root_agent["id"] not in delivered_ids:
                            inboxes.setdefault(root_agent["id"], []).append(rec)
                self.db.add_action(
                    run_id=run_id, target_id=tid, agent_id=agent["id"], tool="agent.message",
                    category="message",
                    label=f"{agent['name']} → {to_raw}: {_clip_text(message, 100)}",
                    arguments={"fromAgentId": agent["id"], "fromAgentName": agent["name"],
                               "fromRole": agent.get("role") or "", "to": to_raw,
                               "message": message, "step": step_no, "finalize": bool(finalize),
                               "viaMain": rec["viaMain"], "viaMainName": rec["viaMainName"]},
                    result={"messageId": mid, "deliveredTo": rec["deliveredTo"],
                            "viaMain": rec["viaMain"], "viaMainName": rec["viaMainName"]},
                    output_text=f"Message {mid}: {agent['name']} → {to_raw} · {_clip_text(message, 200)}",
                    ok=True,
                )
                self._event(
                    run_id, tid, None, "agent.message",
                    f"[{agent['name']} → {to_raw}] {_clip_text(message, 200)}",
                    {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                     "to": to_raw, "deliveredTo": rec["deliveredTo"], "message": message[:2000],
                     "viaMain": rec["viaMain"], "viaMainName": rec["viaMainName"],
                     "messageId": mid, "step": step_no},
                )

        def target_summary(error_text: str | None = None,
                           warning_text: str | None = None) -> dict[str, Any]:
            cov = ledger.summary()
            out: dict[str, Any] = {
                "url": target.url, "host": target.host, "authorizationBasis": AUTHORIZATION_BASIS,
                "reachable": state["sandbox_commands"] > 0,
                "dns": {"addresses": [], "names": [], "error": None},
                "technologies": [], "cookies": 0, "controls": {},
                "robotsPresent": False, "securityTxtPresent": False,
                "requestCount": state["request_count"], "toolCallCount": state["request_count"],
                "mcpCallCount": state["mcp_calls"], "sandboxCommandCount": state["sandbox_commands"],
                "findingCount": len(findings_recorded), "newFindings": state["new_findings"],
                "agentCount": state["agent_count"], "spawnedAgentCount": state["spawned_count"],
                "maxAgentDepth": state["max_depth"], "agentSteps": state["step_count"],
                "graphNodes": state["graph_nodes"], "graphEdges": state["graph_edges"],
                "coveragePercent": cov["percent"], "coverageComplete": cov["complete"],
                "coverage": cov,
                "messageCount": len(messages_log),
                "skillCallCount": state["skill_calls"],
                "knowledgeActionCount": state["knowledge_actions"],
                "skillsLoaded": sorted(
                    {item["id"] for items in loaded_skills.values() for item in items} | prior_skills_loaded
                ),
                "attempt": attempt,
                "sandboxImage": sandbox_image(), "sandboxBackend": backend,
                "llm": {"provider": cfg.llm.provider, "model": cfg.llm.model},
                "runNumber": int(prior_context.get("runNumber") or 1),
                "priorRunCount": int(prior_context.get("priorRunCount") or 0),
                "priorRunIds": prior_run_ids,
            }
            if error_text:
                out["error"] = error_text
            if warning_text:
                out["coverageWarning"] = warning_text
            return out

        def finish(status: str, summary: dict[str, Any], message: str) -> tuple[str, dict[str, Any]]:
            self.db.finish_run_target(run_id, tid, status, summary=summary)
            finish_payload: dict[str, Any] = {
                "targetId": tid, "status": status, "error": summary.get("error"),
                "toolCalls": summary.get("toolCallCount", 0),
                "mcpCalls": summary.get("mcpCallCount", 0),
                "sandboxCommands": summary.get("sandboxCommandCount", 0),
                "findings": summary.get("findingCount", 0),
                "newFindings": summary.get("newFindings", 0),
                "agents": summary.get("agentCount", 0),
                "spawnedAgents": summary.get("spawnedAgentCount", 0),
                "coveragePercent": summary.get("coveragePercent", 0.0),
                "coverageComplete": summary.get("coverageComplete", False),
                "graphNodes": summary.get("graphNodes", 0), "graphEdges": summary.get("graphEdges", 0),
            }
            if summary.get("coverageWarning"):
                finish_payload["coverageWarning"] = summary["coverageWarning"]
            self._event(run_id, tid, None, "target.completed", message, finish_payload)
            return status, summary

        def bump_tool(agent: dict[str, Any], kind: str) -> None:
            with lock:
                state["request_count"] += 1
                if kind == "mcp":
                    state["mcp_calls"] += 1
                elif kind == "sandbox":
                    state["sandbox_commands"] += 1
            self.db.bump_request(run_id, tid)
            self.db.bump_agent(agent["id"], requests=1)

        def emit_coverage(action: str, source: str, changed: list[dict[str, Any]],
                          agent: dict[str, Any] | None = None) -> None:
            if not changed:
                return
            snap = ledger.summary()
            self._event(
                run_id, tid, None, "coverage.updated",
                (f"[{tid}] coverage {snap['percent']}% "
                 f"({snap['assetsCovered']}/{snap['assetsTotal']} assets covered) · {action}"),
                {"targetId": tid, "action": action, "source": source,
                 "agentId": agent["id"] if agent else None,
                 "agentName": agent["name"] if agent else source,
                 "changed": [{"asset": c["asset"], "type": c["type"], "status": c["status"]}
                             for c in changed[:50]],
                 "coveragePercent": snap["percent"], "coverageComplete": snap["complete"],
                 "assetsTotal": snap["assetsTotal"], "assetsCovered": snap["assetsCovered"]},
            )

        def coverage_digest() -> dict[str, Any]:
            with lock:
                return ledger.prompt_payload()

        def merge_agent_coverage(agent: dict[str, Any], items: list[dict[str, Any]],
                                 *, finalize: bool = False) -> None:
            if not items:
                return
            with lock:
                changed = ledger.merge(items, source=f"agent:{agent['name']}", authoritative=False)
                if changed:
                    emit_coverage("agent-finalize-coverage" if finalize else "agent-coverage",
                                  f"agent:{agent['name']}", changed, agent)

        def extract_and_record_hosts(agent: dict[str, Any], stdout_text: str) -> None:
            hosts = extract_scope_hosts(stdout_text, ledger.scope_root)
            if not hosts:
                return
            with lock:
                changed = ledger.add_extracted(hosts, source=f"sandbox:{agent['name']}")
                if changed:
                    emit_coverage("sandbox-discovery", f"sandbox:{agent['name']}", changed, agent)

        def record_finding(agent: dict[str, Any], step: int, item: dict[str, Any]) -> tuple[dict[str, Any], bool]:
            with lock:
                return _record_finding_locked(agent, step, item)

        def _record_finding_locked(agent: dict[str, Any], step: int,
                                   item: dict[str, Any]) -> tuple[dict[str, Any], bool]:
            existing = findings_by_fingerprint.get(item["fingerprint"])
            if existing is not None:
                self.db.add_action(
                    run_id=run_id, target_id=tid, agent_id=agent["id"], tool="finding.record",
                    category="analysis",
                    label=f"Duplicate finding skipped · {item['severity']} · {item['title']}",
                    arguments={"fingerprint": item["fingerprint"], "category": item["category"],
                               "agentId": agent["id"], "agentName": agent["name"], "step": step,
                               "duplicateInRun": True},
                    result={"findingId": existing["id"], "isNew": False, "duplicateInRun": True,
                            "severity": item["severity"], "status": existing["status"],
                            "confidence": existing.get("confidence"), "agentId": agent["id"],
                            "agentName": agent["name"]},
                    output_text=f"Duplicate of {existing['id']} in this run · {item['title']}"[:600],
                    ok=True,
                )
                return existing, False
            finding, is_new = self.db.upsert_finding(
                tid, item["fingerprint"], run_id=run_id, title=item["title"], severity=item["severity"],
                category=item["category"], description=item["description"], location=item["location"],
                evidence=item["evidence"], remediation=item["remediation"], references=item["references"],
                confidence=item["confidence"],
            )
            with lock:
                findings_by_fingerprint[item["fingerprint"]] = finding
                findings_recorded.append(finding)
                if is_new:
                    state["new_findings"] += 1
            self.db.bump_findings(run_id, tid, new_count=1 if is_new else 0)
            self.db.bump_agent(agent["id"], findings=1)
            self.db.add_action(
                run_id=run_id, target_id=tid, agent_id=agent["id"], tool="finding.record", category="analysis",
                label=f"Record {item['severity']} finding · {item['title']}",
                arguments={"fingerprint": item["fingerprint"], "category": item["category"],
                           "agentId": agent["id"], "agentName": agent["name"], "step": step},
                result={"findingId": finding["id"], "isNew": is_new, "severity": item["severity"],
                        "status": finding["status"], "confidence": item["confidence"],
                        "agentId": agent["id"], "agentName": agent["name"]},
                output_text=f"{finding['id']} · {item['severity']} · {item['title']}"[:600], ok=True,
            )
            self._event(
                run_id, tid, None, "finding.recorded",
                f"New finding from {agent['name']}: [{item['severity']}] {item['title']} ({finding['id']})"
                if is_new else
                f"Finding re-observed by {agent['name']}: [{item['severity']}] {item['title']} ({finding['id']})",
                {"targetId": tid, "findingId": finding["id"], "title": item["title"],
                 "severity": item["severity"], "category": item["category"], "location": item["location"],
                 "status": finding["status"], "isNew": is_new, "fingerprint": item["fingerprint"],
                 "agentId": agent["id"], "agentName": agent["name"]},
            )
            try:
                self.kg.record_finding(target, finding, run_id=run_id, ensure=False)
                emit_graph_update("finding", agent, BOARD_KEY)
            except Exception as exc:
                self._event(
                    run_id, tid, None, "agent.warning",
                    f"[{agent['name']}] graph update for finding failed: {type(exc).__name__}: {exc}"[:900],
                    {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                     "step": step, "error": f"{type(exc).__name__}: {exc}"},
                )
            return finding, is_new

        def record_knowledge_items(agent: dict[str, Any], step_no: int,
                                   items: list[dict[str, Any]], links: list[dict[str, Any]],
                                   step_record: dict[str, Any]) -> None:
            changed_boards: set[str] = set()
            for item in items:
                if should_halt():
                    raise _AgentStopped()
                bump_tool(agent, "graph")
                with lock:
                    state["knowledge_actions"] += 1
                started = time.monotonic()
                try:
                    node = self.kg.record_knowledge(target, item, run_id=run_id, agent=agent)
                except Exception as exc:
                    msg = f"{type(exc).__name__}: {exc}"
                    self.db.add_action(
                        run_id=run_id, target_id=tid, agent_id=agent["id"], tool="graph.knowledge",
                        category="graph", label=f"{agent['name']} · graph knowledge failed",
                        arguments={"agentId": agent["id"], "agentName": agent["name"], "step": step_no,
                                   "graph": item.get("graph"), "kind": item.get("kind"),
                                   "name": item.get("name")},
                        result={"error": msg}, output_text=f"Graph knowledge failed: {msg}",
                        ok=False, error=msg,
                    )
                    self._event(run_id, tid, None, "agent.warning",
                                f"[{agent['name']}] graph knowledge skipped: {msg}"[:900],
                                {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                                 "step": step_no, "error": msg})
                    continue
                duration = int((time.monotonic() - started) * 1000)
                changed_boards.add(node["graph"])
                self.db.add_action(
                    run_id=run_id, target_id=tid, agent_id=agent["id"], tool="graph.knowledge",
                    category="graph",
                    label=(f"{agent['name']} · graph {node['graph']} · {node['kind']}: "
                           f"{_clip_text(node['name'], 80)}"),
                    arguments={"agentId": agent["id"], "agentName": agent["name"], "step": step_no,
                               "graph": node["graph"], "kind": node["kind"], "key": node["key"],
                               "name": node["name"], "properties": item.get("properties") or {}},
                    result=node,
                    output_text=f"{node['graph']} · {node['kind']} · {node['name']}"[:600],
                    ok=True, duration_ms=duration,
                )
                self._event(
                    run_id, tid, None, "graph.knowledge",
                    f"[{agent['name']}] graph {node['graph']} · {node['kind']}: {_clip_text(node['name'], 160)}",
                    {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                     "step": step_no, "graph": node["graph"], "kind": node["kind"],
                     "key": node["key"], "name": node["name"]},
                )
                props = item.get("properties") if isinstance(item.get("properties"), dict) else {}
                step_record.setdefault("knowledge", []).append({
                    "graph": node["graph"], "kind": node["kind"],
                    "key": node["key"], "name": node["name"],
                    "note": _clip_text(props.get("note") or props.get("description") or "", 180),
                })
            for link in links:
                if should_halt():
                    raise _AgentStopped()
                bump_tool(agent, "graph")
                with lock:
                    state["knowledge_actions"] += 1
                started = time.monotonic()
                try:
                    edge = self.kg.record_link(target, link, run_id=run_id, agent=agent)
                except Exception as exc:
                    msg = f"{type(exc).__name__}: {exc}"
                    self.db.add_action(
                        run_id=run_id, target_id=tid, agent_id=agent["id"], tool="graph.link",
                        category="graph", label=f"{agent['name']} · graph link failed",
                        arguments={"agentId": agent["id"], "agentName": agent["name"], "step": step_no,
                                   "graph": link.get("graph"), "from": link.get("from"),
                                   "to": link.get("to"), "relation": link.get("relation")},
                        result={"error": msg}, output_text=f"Graph link failed: {msg}",
                        ok=False, error=msg,
                    )
                    self._event(run_id, tid, None, "agent.warning",
                                f"[{agent['name']}] graph link skipped: {msg}"[:900],
                                {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                                 "step": step_no, "error": msg})
                    continue
                duration = int((time.monotonic() - started) * 1000)
                changed_boards.add(edge["graph"])
                label = (f"{agent['name']} · graph {edge['graph']} · "
                         f"{edge['from']['name']} -[{edge['relation']}]-> {edge['to']['name']}")
                self.db.add_action(
                    run_id=run_id, target_id=tid, agent_id=agent["id"], tool="graph.link",
                    category="graph", label=label[:300],
                    arguments={"agentId": agent["id"], "agentName": agent["name"], "step": step_no,
                               "graph": edge["graph"], "from": link.get("from"),
                               "to": link.get("to"), "relation": edge["relation"],
                               "properties": link.get("properties") or {}},
                    result=edge,
                    output_text=f"{edge['graph']} · {edge['from']['name']} -[{edge['relation']}]-> {edge['to']['name']}"[:600],
                    ok=True, duration_ms=duration,
                )
                self._event(
                    run_id, tid, None, "graph.link",
                    f"[{agent['name']}] graph {edge['graph']} · "
                    f"{_clip_text(edge['from']['name'], 100)} -[{edge['relation']}]-> "
                    f"{_clip_text(edge['to']['name'], 100)}",
                    {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                     "step": step_no, "graph": edge["graph"], "relation": edge["relation"],
                     "from": edge["from"], "to": edge["to"]},
                )
                step_record.setdefault("links", []).append({
                    "graph": edge["graph"], "relation": edge["relation"],
                    "from": edge["from"]["name"], "to": edge["to"]["name"],
                })
            if changed_boards:
                try:
                    emit_graph_update("agent-knowledge", agent, board=",".join(sorted(changed_boards)))
                except Exception:
                    pass

        # ------------------------------------------------------------ agent runtime
        def create_agent_record(parent: dict[str, Any] | None, spec: dict[str, str], depth: int,
                                *, is_root: bool = False) -> tuple[dict[str, Any] | None, str | None]:
            with lock:
                if not is_root:
                    if depth > engine_cfg.maxDepth:
                        return None, f"Maximum agent depth {engine_cfg.maxDepth} reached."
                    if state["agent_count"] >= engine_cfg.maxAgentsPerTarget:
                        return None, f"Maximum of {engine_cfg.maxAgentsPerTarget} agents per target reached."
                state["spawn_seq"] += 1
                spawn_order = state["spawn_seq"]
                state["agent_count"] += 1
                state["max_depth"] = max(state["max_depth"], depth)
                if parent is not None:
                    state["spawned_count"] += 1
            try:
                agent = self.db.create_agent(
                    run_id=run_id, target_id=tid, parent_id=parent["id"] if parent else None,
                    name=spec["name"], role=spec["role"], objective=spec["objective"],
                    depth=depth, spawn_order=spawn_order,
                    provider=cfg.llm.provider, model=cfg.llm.model, attempt=attempt,
                )
            except Exception:
                with lock:
                    state["agent_count"] -= 1
                    if parent is not None:
                        state["spawned_count"] -= 1
                raise
            self._event(
                run_id, tid, None, "agent.spawned",
                (f"Spawned agent {agent['name']} ({agent['role']}) · depth {depth}"
                 + (f" by {parent['name']}" if parent else " as root orchestrator")),
                {"targetId": tid, "agentId": agent["id"], "name": agent["name"], "role": agent["role"],
                 "objective": agent["objective"], "parentId": agent["parentId"],
                 "parentName": parent["name"] if parent else None, "depth": depth,
                 "spawnOrder": spawn_order, "spawnedBy": parent["name"] if parent else "engine"},
            )
            return agent, None

        def finish_stopped(agent: dict[str, Any], step: int) -> None:
            reason = ("Stopped because another agent failed."
                      if abort_event.is_set() and not should_stop() else "Stopped by operator.")
            self.db.finish_agent(agent["id"], "stopped", summary=f"{reason[:-1]} at step {step}.")
            self._event(
                run_id, tid, None, "agent.stopped",
                f"[{agent['name']}] {reason[0].lower() + reason[1:-1]} at step {step}",
                {"targetId": tid, "agentId": agent["id"], "name": agent["name"], "role": agent["role"],
                 "status": "stopped", "step": step},
            )

        def submit_agent_batch(parent: dict[str, Any] | None,
                               children: list[dict[str, Any]]) -> tuple[Any, list[tuple[int, dict[str, Any], Any]]]:
            """Start a sibling batch immediately, bounded globally by maxParallelAgents."""
            if not children:
                return None, []
            workers = max(1, min(len(children), max_parallel))
            pool = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="rt-agent")
            entries: list[tuple[int, dict[str, Any], Any]] = []
            for idx, child in enumerate(children):
                entries.append((idx, child, pool.submit(run_agent, child, parent)))
            return pool, entries

        def collect_agent_batch(parent: dict[str, Any] | None, pool: Any,
                                entries: list[tuple[int, dict[str, Any], Any]], *,
                                wrap_child_failure: bool = True) -> list[dict[str, Any]]:
            """Wait for a submitted batch, aborting siblings promptly on the first failure."""
            if not entries:
                if pool is not None:
                    pool.shutdown(wait=True)
                return []
            results: dict[int, dict[str, Any]] = {}
            errors: dict[int, BaseException] = {}
            child_by_idx = {idx: child for idx, child, _fut in entries}
            try:
                fut_to_idx = {fut: idx for idx, _child, fut in entries}
                for fut in as_completed(fut_to_idx):
                    idx = fut_to_idx[fut]
                    try:
                        results[idx] = fut.result()
                    except BaseException as exc:  # noqa: BLE001
                        errors[idx] = exc
            finally:
                pool.shutdown(wait=True)
            if errors:
                if should_stop():
                    raise _AgentStopped()
                for idx in sorted(errors):
                    exc = errors[idx]
                    if isinstance(exc, _AgentFailed):
                        if wrap_child_failure:
                            raise _AgentFailed(
                                f"Child agent '{child_by_idx[idx]['name']}' failed: {exc.message}",
                                agent=parent, phase=exc.phase, emit_event=False,
                            ) from None
                        raise exc
                raise _AgentStopped()
            return [results[i] for i in sorted(results)]

        def run_agent_batch(parent: dict[str, Any] | None, children: list[dict[str, Any]], *,
                            wrap_child_failure: bool = True) -> list[dict[str, Any]]:
            pool, entries = submit_agent_batch(parent, children)
            if not entries:
                return []
            return collect_agent_batch(parent, pool, entries, wrap_child_failure=wrap_child_failure)

        def run_agent(agent: dict[str, Any], parent: dict[str, Any] | None = None) -> dict[str, Any]:
            nonlocal mcp_briefs, extra_mcp_catalog, extra_mcp_schemas
            if should_halt():
                finish_stopped(agent, 0)
                raise _AgentStopped()
            with lock:
                agent = self.db.get_agent(agent["id"]) or agent
            history: list[dict[str, Any]] = []
            child_results: list[dict[str, Any]] = []
            step_no = 0
            agent_mcp: MCPClient | None = None
            agent_extra_mcp: dict[str, MCPClient] = {}
            batch_pool: Any = None
            batch_entries: list[tuple[int, dict[str, Any], Any]] = []
            parallel_sem.acquire()
            holding_slot = True
            try:
                if should_halt():
                    finish_stopped(agent, 0)
                    raise _AgentStopped()
                self.db.start_agent(agent["id"])
                self._event(
                    run_id, tid, None, "agent.started",
                    f"[{agent['name']}] started ({agent['role']}) · objective: {agent['objective'][:160]}",
                    {"targetId": tid, "agentId": agent["id"], "name": agent["name"], "role": agent["role"],
                     "depth": agent["depth"], "parentId": agent["parentId"]},
                )
            except BaseException:
                parallel_sem.release()
                raise
            try:
                with lock:
                    sandbox = sandboxes.get(agent["id"])
                    if sandbox is None:
                        sandbox = AgentSandbox(
                            run_id=run_id, target_id=tid, agent_id=agent["id"],
                            backend=engine_cfg.sandboxBackend,
                            instabox_machine=engine_cfg.instaboxMachine,
                            instabox_account=engine_cfg.instaboxAccount,
                            instabox_script=engine_cfg.instaboxScript,
                            workspace_root=str(cfg.data_path() / "workspaces"),
                        )
                        sandboxes[agent["id"]] = sandbox
                try:
                    sandbox.start()
                except SandboxError as exc:
                    msg = client.safe_error(str(exc))
                    self.db.add_action(
                        run_id=run_id, target_id=tid, agent_id=agent["id"], tool="sandbox.exec",
                        category="sandbox", label=f"{agent['name']} · start {sandbox_label}",
                        arguments={"agentId": agent["id"], "agentName": agent["name"],
                                   "agentRole": agent["role"], "step": 0, "command": "(start sandbox)",
                                   "container": sandbox.name, "image": sandbox.image,
                                   "sandboxBackend": backend},
                        result={"error": msg}, output_text=f"Sandbox start failed: {msg}",
                        ok=False, error=msg,
                    )
                    raise _AgentFailed(f"{sandbox_label} failed: {msg}", agent=agent, phase="sandbox") from None

                def get_agent_mcp() -> MCPClient:
                    nonlocal agent_mcp
                    if agent_mcp is None:
                        try:
                            launch = sandbox.mcp_command()
                        except SandboxError as exc:
                            raise MCPError(client.safe_error(str(exc))) from None
                        if launch is None:
                            bin_name = (os.environ.get("REDTEAM_TOOL_ENFORCER_CONTAINER_BIN", "").strip()
                                        or "cyber-tool-enforcer-mcp")
                            candidate = MCPClient(
                                command=["docker", "exec", "-i", sandbox.name, bin_name], timeout=60.0,
                            )
                        else:
                            cmd, env = launch
                            candidate = MCPClient(command=cmd, timeout=60.0, env=env)
                        candidate.start()
                        agent_mcp = candidate
                    return agent_mcp

                def get_agent_extra_mcp(server_name: str) -> MCPClient:
                    client_obj = agent_extra_mcp.get(server_name)
                    if client_obj is None:
                        spec = extra_mcp_config.get(server_name)
                        if spec is None:
                            raise MCPError(f"Extra MCP server '{server_name}' is not configured.")
                        candidate = build_extra_mcp_client(server_name, spec)
                        candidate.start()
                        agent_extra_mcp[server_name] = candidate
                        client_obj = candidate
                    return client_obj

                def ensure_extra_mcp_catalog() -> list[dict[str, Any]]:
                    nonlocal extra_mcp_catalog, extra_mcp_schemas
                    if extra_mcp_catalog is not None:
                        return extra_mcp_catalog
                    with extra_mcp_lock:
                        if extra_mcp_catalog is not None:
                            return extra_mcp_catalog
                        catalog: list[dict[str, Any]] = []
                        schemas: dict[str, dict[str, Any]] = {}
                        for server_name, spec in extra_mcp_config.items():
                            probe: MCPClient | None = None
                            listed: list[dict[str, Any]] = []
                            instructions = ""
                            try:
                                probe = build_extra_mcp_client(server_name, spec)
                                probe.start()
                                listed = probe.list_tools()
                                instructions = str(probe.instructions or "")
                            except MCPError as exc:
                                msg = client.safe_error(str(exc))
                                self.db.add_action(
                                    run_id=run_id, target_id=tid, agent_id=agent["id"], tool="mcp.call",
                                    category="mcp", label=f"{agent['name']} · start {server_name} MCP failed",
                                    arguments={"agentId": agent["id"], "agentName": agent["name"],
                                               "step": 0, "server": server_name,
                                               "tool": "initialize", "arguments": {}},
                                    result={"isError": True, "error": msg},
                                    output_text=f"{server_name} MCP start failed: {msg}", ok=False, error=msg,
                                )
                                raise _AgentFailed(
                                    f"{server_name} MCP failed to start: {msg}", agent=agent, phase="mcp",
                                ) from None
                            finally:
                                if probe is not None:
                                    try:
                                        probe.stop()
                                    except Exception:
                                        pass
                            tools = [t for t in listed if isinstance(t, dict) and t.get("name")]
                            if not tools:
                                msg = f"{server_name} MCP returned no usable tools."
                                self.db.add_action(
                                    run_id=run_id, target_id=tid, agent_id=agent["id"], tool="mcp.call",
                                    category="mcp", label=f"{agent['name']} · {server_name} MCP has no tools",
                                    arguments={"agentId": agent["id"], "agentName": agent["name"],
                                               "step": 0, "server": server_name,
                                               "tool": "tools/list", "arguments": {}},
                                    result={"isError": True, "error": msg},
                                    output_text=msg, ok=False, error=msg,
                                )
                                raise _AgentFailed(msg, agent=agent, phase="mcp")
                            catalog.append({
                                "name": server_name,
                                "instructions": _clip_text(instructions, 600) if instructions else "",
                                "tools": [_extra_tool_prompt_brief(t) for t in tools],
                            })
                            for tool in tools:
                                tname = str(tool.get("name") or "")
                                if not tname or tname in schemas:
                                    continue
                                schema = tool.get("inputSchema")
                                schemas[tname] = {
                                    "server": server_name,
                                    "schema": schema if isinstance(schema, dict) else {},
                                }
                        extra_mcp_catalog = catalog
                        extra_mcp_schemas = schemas
                        return catalog

                if mcp_briefs is None:
                    try:
                        listed = get_agent_mcp().list_tools()
                    except MCPError as exc:
                        msg = client.safe_error(str(exc))
                        self.db.add_action(
                            run_id=run_id, target_id=tid, agent_id=agent["id"], tool="mcp.call",
                            category="mcp", label=f"{agent['name']} · start MCP in sandbox failed",
                            arguments={"agentId": agent["id"], "agentName": agent["name"], "step": 0,
                                       "server": "cybersecurity-tool-enforcer", "container": sandbox.name,
                                       "tool": "initialize", "arguments": {}},
                            result={"isError": True, "error": msg},
                            output_text=f"MCP start failed: {msg}", ok=False, error=msg,
                        )
                        raise _AgentFailed(
                            f"Tool-enforcer MCP failed to start in sandbox: {msg}",
                            agent=agent, phase="mcp",
                        ) from None
                    briefs = [t for t in listed if t.get("name") in AGENT_MCP_TOOLS]
                    if not briefs:
                        msg = "Tool-enforcer MCP returned no usable tools."
                        self._event(run_id, tid, None, "mcp.failed", f"[{agent['name']}] {msg}",
                                    {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                                     "phase": "mcp", "error": msg})
                        raise _AgentFailed(msg, agent=agent, phase="mcp", emit_event=False)
                    with lock:
                        if mcp_briefs is None:
                            mcp_briefs = briefs

                extra_catalog = ensure_extra_mcp_catalog()
                extra_tool_schemas = dict(extra_mcp_schemas or {})

                max_steps = int(engine_cfg.maxStepsPerAgent)
                for step_no in range(1, max_steps):
                    if should_halt():
                        raise _AgentStopped()
                    existing = self.db.list_findings(target_id=tid, limit=1000)
                    roster = self.db.list_agents(run_id=run_id, target_id=tid, attempt=attempt)
                    inbox_now, recent_now = take_inbox(agent["id"])
                    with lock:
                        can_spawn = (agent["depth"] < engine_cfg.maxDepth
                                     and state["agent_count"] < engine_cfg.maxAgentsPerTarget)
                        spawn_slots = max(0, engine_cfg.maxAgentsPerTarget - state["agent_count"])
                        briefs_now = list(mcp_briefs or [])
                    system, user = _agent_prompt(
                        agent, target, run_goal, existing, roster, step_no, child_results,
                        history, can_spawn, spawn_slots, parent["name"] if parent else None,
                        briefs_now, engine_cfg, coverage_digest(), ledger.scope_root,
                        sandbox_info, sandbox_kind, inbox_now, recent_now, extra_catalog,
                        skills_prompt_info(agent, history[-2:]), graph_prompt_info(),
                        prior_context=prior_context, resume_info=resume_info,
                    )
                    step_result = None
                    parsed: dict[str, Any] | None = None
                    last_validation_error: str | None = None
                    for response_attempt in range(1, 3):
                        prompt_user = user if response_attempt == 1 else (
                            user + f"\n\nYour previous response was rejected: {last_validation_error}. "
                            "Return ONLY one JSON object matching the required schema."
                        )
                        try:
                            step_result = client.chat_json(
                                system=system, user=prompt_user, schema=AGENT_STEP_SCHEMA,
                                schema_name="agent_step", max_tokens=MAX_AGENT_STEP_TOKENS, temperature=0.2,
                                usage_sink=llm_usage_sink("agent_step", agent_id=agent["id"]),
                            )
                        except LLMError as exc:
                            msg = client.safe_error(exc)
                            self.db.add_action(
                                run_id=run_id, target_id=tid, agent_id=agent["id"], tool="agent.step",
                                category="llm", label=f"{agent['name']} · step {step_no} · LLM call failed",
                                arguments={"agentId": agent["id"], "agentName": agent["name"],
                                           "agentRole": agent["role"], "step": step_no,
                                           "provider": cfg.llm.provider, "model": cfg.llm.model},
                                result={"provider": cfg.llm.provider, "model": cfg.llm.model, "error": msg},
                                output_text=f"LLM call failed: {msg}", ok=False, error=msg,
                            )
                            raise _AgentFailed(msg, agent=agent, phase="agent") from None
                        try:
                            parsed = _validate_agent_step(step_result.data, extra_tools=extra_tool_schemas)
                            break
                        except LLMError as exc:
                            last_validation_error = client.safe_error(str(exc))
                            if response_attempt < 2:
                                continue
                            msg = last_validation_error
                            self.db.add_action(
                                run_id=run_id, target_id=tid, agent_id=agent["id"], tool="agent.step",
                                category="llm", label=f"{agent['name']} · step {step_no} · invalid output",
                                arguments={"agentId": agent["id"], "agentName": agent["name"],
                                           "agentRole": agent["role"], "step": step_no,
                                           "provider": step_result.provider, "model": step_result.model},
                                result={**step_result.metadata(), "step": step_no, "error": msg},
                                output_text=f"Invalid agent output: {msg}", ok=False, error=msg,
                                duration_ms=step_result.duration_ms,
                            )
                            raise _AgentFailed(msg, agent=agent, phase="agent") from None
                    assert step_result is not None and parsed is not None
                    self.db.bump_agent(agent["id"], steps=1)
                    self.db.add_agent_usage(agent["id"], step_result.usage())
                    with lock:
                        state["step_count"] += 1
                    self.db.add_action(
                        run_id=run_id, target_id=tid, agent_id=agent["id"], tool="agent.step",
                        category="llm",
                        label=(f"{agent['name']} · step {step_no} · {len(parsed['spawn'])} spawn · "
                               f"{len(parsed['mcp'])} mcp · {len(parsed['sandbox'])} sandbox · "
                               f"{len(parsed['findings'])} finding(s)"),
                        arguments={
                            "agentId": agent["id"], "agentName": agent["name"], "agentRole": agent["role"],
                            "step": step_no, "provider": step_result.provider, "model": step_result.model,
                            "thought": parsed["thought"], "spawn": parsed["spawn"],
                            "mcp": parsed["mcp"], "sandbox": parsed["sandbox"],
                            "findings": parsed["findings"], "coverage": parsed["coverage"],
                            "messages": parsed["messages"],
                            "skills": parsed["skills"],
                            "knowledge": parsed["knowledge"],
                            "links": parsed["links"],
                            "warnings": parsed.get("warnings") or [],
                            "done": parsed["done"],
                            "summary": parsed["summary"],
                        },
                        result={
                            **step_result.metadata(), "step": step_no,
                            "spawnCount": len(parsed["spawn"]), "mcpCount": len(parsed["mcp"]),
                            "sandboxCount": len(parsed["sandbox"]),
                            "findingCount": len(parsed["findings"]),
                            "coverageCount": len(parsed["coverage"]),
                            "messageCount": len(parsed["messages"]),
                            "skillCount": len(parsed["skills"]),
                            "knowledgeCount": len(parsed["knowledge"]),
                            "linkCount": len(parsed["links"]),
                            "warningCount": len(parsed.get("warnings") or []),
                            "done": parsed["done"], "thought": parsed["thought"][:2000],
                            "summary": parsed["summary"][:2000],
                        },
                        output_text=(
                            f"step {step_no}: spawn {len(parsed['spawn'])}, mcp {len(parsed['mcp'])}, "
                            f"sandbox {len(parsed['sandbox'])}, findings {len(parsed['findings'])}, "
                            f"done={parsed['done']} · {step_result.duration_ms} ms · {parsed['thought']}"
                        )[:600],
                        ok=True, duration_ms=step_result.duration_ms,
                    )
                    self._event(
                        run_id, tid, None, "agent.step",
                        (f"[{agent['name']}] step {step_no}: spawn {len(parsed['spawn'])}, "
                         f"mcp {len(parsed['mcp'])}, sandbox {len(parsed['sandbox'])}, "
                         f"findings {len(parsed['findings'])}, done={parsed['done']}"),
                        {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                         "agentRole": agent["role"], "step": step_no,
                         "thinking": parsed["thought"][:2000], "spawnCount": len(parsed["spawn"]),
                         "mcpCount": len(parsed["mcp"]), "sandboxCount": len(parsed["sandbox"]),
                         "findingCount": len(parsed["findings"]),
                         "messageCount": len(parsed["messages"]),
                         "skillCount": len(parsed["skills"]),
                         "knowledgeCount": len(parsed["knowledge"]),
                         "linkCount": len(parsed["links"]),
                         "warnings": parsed.get("warnings") or [],
                         "done": parsed["done"],
                         "provider": step_result.provider, "model": step_result.model,
                         "durationMs": step_result.duration_ms, "usage": step_result.usage()},
                    )
                    if parsed.get("warnings"):
                        self._event(
                            run_id, tid, None, "agent.warning",
                            (f"[{agent['name']}] normalized {len(parsed['warnings'])} invalid LLM output item(s): "
                             f"{parsed['warnings'][0]}")[:900],
                            {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                             "step": step_no, "warnings": parsed["warnings"]},
                        )
                    step_record: dict[str, Any] = {
                        "step": step_no, "thought": parsed["thought"][:500], "done": parsed["done"],
                        "spawned": [], "mcp": [], "sandbox": [], "findings": [],
                        "messages": parsed["messages"], "skills": [],
                        "knowledge": [], "links": [],
                        "warnings": parsed.get("warnings") or [],
                    }

                    # ---- tool: spawn child agents (created now, run concurrently later this turn)
                    spawned_now: list[dict[str, Any]] = []
                    spawn_specs = parsed["spawn"]
                    for spec in spawn_specs:
                        if should_halt():
                            raise _AgentStopped()
                        child, reject_reason = create_agent_record(
                            agent, spec, depth=int(agent["depth"]) + 1,
                        )
                        if child is None:
                            self.db.add_action(
                                run_id=run_id, target_id=tid, agent_id=agent["id"], tool="agent.spawn",
                                category="orchestration",
                                label=f"{agent['name']} → spawn rejected: {spec['name']}",
                                arguments={"parentAgentId": agent["id"], "parentName": agent["name"],
                                           "name": spec["name"], "role": spec["role"],
                                           "objective": spec["objective"], "spec": spec, "step": step_no},
                                result={"spawned": False, "error": reject_reason},
                                output_text=f"Spawn rejected: {reject_reason}", ok=False, error=reject_reason,
                            )
                            step_record["spawned"].append({"name": spec["name"], "error": reject_reason})
                            continue
                        self.db.bump_agent(agent["id"], children=1)
                        self.db.add_action(
                            run_id=run_id, target_id=tid, agent_id=agent["id"], tool="agent.spawn",
                            category="orchestration",
                            label=f"{agent['name']} → spawn {child['name']} ({child['role']})",
                            arguments={"parentAgentId": agent["id"], "parentName": agent["name"],
                                       "name": child["name"], "role": child["role"],
                                       "objective": child["objective"], "depth": child["depth"],
                                       "step": step_no},
                            result={"agentId": child["id"], "name": child["name"], "role": child["role"],
                                    "depth": child["depth"], "status": "queued"},
                            output_text=(f"Spawned agent {child['id']} · {child['name']} ({child['role']}) · "
                                         f"depth {child['depth']}")[:600],
                            ok=True,
                        )
                        step_record["spawned"].append({
                            "agentId": child["id"], "name": child["name"], "role": child["role"],
                            "depth": child["depth"],
                        })
                        spawned_now.append(child)
                    route_messages(agent, parsed["messages"], step_no)
                    for call in parsed["skills"]:
                        if should_halt():
                            raise _AgentStopped()
                        skill_action = call["action"]
                        skill_input = call["input"]
                        bump_tool(agent, "skill")
                        with lock:
                            state["skill_calls"] += 1
                        started = time.monotonic()
                        if skill_action == "search":
                            skill_result = skill_library.search(skill_input)
                        else:
                            skill_result = skill_library.load(skill_input)
                        duration = int((time.monotonic() - started) * 1000)
                        is_error = bool(isinstance(skill_result, dict) and skill_result.get("error"))
                        preview = json.dumps(skill_result, ensure_ascii=False, default=str)[:1200]
                        if skill_action == "load" and not is_error and isinstance(skill_result, dict):
                            content = str(skill_result.get("content") or "")
                            excerpt = content[:MAX_SKILL_HISTORY_CHARS]
                            if len(content) > MAX_SKILL_HISTORY_CHARS:
                                excerpt += f"\n…[truncated {len(content) - MAX_SKILL_HISTORY_CHARS} chars]"
                            with lock:
                                bucket = loaded_skills.setdefault(agent["id"], [])
                                sid = str(skill_result.get("id") or skill_input)
                                if not any(item.get("id") == sid for item in bucket):
                                    bucket.append({"id": sid, "name": str(skill_result.get("name") or sid)})
                        else:
                            excerpt = _clip_text(
                                json.dumps(skill_result, ensure_ascii=False, default=str),
                                MAX_SKILL_HISTORY_CHARS,
                            )
                        self.db.add_action(
                            run_id=run_id, target_id=tid, agent_id=agent["id"], tool="skill.call",
                            category="skill",
                            label=f"{agent['name']} · skill {skill_action}: {_clip_text(skill_input, 80)}",
                            arguments={"agentId": agent["id"], "agentName": agent["name"],
                                       "step": step_no, "action": skill_action, "input": skill_input},
                            result=_storeable_result(skill_result),
                            output_text=preview[:900], ok=not is_error,
                            error=str(skill_result.get("error")) if is_error else None,
                            duration_ms=duration,
                        )
                        self._event(
                            run_id, tid, None, "skill.call",
                            f"[{agent['name']}] skill {skill_action}: {_clip_text(skill_input, 100)} → {_clip_text(preview, 220)}",
                            {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                             "step": step_no, "action": skill_action, "input": skill_input,
                             "isError": is_error, "durationMs": duration,
                             "resultPreview": preview[:1500]},
                        )
                        step_record["skills"].append({
                            "action": skill_action, "input": skill_input,
                            "isError": is_error,
                            "outputExcerpt": excerpt,
                        })
                    if spawned_now:
                        if should_halt():
                            raise _AgentStopped()
                        batch_pool, batch_entries = submit_agent_batch(agent, spawned_now)

                    # ---- tool: cybersecurity-tool-enforcer MCP calls
                    for call in parsed["mcp"]:
                        if should_halt():
                            raise _AgentStopped()
                        mcp_tool = call["tool"]
                        mcp_args = call["arguments"]
                        server_name = call.get("server") or (
                            "mitm-studio" if mcp_tool not in AGENT_MCP_TOOLS else "cybersecurity-tool-enforcer"
                        )
                        bump_tool(agent, "mcp")
                        started = time.monotonic()
                        try:
                            if server_name == "cybersecurity-tool-enforcer":
                                result = get_agent_mcp().call_tool(mcp_tool, mcp_args)
                            else:
                                result = get_agent_extra_mcp(server_name).call_tool(mcp_tool, mcp_args)
                        except MCPError as exc:
                            msg = client.safe_error(str(exc))
                            duration = int((time.monotonic() - started) * 1000)
                            self.db.add_action(
                                run_id=run_id, target_id=tid, agent_id=agent["id"], tool="mcp.call",
                                category="mcp",
                                label=f"{agent['name']} · MCP {mcp_tool} failed",
                                arguments={"agentId": agent["id"], "agentName": agent["name"],
                                           "step": step_no, "server": server_name,
                                           "tool": mcp_tool, "arguments": mcp_args},
                                result={"isError": True, "error": msg},
                                output_text=f"MCP call failed: {msg}", ok=False, error=msg,
                                duration_ms=duration,
                            )
                            self._event(
                                run_id, tid, None, "mcp.failed",
                                f"[{agent['name']}] MCP {mcp_tool} failed: {msg}"[:900],
                                {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                                 "step": step_no, "server": server_name, "tool": mcp_tool,
                                 "arguments": mcp_args, "phase": "mcp", "error": msg},
                            )
                            step_record["mcp"].append({
                                "tool": mcp_tool, "arguments": mcp_args, "isError": True,
                                "error": msg,
                                "outputExcerpt": _clip_text(f"MCP call failed: {msg}", MAX_MCP_HISTORY_CHARS),
                            })
                            continue
                        duration = int((time.monotonic() - started) * 1000)
                        is_error = bool(result.get("isError"))
                        parsed_result = result.get("parsed")
                        text_result = str(result.get("text") or "")
                        preview = _mcp_preview(mcp_tool, parsed_result, text_result)
                        stored_result: Any = parsed_result if parsed_result is not None else text_result
                        self.db.add_action(
                            run_id=run_id, target_id=tid, agent_id=agent["id"], tool="mcp.call",
                            category="mcp",
                            label=f"{agent['name']} · MCP {mcp_tool}",
                            arguments={"agentId": agent["id"], "agentName": agent["name"],
                                       "step": step_no, "server": server_name,
                                       "tool": mcp_tool, "arguments": mcp_args},
                            result={"isError": is_error,
                                    "result": _storeable_result(stored_result),
                                    "textPreview": text_result[:1200]},
                            output_text=preview[:900], ok=not is_error,
                            error="MCP tool reported isError" if is_error else None,
                            duration_ms=duration,
                        )
                        self._event(
                            run_id, tid, None, "mcp.tool",
                            f"[{agent['name']}] MCP {mcp_tool} → {preview[:240]}",
                            {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                             "step": step_no, "server": server_name,
                             "tool": mcp_tool, "arguments": mcp_args, "isError": is_error,
                             "durationMs": duration, "resultPreview": preview[:1500]},
                        )
                        history_entry = {
                            "tool": mcp_tool, "arguments": mcp_args, "isError": is_error,
                            "outputExcerpt": _clip_text(json.dumps(parsed_result, ensure_ascii=False, default=str)
                                                        if parsed_result is not None else text_result,
                                                        MAX_MCP_HISTORY_CHARS),
                        }
                        step_record["mcp"].append(history_entry)

                    # ---- tool: sandbox shell commands
                    for item in parsed["sandbox"]:
                        if should_halt():
                            raise _AgentStopped()
                        command = item["command"]
                        timeout_s = int(item["timeoutSeconds"])
                        with lock:
                            sandbox = sandboxes[agent["id"]]
                        bump_tool(agent, "sandbox")
                        self._event(
                            run_id, tid, None, "sandbox.started",
                            f"[{agent['name']}] sandbox: {_clip_text(command, 180)}",
                            {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                             "step": step_no, "command": command[:2000], "timeoutSeconds": timeout_s,
                             "container": sandbox.name, "image": sandbox.image,
                             "sandboxBackend": backend},
                        )
                        try:
                            res = sandbox.exec(command, timeout_seconds=timeout_s, stop_event=stop_event)
                        except Exception as exc:
                            msg = client.safe_error(
                                str(exc) if isinstance(exc, SandboxError)
                                else f"{type(exc).__name__}: {exc}"
                            )
                            self.db.add_action(
                                run_id=run_id, target_id=tid, agent_id=agent["id"], tool="sandbox.exec",
                                category="sandbox",
                                label=f"{agent['name']} · sandbox failed",
                                arguments={"agentId": agent["id"], "agentName": agent["name"],
                                           "agentRole": agent["role"], "step": step_no,
                                           "command": command[:8000], "timeoutSeconds": timeout_s,
                                           "container": sandbox.name, "sandboxBackend": backend},
                                result={"error": msg}, output_text=f"Sandbox failed: {msg}",
                                ok=False, error=msg,
                            )
                            self._event(
                                run_id, tid, None, "sandbox.failed",
                                f"[{agent['name']}] sandbox command failed: {msg}"[:900],
                                {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                                 "step": step_no, "command": command[:2000], "error": msg},
                            )
                            step_record["sandbox"].append({
                                "command": _clip_text(command, 500), "exitCode": None,
                                "timedOut": False, "stopped": False, "error": msg,
                                "stdoutExcerpt": "", "stderrExcerpt": _clip_text(msg, 1200),
                            })
                            continue
                        stopped = bool(res.get("stopped"))
                        timed_out = bool(res.get("timedOut"))
                        exit_code = res.get("exitCode")
                        ok_cmd = (not stopped and not timed_out and exit_code == 0)
                        err_text = None
                        if stopped:
                            err_text = "stopped by operator"
                        elif timed_out:
                            err_text = f"timed out after {timeout_s}s"
                        elif exit_code != 0:
                            err_text = f"exit code {exit_code}"
                        self.db.add_action(
                            run_id=run_id, target_id=tid, agent_id=agent["id"], tool="sandbox.exec",
                            category="sandbox",
                            label=f"{agent['name']} · sandbox: {_clip_text(command, 120)}",
                            arguments={"agentId": agent["id"], "agentName": agent["name"],
                                       "agentRole": agent["role"], "step": step_no,
                                       "command": command[:8000], "timeoutSeconds": timeout_s,
                                       "container": sandbox.name, "image": sandbox.image,
                                       "sandboxBackend": backend},
                            result=res,
                            output_text=(
                                f"exit {exit_code} · {res.get('durationMs')} ms"
                                + (" · timed out" if timed_out else "")
                                + (" · stopped" if stopped else "")
                            )[:600],
                            ok=ok_cmd, error=err_text, duration_ms=int(res.get("durationMs") or 0),
                        )
                        if not stopped:
                            self._event(
                                run_id, tid, None, "sandbox.exec",
                                (f"[{agent['name']}] $ {_clip_text(command, 160)} → exit {exit_code} · "
                                 f"{res.get('durationMs')} ms" + (" (timed out)" if timed_out else "")),
                                {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                                 "step": step_no, "command": command[:2000], "exitCode": exit_code,
                                 "timedOut": timed_out, "durationMs": res.get("durationMs"),
                                 "container": sandbox.name, "sandboxBackend": backend,
                                 "stdoutPreview": str(res.get("stdout") or "")[:1200],
                                 "stderrPreview": str(res.get("stderr") or "")[:800]},
                            )
                        history_entry = {
                            "command": _clip_text(command, 500), "exitCode": exit_code,
                            "timedOut": timed_out, "stopped": stopped,
                            "durationMs": res.get("durationMs"),
                            "stdoutExcerpt": _clip_text(res.get("stdout") or "", MAX_SANDBOX_HISTORY_CHARS),
                            "stderrExcerpt": _clip_text(res.get("stderr") or "", 1200),
                        }
                        step_record["sandbox"].append(history_entry)
                        if stopped:
                            raise _AgentStopped()
                        if res.get("stdout"):
                            extract_and_record_hosts(agent, str(res.get("stdout") or ""))

                    # ---- tool: record findings
                    for item in parsed["findings"]:
                        if should_halt():
                            raise _AgentStopped()
                        finding, is_new = record_finding(agent, step_no, item)
                        step_record["findings"].append({
                            "findingId": finding["id"], "isNew": is_new, "severity": item["severity"],
                            "title": item["title"], "fingerprint": item["fingerprint"],
                        })

                    # ---- tool: record knowledge graph entities/links
                    record_knowledge_items(agent, step_no, parsed["knowledge"], parsed["links"], step_record)

                    # ---- coverage declarations for this turn
                    merge_agent_coverage(agent, parsed["coverage"])

                    # ---- collect spawned children (they have been running in parallel with our tools)
                    if batch_entries:
                        parallel_sem.release()
                        holding_slot = False
                        try:
                            done_children = collect_agent_batch(agent, batch_pool, batch_entries)
                        except BaseException:
                            batch_pool = None
                            batch_entries = []
                            raise
                        else:
                            batch_pool = None
                            batch_entries = []
                            parallel_sem.acquire()
                            holding_slot = True
                        for child_done in done_children:
                            child_results.append({
                                "agentId": child_done["id"], "name": child_done["name"],
                                "role": child_done["role"], "status": child_done["status"],
                                "summary": child_done.get("summary") or "",
                                "steps": child_done.get("steps", 0),
                                "toolCalls": child_done.get("requests", 0),
                                "findings": child_done.get("findings", 0),
                                "children": child_done.get("children", 0),
                            })

                    history.append(step_record)
                    if parsed["done"]:
                        final_summary = parsed["summary"] or f"Agent {agent['name']} finished at step {step_no}."
                        self.db.finish_agent(agent["id"], "completed", summary=final_summary)
                        agent_done = self.db.get_agent(agent["id"]) or agent
                        self._event(
                            run_id, tid, None, "agent.completed",
                            f"[{agent['name']}] completed at step {step_no} · "
                            f"{agent_done.get('requests', 0)} tool call(s) · "
                            f"{agent_done.get('findings', 0)} finding(s) · {final_summary[:200]}",
                            {"targetId": tid, "agentId": agent["id"], "name": agent["name"],
                             "role": agent["role"], "status": "completed", "steps": step_no,
                             "toolCalls": agent_done.get("requests", 0),
                             "findings": agent_done.get("findings", 0),
                             "children": agent_done.get("children", 0),
                             "summary": final_summary},
                        )
                        return agent_done
                # ---- tool-free finalize turn (last step of maxStepsPerAgent)
                step_no = max_steps
                if should_halt():
                    raise _AgentStopped()
                existing = self.db.list_findings(target_id=tid, limit=1000)
                inbox_now, recent_now = take_inbox(agent["id"])
                fsys, fuser = _agent_final_prompt(
                    agent, target, run_goal, existing, child_results, history,
                    parent["name"] if parent else None, engine_cfg,
                    coverage_digest(), ledger.scope_root, sandbox_info,
                    inbox_now, recent_now, graph_prompt_info(),
                    prior_context=prior_context, resume_info=resume_info,
                )
                final_result = None
                parsed_final: dict[str, Any] | None = None
                final_validation_error: str | None = None
                max_finalize_attempts = 3
                for response_attempt in range(1, max_finalize_attempts + 1):
                    compact_retry = response_attempt >= 2
                    schema_attempt = (AGENT_FINAL_COMPACT_SCHEMA if compact_retry
                                      else AGENT_FINAL_SCHEMA)
                    max_tokens_attempt = (MAX_AGENT_FINAL_COMPACT_TOKENS if compact_retry
                                          else MAX_AGENT_FINAL_TOKENS)
                    system_attempt = fsys
                    if compact_retry:
                        system_attempt = fsys + (
                            "\n\nCORRECTION: Your previous finalize response was invalid or "
                            f"truncated: {_clip_text(final_validation_error or 'invalid JSON', 240)}. "
                            "Return ONLY one compact JSON object with fields findings (array; empty "
                            "unless there is a genuinely new finding not listed in existingFindings), "
                            "summary (at most about 600 characters) and done=true. Do NOT include "
                            "coverage, messages, knowledge, links, markdown or prose, and do not "
                            "repeat findings already in existingFindings. Properly close every "
                            "string, array and object."
                        )
                    will_retry = response_attempt < max_finalize_attempts
                    try:
                        attempt_result = client.chat_json(
                            system=system_attempt, user=fuser, schema=schema_attempt,
                            schema_name=("agent_finalize_compact" if compact_retry
                                         else "agent_finalize"),
                            max_tokens=max_tokens_attempt, temperature=0.2,
                            usage_sink=llm_usage_sink("agent_finalize", agent_id=agent["id"]),
                        )
                    except LLMError as exc:
                        msg = client.safe_error(exc)
                        self.db.add_action(
                            run_id=run_id, target_id=tid, agent_id=agent["id"], tool="agent.step",
                            category="llm",
                            label=(f"{agent['name']} · finalize · LLM call failed "
                                   f"(attempt {response_attempt}/{max_finalize_attempts})"),
                            arguments={"agentId": agent["id"], "agentName": agent["name"],
                                       "agentRole": agent["role"], "step": step_no, "finalize": True,
                                       "attempt": response_attempt,
                                       "maxAttempts": max_finalize_attempts,
                                       "compactFallback": compact_retry,
                                       "provider": cfg.llm.provider, "model": cfg.llm.model},
                            result={"provider": cfg.llm.provider, "model": cfg.llm.model, "error": msg,
                                    "willRetry": will_retry},
                            output_text=f"Finalize call attempt {response_attempt} failed: {msg}",
                            ok=False, error=msg,
                        )
                        if not will_retry:
                            raise _AgentFailed(msg, agent=agent, phase="agent") from None
                        final_validation_error = msg
                        self._event(
                            run_id, tid, None, "agent.warning",
                            (f"[{agent['name']}] finalize attempt {response_attempt} failed; "
                             "retrying with compact finalize schema: "
                             f"{_clip_text(msg, 180)}")[:900],
                            {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                             "step": step_no, "finalize": True, "attempt": response_attempt,
                             "maxAttempts": max_finalize_attempts, "compactFallback": compact_retry,
                             "willRetry": will_retry, "error": msg},
                        )
                        continue
                    try:
                        parsed_final = _validate_agent_final(attempt_result.data)
                        final_result = attempt_result
                        break
                    except LLMError as exc:
                        final_validation_error = client.safe_error(str(exc))
                        self.db.add_action(
                            run_id=run_id, target_id=tid, agent_id=agent["id"], tool="agent.step",
                            category="llm",
                            label=(f"{agent['name']} · finalize · invalid output "
                                   f"(attempt {response_attempt}/{max_finalize_attempts})"),
                            arguments={"agentId": agent["id"], "agentName": agent["name"],
                                       "agentRole": agent["role"], "step": step_no, "finalize": True,
                                       "attempt": response_attempt,
                                       "maxAttempts": max_finalize_attempts,
                                       "compactFallback": compact_retry,
                                       "provider": attempt_result.provider,
                                       "model": attempt_result.model},
                            result={**attempt_result.metadata(), "step": step_no, "finalize": True,
                                    "error": final_validation_error, "willRetry": will_retry},
                            output_text=(f"Invalid finalize output (attempt {response_attempt}): "
                                         f"{final_validation_error}"),
                            ok=False, error=final_validation_error,
                            duration_ms=attempt_result.duration_ms,
                        )
                        if not will_retry:
                            raise _AgentFailed(final_validation_error, agent=agent,
                                               phase="agent") from None
                        self._event(
                            run_id, tid, None, "agent.warning",
                            (f"[{agent['name']}] finalize attempt {response_attempt} invalid; "
                             "retrying with compact finalize schema: "
                             f"{_clip_text(final_validation_error, 180)}")[:900],
                            {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                             "step": step_no, "finalize": True, "attempt": response_attempt,
                             "maxAttempts": max_finalize_attempts, "compactFallback": compact_retry,
                             "willRetry": will_retry, "error": final_validation_error},
                        )
                        continue
                assert final_result is not None and parsed_final is not None
                self.db.bump_agent(agent["id"], steps=1)
                self.db.add_agent_usage(agent["id"], final_result.usage())
                with lock:
                    state["step_count"] += 1
                self.db.add_action(
                    run_id=run_id, target_id=tid, agent_id=agent["id"], tool="agent.step", category="llm",
                    label=(f"{agent['name']} · finalize · {len(parsed_final['findings'])} finding(s) · "
                           f"done={parsed_final['done']}"),
                    arguments={
                        "agentId": agent["id"], "agentName": agent["name"], "agentRole": agent["role"],
                        "step": step_no, "finalize": True,
                        "attempt": response_attempt, "maxAttempts": max_finalize_attempts,
                        "compactFallback": compact_retry,
                        "provider": final_result.provider,
                        "model": final_result.model, "findings": parsed_final["findings"],
                        "coverage": parsed_final["coverage"],
                        "messages": parsed_final["messages"],
                        "knowledge": parsed_final["knowledge"],
                        "links": parsed_final["links"],
                        "warnings": parsed_final.get("warnings") or [],
                        "done": parsed_final["done"], "summary": parsed_final["summary"],
                    },
                    result={
                        **final_result.metadata(), "step": step_no, "finalize": True,
                        "attempt": response_attempt, "maxAttempts": max_finalize_attempts,
                        "compactFallback": compact_retry,
                        "findingCount": len(parsed_final["findings"]),
                        "coverageCount": len(parsed_final["coverage"]),
                        "messageCount": len(parsed_final["messages"]),
                        "knowledgeCount": len(parsed_final["knowledge"]),
                        "linkCount": len(parsed_final["links"]),
                        "warningCount": len(parsed_final.get("warnings") or []),
                        "done": parsed_final["done"],
                        "summary": parsed_final["summary"][:2000],
                    },
                    output_text=(
                        f"finalize: findings {len(parsed_final['findings'])}, "
                        f"done={parsed_final['done']} · {final_result.duration_ms} ms · "
                        f"{parsed_final['summary']}"
                    )[:600],
                    ok=True, duration_ms=final_result.duration_ms,
                )
                self._event(
                    run_id, tid, None, "agent.step",
                    f"[{agent['name']}] finalize: findings {len(parsed_final['findings'])}, "
                    f"done={parsed_final['done']}",
                    {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                     "agentRole": agent["role"], "step": step_no, "finalize": True,
                     "thinking": "", "spawnCount": 0, "mcpCount": 0, "sandboxCount": 0,
                     "findingCount": len(parsed_final["findings"]),
                     "coverageCount": len(parsed_final["coverage"]),
                     "messageCount": len(parsed_final["messages"]),
                     "knowledgeCount": len(parsed_final["knowledge"]),
                     "linkCount": len(parsed_final["links"]),
                     "warnings": parsed_final.get("warnings") or [],
                     "done": parsed_final["done"], "provider": final_result.provider,
                     "model": final_result.model, "durationMs": final_result.duration_ms,
                     "usage": final_result.usage()},
                )
                if parsed_final.get("warnings"):
                    self._event(
                        run_id, tid, None, "agent.warning",
                        (f"[{agent['name']}] finalize normalized {len(parsed_final['warnings'])} invalid item(s): "
                         f"{parsed_final['warnings'][0]}")[:900],
                        {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                         "step": step_no, "finalize": True, "warnings": parsed_final["warnings"]},
                    )
                final_step_record: dict[str, Any] = {
                    "step": step_no, "finalize": True, "done": parsed_final["done"],
                    "summary": parsed_final["summary"][:500], "spawned": [], "mcp": [],
                    "sandbox": [], "findings": [], "messages": parsed_final["messages"],
                    "knowledge": [], "links": [],
                    "warnings": parsed_final.get("warnings") or [],
                }
                for item in parsed_final["findings"]:
                    if should_halt():
                        raise _AgentStopped()
                    finding, is_new = record_finding(agent, step_no, item)
                    final_step_record["findings"].append({
                        "findingId": finding["id"], "isNew": is_new, "severity": item["severity"],
                        "title": item["title"], "fingerprint": item["fingerprint"],
                    })
                record_knowledge_items(agent, step_no, parsed_final["knowledge"], parsed_final["links"],
                                       final_step_record)
                merge_agent_coverage(agent, parsed_final["coverage"], finalize=True)
                route_messages(agent, parsed_final["messages"], step_no, finalize=True)
                history.append(final_step_record)
                if parsed_final["done"] and parsed_final["summary"]:
                    final_summary = parsed_final["summary"]
                    self.db.finish_agent(agent["id"], "completed", summary=final_summary)
                    agent_done = self.db.get_agent(agent["id"]) or agent
                    self._event(
                        run_id, tid, None, "agent.completed",
                        f"[{agent['name']}] completed at finalize step · "
                        f"{agent_done.get('requests', 0)} tool call(s) · "
                        f"{agent_done.get('findings', 0)} finding(s) · {final_summary[:200]}",
                        {"targetId": tid, "agentId": agent["id"], "name": agent["name"],
                         "role": agent["role"], "status": "completed", "steps": step_no,
                         "finalize": True,
                         "toolCalls": agent_done.get("requests", 0),
                         "findings": agent_done.get("findings", 0),
                         "children": agent_done.get("children", 0),
                         "summary": final_summary},
                    )
                    return agent_done
                msg = f"Agent '{agent['name']}' did not set done within {max_steps} steps."
                self._event(
                    run_id, tid, None, "llm.failed", f"[{agent['name']}] {msg}",
                    {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                     "phase": "agent", "error": msg,
                     "provider": cfg.llm.provider, "model": cfg.llm.model},
                )
                raise _AgentFailed(msg, agent=agent, phase="agent", emit_event=False)
            except _AgentStopped:
                finish_stopped(agent, step_no)
                raise
            except _AgentFailed as exc:
                self.db.finish_agent(agent["id"], "failed", summary="", error=exc.message)
                self._event(
                    run_id, tid, None, "agent.failed",
                    f"[{agent['name']}] failed: {exc.message}"[:900],
                    {"targetId": tid, "agentId": agent["id"], "name": agent["name"],
                     "role": agent["role"], "status": "failed", "step": step_no,
                     "phase": exc.phase, "error": exc.message},
                )
                if exc.emit_event and exc.agent is not None and exc.agent.get("id") == agent["id"]:
                    fail_type = ("mcp.failed" if exc.phase == "mcp"
                                 else "sandbox.failed" if exc.phase == "sandbox" else "llm.failed")
                    self._event(
                        run_id, tid, None, fail_type,
                        f"[{agent['name']}] tool failure: {exc.message}"[:900],
                        {"targetId": tid, "agentId": agent["id"], "agentName": agent["name"],
                         "phase": exc.phase, "error": exc.message,
                         "provider": cfg.llm.provider, "model": cfg.llm.model},
                    )
                raise
            except Exception as exc:
                msg = client.safe_error(f"{type(exc).__name__}: {exc}")
                self.db.finish_agent(agent["id"], "failed", summary="", error=msg)
                self._event(
                    run_id, tid, None, "agent.failed",
                    f"[{agent['name']}] failed: {msg}"[:900],
                    {"targetId": tid, "agentId": agent["id"], "name": agent["name"],
                     "role": agent["role"], "status": "failed", "step": step_no,
                     "phase": "engine", "error": msg},
                )
                raise _AgentFailed(msg, agent=agent, phase="engine", emit_event=False) from None
            finally:
                if holding_slot:
                    parallel_sem.release()
                    holding_slot = False
                if batch_pool is not None:
                    for _i, _c, fut in batch_entries:
                        fut.cancel()
                    try:
                        batch_pool.shutdown(wait=True)
                    except Exception:
                        pass
                if agent_mcp is not None:
                    try:
                        agent_mcp.stop()
                    except Exception:
                        pass
                for extra_client in list(agent_extra_mcp.values()):
                    try:
                        extra_client.stop()
                    except Exception:
                        pass
                agent_extra_mcp.clear()

        # ------------------------------------------------------------ LLM readiness
        try:
            client.ensure_ready()
        except LLMError as exc:
            msg = client.safe_error(exc)
            self.db.add_action(
                run_id=run_id, target_id=tid, tool="llm.ready", category="llm",
                label=f"Check LLM readiness for {tid}",
                arguments={"provider": cfg.llm.provider, "model": cfg.llm.model},
                result={"configured": False, "error": msg}, output_text=f"LLM not ready: {msg}",
                ok=False, error=msg,
            )
            self._event(run_id, tid, None, "llm.failed", f"[{tid}] LLM unavailable: {msg}",
                        {"targetId": tid, "error": msg, "provider": cfg.llm.provider, "model": cfg.llm.model})
            return finish("failed", target_summary(error_text=msg), f"[{tid}] Recon failed: {msg}")

        self.db.add_action(
            run_id=run_id, target_id=tid, tool="llm.ready", category="llm",
            label=f"Check LLM readiness for {tid}",
            arguments={"provider": cfg.llm.provider, "model": cfg.llm.model},
            result={"configured": True, "provider": cfg.llm.provider, "model": cfg.llm.model},
            output_text=f"LLM ready: {cfg.llm.provider} · {cfg.llm.model}", ok=True,
        )
        self._event(run_id, tid, None, "llm.ready",
                    f"[{tid}] LLM ready: {cfg.llm.provider} · {cfg.llm.model}",
                    {"targetId": tid, "provider": cfg.llm.provider, "model": cfg.llm.model})

        # ------------------------------------------------------------ agent team (MCP + execution sandbox)
        try:
            root, _ = create_agent_record(
                None,
                {"name": "orchestrator", "role": "orchestrator",
                 "objective": run_goal or f"Work on target {tid} ({target.url})."},
                depth=0, is_root=True,
            )
            assert root is not None

            try:
                root_done = run_agent(root, parent=None)
            except _AgentStopped:
                self.db.finish_orphan_agents(run_id, tid, "stopped",
                                             error="Stopped by operator before this agent ran.")
                return finish("stopped", target_summary(),
                              f"[{tid}] Recon stopped by operator · {state['request_count']} tool call(s)")
            except _AgentFailed as exc:
                self.db.finish_orphan_agents(run_id, tid, "failed", error=exc.message)
                return finish("failed", target_summary(error_text=exc.message),
                              f"[{tid}] Recon failed: {exc.message}")

            if should_stop():
                self.db.finish_orphan_agents(run_id, tid, "stopped", error="Stopped by operator.")
                return finish("stopped", target_summary(),
                              f"[{tid}] Recon stopped by operator · {state['request_count']} tool call(s)")

            coverage_warning: str | None = None
            # ---------------------------------------------------- coverage self-evaluation
            if engine_cfg.coverageReview:
                def sandbox_check_digest() -> list[dict[str, Any]]:
                    before_checks: list[dict[str, Any]] = []
                    for action in self.db.list_actions(run_id):
                        if action.get("targetId") != tid or action.get("tool") != "sandbox.exec":
                            continue
                        args = action.get("arguments") or {}
                        if not args.get("agentName"):
                            continue
                        try:
                            step_val = int(args.get("step") or 0)
                        except Exception:
                            step_val = 0
                        if step_val <= 0:
                            continue
                        res = action.get("result") or {}
                        before_checks.append({
                            "agentName": args.get("agentName"),
                            "step": step_val,
                            "command": args.get("command") or "",
                            "exitCode": res.get("exitCode"),
                            "timedOut": bool(res.get("timedOut")),
                            "stdout": str(res.get("stdout") or ""),
                            "stderr": str(res.get("stderr") or ""),
                        })
                    return before_checks

                taken_names = {a["name"] for a in self.db.list_agents(run_id=run_id, target_id=tid, attempt=attempt)}

                def unique_gap_agent_name(base: str) -> str:
                    name = base[:120]
                    suffix = 2
                    while name in taken_names:
                        tail = f"-{suffix}"
                        name = base[:120 - len(tail)] + tail
                        suffix += 1
                    taken_names.add(name)
                    return name

                max_rounds = int(engine_cfg.maxCoverageRounds)
                round_no = 0
                coverage_ok = False
                while True:
                    if should_stop():
                        self.db.finish_orphan_agents(run_id, tid, "stopped", error="Stopped by operator.")
                        return finish("stopped", target_summary(),
                                      f"[{tid}] Recon stopped by operator · {state['request_count']} tool call(s)")
                    round_no += 1
                    agents_now = self.db.list_agents(run_id=run_id, target_id=tid, attempt=attempt)
                    findings_now = self.db.list_findings(target_id=tid, limit=1000)
                    csys, cuser = _coverage_prompt(
                        target=target, goal=run_goal, ledger=ledger, agents=agents_now,
                        findings=findings_now, sandbox_checks=sandbox_check_digest(),
                        previous=list(ledger.evaluations), round_no=round_no,
                        max_rounds=max_rounds, prior_context=prior_context,
                    )
                    cov_result = None
                    review: dict[str, Any] | None = None
                    last_review_error: str | None = None
                    max_review_attempts = 3
                    for review_attempt in range(1, max_review_attempts + 1):
                        if should_stop():
                            break
                        compact_retry = review_attempt >= 2
                        schema_attempt = COVERAGE_DECISION_SCHEMA if compact_retry else COVERAGE_REVIEW_SCHEMA
                        system_attempt = csys
                        if compact_retry:
                            system_attempt += (
                                "\n\nCORRECTION: Your previous coverage evaluation response was invalid or "
                                f"truncated: {_clip_text(last_review_error or 'invalid JSON', 240)}. "
                                "Return ONLY one ultra-compact JSON object under 1200 characters with fields "
                                "coverageComplete (boolean), coveragePercent (number), gaps (array, max 8; each "
                                "gap/nextAction <=140 chars), and summary (<=200 chars). Do NOT include an "
                                "assets array, checks, notes, markdown, prose or any extra fields. Properly close "
                                "all strings, arrays and objects."
                            )
                        try:
                            attempt_result = client.chat_json(
                                system=system_attempt, user=cuser, schema=schema_attempt,
                                schema_name="coverage_decision" if compact_retry else "coverage_review",
                                max_tokens=6000 if review_attempt == 1 else 3000,
                                temperature=0.1,
                                usage_sink=llm_usage_sink("coverage_review", agent_id=root_done["id"]),
                            )
                        except LLMError as exc:
                            last_review_error = client.safe_error(str(exc))
                            will_retry = review_attempt < max_review_attempts
                            self.db.add_action(
                                run_id=run_id, target_id=tid, agent_id=root_done["id"],
                                tool="coverage.review", category="coverage",
                                label=(f"Coverage self-evaluation round {round_no} · attempt {review_attempt} · "
                                       "LLM call failed"),
                                arguments={"round": round_no, "attempt": review_attempt,
                                           "maxAttempts": max_review_attempts,
                                           "compactFallback": compact_retry,
                                           "agentId": root_done["id"], "agentName": "coverage-evaluator",
                                           "provider": cfg.llm.provider, "model": cfg.llm.model},
                                result={"provider": cfg.llm.provider, "model": cfg.llm.model,
                                        "error": last_review_error, "willRetry": will_retry},
                                output_text=f"Coverage review attempt {review_attempt} failed: {last_review_error}",
                                ok=False, error=last_review_error,
                            )
                            self._event(
                                run_id, tid, None,
                                "coverage.retry" if will_retry else "coverage.review.failed",
                                (f"[{tid}] Coverage self-evaluation round {round_no} attempt {review_attempt} "
                                 f"failed; " + ("retrying with compact decision schema" if will_retry else "giving up")
                                 + f": {_clip_text(last_review_error, 200)}")[:900],
                                {"targetId": tid, "round": round_no, "attempt": review_attempt,
                                 "maxAttempts": max_review_attempts, "willRetry": will_retry,
                                 "compactFallback": compact_retry, "error": last_review_error},
                            )
                            continue
                        try:
                            candidate = _validate_coverage_review(attempt_result.data)
                        except LLMError as exc:
                            last_review_error = client.safe_error(str(exc))
                            will_retry = review_attempt < max_review_attempts
                            self.db.add_action(
                                run_id=run_id, target_id=tid, agent_id=root_done["id"],
                                tool="coverage.review", category="coverage",
                                label=(f"Coverage self-evaluation round {round_no} · attempt {review_attempt} · "
                                       "invalid output"),
                                arguments={"round": round_no, "attempt": review_attempt,
                                           "maxAttempts": max_review_attempts,
                                           "compactFallback": compact_retry,
                                           "agentId": root_done["id"], "agentName": "coverage-evaluator",
                                           "provider": attempt_result.provider, "model": attempt_result.model},
                                result={**attempt_result.metadata(), "round": round_no,
                                        "attempt": review_attempt, "error": last_review_error,
                                        "willRetry": will_retry},
                                output_text=f"Coverage review attempt {review_attempt} invalid: {last_review_error}",
                                ok=False, error=last_review_error, duration_ms=attempt_result.duration_ms,
                            )
                            self._event(
                                run_id, tid, None,
                                "coverage.retry" if will_retry else "coverage.review.failed",
                                (f"[{tid}] Coverage self-evaluation round {round_no} attempt {review_attempt} "
                                 f"invalid output; " + ("retrying with compact decision schema" if will_retry else "giving up")
                                 + f": {_clip_text(last_review_error, 200)}")[:900],
                                {"targetId": tid, "round": round_no, "attempt": review_attempt,
                                 "maxAttempts": max_review_attempts, "willRetry": will_retry,
                                 "compactFallback": compact_retry, "error": last_review_error},
                            )
                            continue
                        cov_result = attempt_result
                        review = candidate
                        review["reviewAttempt"] = review_attempt
                        break
                    if should_stop():
                        self.db.finish_orphan_agents(run_id, tid, "stopped", error="Stopped by operator.")
                        return finish("stopped", target_summary(),
                                      f"[{tid}] Recon stopped by operator · {state['request_count']} tool call(s)")
                    if review is None or cov_result is None:
                        coverage_warning = (
                            "Coverage self-evaluation did not complete: "
                            + (last_review_error or "no valid coverage review response after retries")
                        )
                        break

                    if review["coverageComplete"]:
                        updates = list(review.get("assets") or [])
                        for rec in ledger.assets.values():
                            if rec.get("status") != "covered":
                                updates.append({
                                    "asset": rec["asset"], "type": rec["type"], "status": "covered",
                                    "checks": "Coverage evaluator confirmed covered.",
                                })
                        merge_changed = (
                            ledger.merge(updates, source="coverage-evaluator", authoritative=True)
                            if updates else []
                        )
                        gap_changed = []
                        gaps = []
                    else:
                        merge_changed = (
                            ledger.merge(review["assets"], source="coverage-evaluator", authoritative=True)
                            if review["assets"] else []
                        )
                        gap_changed = ledger.mark_gaps(review["gaps"], source="coverage-evaluator")
                        gaps = ledger.reconcile_gaps(review["gaps"])
                        if not gaps:
                            fallback_gaps = [{
                                "asset": ledger.scope_root or target.host,
                                "gap": "Coverage check did not confirm 100% coverage of the configured scope.",
                                "nextAction": (
                                    f"Continue scoped discovery and verification for "
                                    f"{ledger.scope_root or target.host} until every tracked asset is covered."
                                ),
                            }]
                            gaps = fallback_gaps
                            gap_changed.extend(
                                ledger.mark_gaps(fallback_gaps, source="coverage-evaluator")
                            )
                    changed_now: list[dict[str, Any]] = []
                    seen_changed: set[str] = set()
                    for item in merge_changed + gap_changed:
                        key = str(item.get("asset") or "").lower()
                        if key in seen_changed:
                            continue
                        seen_changed.add(key)
                        changed_now.append(item)
                    emit_coverage("evaluator-review", "coverage-evaluator", changed_now)
                    engine_complete = bool(
                        review["coverageComplete"] and not gaps and ledger.complete
                    )
                    ledger.record_evaluation(
                        round_no=round_no, review=review, engine_complete=engine_complete,
                        gaps=gaps, summary=review["summary"],
                    )
                    self.db.add_action(
                        run_id=run_id, target_id=tid, agent_id=root_done["id"],
                        tool="coverage.review", category="coverage",
                        label=(f"Coverage self-evaluation round {round_no} · {ledger.percent}% · "
                               + ("complete" if engine_complete else f"{len(gaps)} gap(s)")),
                        arguments={"round": round_no, "reviewAttempt": review.get("reviewAttempt", 1),
                                   "agentId": root_done["id"],
                                   "agentName": "coverage-evaluator",
                                   "scopeRoot": ledger.scope_root,
                                   "coverageComplete": review["coverageComplete"],
                                   "coveragePercent": review.get("coveragePercent"),
                                   "assets": review["assets"], "gaps": gaps},
                        result={**cov_result.metadata(), "round": round_no,
                                "reviewAttempt": review.get("reviewAttempt", 1),
                                "engineComplete": engine_complete,
                                "ledgerPercent": ledger.percent,
                                "assetsTotal": len(ledger.assets),
                                "assetsCovered": ledger.covered_count,
                                "gapCount": len(gaps),
                                "summary": review["summary"][:2000]},
                        output_text=(
                            f"round {round_no}: evaluator complete={review['coverageComplete']}, "
                            f"ledger {ledger.percent}% ({ledger.covered_count}/{len(ledger.assets)}), "
                            f"gaps={len(gaps)} · {cov_result.duration_ms} ms · {review['summary']}"
                        )[:600],
                        ok=True, duration_ms=cov_result.duration_ms,
                    )
                    if engine_complete:
                        coverage_ok = True
                        self._event(
                            run_id, tid, None, "coverage.completed",
                            (f"[{tid}] Coverage self-evaluation confirmed 100% coverage "
                             f"({ledger.covered_count}/{len(ledger.assets)} assets) after "
                             f"{round_no} review(s)"),
                            {"targetId": tid, "coveragePercent": ledger.percent,
                             "coverageComplete": True, "assetsTotal": len(ledger.assets),
                             "assetsCovered": ledger.covered_count, "rounds": round_no,
                             "gapRounds": ledger.gap_rounds,
                             "agentId": root_done["id"], "agentName": "coverage-evaluator"},
                        )
                        break
                    if ledger.gap_rounds >= max_rounds:
                        coverage_warning = (
                            f"Coverage self-evaluation did not reach 100% coverage after "
                            f"{round_no} evaluation round(s): {ledger.percent}% "
                            f"({ledger.covered_count}/{len(ledger.assets)} assets covered), "
                            f"{len(gaps)} gap(s) remain"
                            + (f" ({gaps[0]['asset']})" if gaps else "")
                            + "."
                        )
                        break
                    with lock:
                        slots = max(0, engine_cfg.maxAgentsPerTarget - state["agent_count"])
                    if slots <= 0:
                        coverage_warning = (
                            f"Coverage self-evaluation did not reach 100% coverage and no agent "
                            f"spawn slots remain (limit {engine_cfg.maxAgentsPerTarget}): "
                            f"{ledger.percent}% covered, {len(gaps)} gap(s) remain."
                        )
                        break
                    ledger.gap_rounds += 1
                    gap_round = ledger.gap_rounds
                    n_gap = min(int(engine_cfg.maxGapAgentsPerRound), slots, len(gaps))
                    if n_gap <= 0:
                        coverage_warning = (
                            "Coverage self-evaluation did not reach 100% coverage and no gap "
                            "agents could be assigned."
                        )
                        break
                    offset = ((gap_round - 1) * n_gap) % len(gaps)
                    chosen = [gaps[(offset + i) % len(gaps)] for i in range(n_gap)]
                    round_agents: list[tuple[dict[str, Any], str]] = []
                    for i, gap in enumerate(chosen, start=1):
                        if should_stop():
                            self.db.finish_orphan_agents(
                                run_id, tid, "stopped", error="Stopped by operator.",
                            )
                            return finish("stopped", target_summary(),
                                          f"[{tid}] Recon stopped by operator · "
                                          f"{state['request_count']} tool call(s)")
                        asset = str(gap.get("asset") or ledger.scope_root or target.host).strip()
                        role = str(gap.get("suggestedRole") or "").strip()[:120] or "scope coverage agent"
                        objective = str(gap.get("suggestedObjective") or "").strip()[:4000]
                        if not objective:
                            objective = (
                                f"Close the coverage gap on {asset}: "
                                f"{gap.get('gap') or 'coverage not confirmed'}. "
                                f"Next action: {gap.get('nextAction') or 'verify this asset with recorded sandbox evidence'}. "
                                f"Work only within scope root {ledger.scope_root}, gather real evidence "
                                f"in your execution sandbox and declare covered assets in coverage."
                            )[:4000]
                        spec = {
                            "name": unique_gap_agent_name(
                                f"gap-r{gap_round}-{i}-{_slugify_asset(asset)}"
                            ),
                            "role": role,
                            "objective": objective,
                        }
                        child, reject_reason = create_agent_record(root_done, spec, depth=1)
                        if child is None:
                            coverage_warning = (
                                f"Coverage self-evaluation did not reach 100% coverage: could not "
                                f"spawn gap agent for {asset} ({reject_reason})."
                            )
                            break
                        self.db.bump_agent(root_done["id"], children=1)
                        self.db.add_action(
                            run_id=run_id, target_id=tid, agent_id=root_done["id"],
                            tool="agent.spawn", category="orchestration",
                            label=f"{root_done['name']} → coverage gap agent {child['name']} ({child['role']})",
                            arguments={"parentAgentId": root_done["id"], "parentName": root_done["name"],
                                       "name": child["name"], "role": child["role"],
                                       "objective": child["objective"], "depth": child["depth"],
                                       "step": 0, "reason": "coverage-gap", "gapAsset": asset,
                                       "round": gap_round, "gap": gap.get("gap") or "",
                                       "nextAction": gap.get("nextAction") or ""},
                            result={"agentId": child["id"], "name": child["name"],
                                    "role": child["role"], "depth": child["depth"],
                                    "status": "queued", "reason": "coverage-gap",
                                    "gapAsset": asset, "round": gap_round},
                            output_text=(f"Spawned coverage gap agent {child['id']} · "
                                         f"{child['name']} ({child['role']}) · asset {asset} · "
                                         f"round {gap_round}")[:600],
                            ok=True,
                        )
                        round_agents.append((child, asset))
                    if coverage_warning:
                        for orphan, _asset in round_agents:
                            self.db.finish_agent(orphan["id"], "stopped",
                                                 summary="Coverage gap round ended before the agent started.")
                        break
                    gap_children = [child for child, _asset in round_agents]
                    if gap_children:
                        if should_stop():
                            self.db.finish_orphan_agents(
                                run_id, tid, "stopped", error="Stopped by operator.",
                            )
                            return finish("stopped", target_summary(),
                                          f"[{tid}] Recon stopped by operator · "
                                          f"{state['request_count']} tool call(s)")
                        try:
                            run_agent_batch(root_done, gap_children, wrap_child_failure=False)
                        except _AgentStopped:
                            self.db.finish_orphan_agents(
                                run_id, tid, "stopped", error="Stopped by operator.",
                            )
                            return finish("stopped", target_summary(),
                                          f"[{tid}] Recon stopped by operator · "
                                          f"{state['request_count']} tool call(s)")
                        except _AgentFailed as exc:
                            failed_agent = exc.agent if isinstance(exc.agent, dict) else {}
                            failed_name = str(failed_agent.get("name") or "gap-agent")
                            failed_id = str(failed_agent.get("id") or root_done["id"])
                            coverage_warning = (
                                f"Coverage gap agent '{failed_name}' failed: {exc.message}"
                            )
                            self.db.finish_orphan_agents(
                                run_id, tid, "failed", error=coverage_warning,
                            )
                            break
                if not coverage_ok:
                    coverage_warning = coverage_warning or (
                        "Coverage self-evaluation did not reach 100% coverage."
                    )
                    self._event(
                        run_id, tid, None, "coverage.incomplete",
                        (f"[{tid}] {coverage_warning} Continuing with partial coverage "
                         f"({ledger.percent}% · {ledger.covered_count}/{len(ledger.assets)} assets covered).")[:900],
                        {"targetId": tid, "warning": coverage_warning, "error": coverage_warning,
                         "coveragePercent": ledger.percent, "coverageComplete": False,
                         "assetsTotal": len(ledger.assets),
                         "assetsCovered": ledger.covered_count, "rounds": round_no,
                         "gapRounds": ledger.gap_rounds,
                         "agentId": root_done["id"], "agentName": "coverage-evaluator"},
                    )

            obs = {
                "targetId": tid, "url": target.url, "host": target.host, "origin": target.origin,
                "dns": None, "pages": [], "page": None, "parsed": None, "technologies": [],
                "cookies": [], "controls": [], "robots": None, "securityTxt": None, "paths": [],
            }
            all_findings = self.db.list_findings(target_id=tid, limit=5000)
            self.kg.build_for_target(target, obs, all_findings, run_id=run_id)
            graph_stats = self.kg.stats(tid)
            views = self.kg.target_views(tid)
            with lock:
                state["graph_nodes"] = int(graph_stats["nodes"])
                state["graph_edges"] = int(graph_stats["edges"])
            self._event(
                run_id, tid, None, "graph.updated",
                (f"[{tid}] Knowledge graphs rebuilt: {graph_stats['nodes']} node(s), "
                 f"{graph_stats['edges']} edge(s) across {len(views)} board(s)"),
                {"targetId": tid, "nodeCount": graph_stats["nodes"], "edgeCount": graph_stats["edges"],
                 "boards": views, "board": BOARD_KEY, "action": "target-rebuild"},
            )
            final_summary = target_summary(warning_text=coverage_warning)
            final_message = (
                f"[{tid}] Recon completed · {state['request_count']} tool call(s) · "
                f"{len(findings_recorded)} finding(s) · {state['agent_count']} agent(s) · "
                f"{graph_stats['nodes']} graph node(s) across {len(views)} board(s)"
            )
            if coverage_warning:
                final_message += (
                    f" · partial coverage {ledger.percent}% "
                    f"({ledger.covered_count}/{len(ledger.assets)} assets covered)"
                )
            return finish("completed", final_summary, final_message)
        finally:
            live_ctx = self._live_runs.get(run_id)
            if isinstance(live_ctx, dict) and live_ctx.get("token") is live_token:
                self._live_runs.pop(run_id, None)
            for sandbox in list(sandboxes.values()):
                try:
                    sandbox.remove()
                except Exception:
                    pass
