"""Aggregate tool inventory, installed packages and executed tools for a run.

This module only summarizes recorded actions/observations; it never executes commands.
"""
from __future__ import annotations

import re
import shlex
from typing import Any

# Tools the harness knows about. The live inventory from the sandbox is merged in
# dynamically, so custom/local tools still appear when they are actually used.
KNOWN_TOOLS = (
    "rt-research", "nuclei", "ffuf", "feroxbuster", "gobuster", "dirb", "dirsearch",
    "wfuzz", "sqlmap", "tplmap", "commix", "dalfox", "xsstrike", "nikto", "whatweb",
    "wpscan", "katana", "gau", "waybackurls", "gospider", "hakrawler", "subfinder",
    "amass", "dnsx", "dnsgen", "massdns", "httpx", "tlsx", "notify", "interactsh-client",
    "nmap", "masscan", "hydra", "medusa", "curl", "wget", "dig", "nslookup",
    "whois", "openssl", "jq", "python3", "nc", "ncat", "socat", "tcpdump",
)

_INSTALL_PATTERNS = (
    re.compile(r"\b(?:apt-get|apt|dnf|yum)\s+install\b([^\n;&|]*)", re.I),
    re.compile(r"\bapk\s+add\b([^\n;&|]*)", re.I),
    re.compile(r"\b(?:pip|pip3|python3?\s+-m\s+pip)\s+install\b([^\n;&|]*)", re.I),
    re.compile(r"\b(?:npm|pnpm|yarn)\s+(?:install|add)\b([^\n;&|]*)", re.I),
    re.compile(r"\bgem\s+install\b([^\n;&|]*)", re.I),
    re.compile(r"\bgo\s+install\b([^\n;&|]*)", re.I),
    re.compile(r"\bcargo\s+install\b([^\n;&|]*)", re.I),
    re.compile(r"\bbrew\s+install\b([^\n;&|]*)", re.I),
)

_WHICH_PREFIX_RE = re.compile(r"^\s*(?:which|command\s+-[vV])\s+", re.I)
_FOR_CHECK_RE = re.compile(r"^\s*for\s+\w+\s+in\s+.*?\bcommand\s+-[vV]\b", re.I | re.S)


def _clip(text: Any, limit: int = 360) -> str:
    value = str(text or "").replace("\r\n", "\n").strip()
    if len(value) <= limit:
        return value
    return value[: max(0, limit - 1)].rstrip() + "…"


def _split_arg_tokens(args: str) -> list[str]:
    try:
        tokens = shlex.split(args)
    except Exception:
        tokens = args.split()
    out: list[str] = []
    skip_next = False
    for raw in tokens:
        tok = str(raw).strip().strip(",")
        if not tok:
            continue
        if skip_next:
            skip_next = False
            continue
        if tok in ("&&", "||", ";", "|"):
            break
        if tok.startswith("-"):
            # Options like --no-install-recommends / -y / --index-url VALUE
            if tok in ("-i", "--index-url", "--extra-index-url", "-r", "--requirement",
                       "-e", "--editable", "--target", "--prefix", "--root"):
                skip_next = True
            continue
        if tok in ("install", "add"):
            continue
        # Strip version specifiers for package names (pkg==1.2, pkg>=1, @scope/pkg@1.2)
        clean = re.split(r"(?<![<>!~])=[^=]|==|>=|<=|~=|!=", tok, maxsplit=1)[0]
        if not clean.startswith("http"):
            if clean.startswith("@"):
                parts = clean.split("@")
                clean = "@".join(parts[:2]) if len(parts) > 2 else clean
            else:
                clean = clean.split("@", 1)[0]
        if clean and clean not in out:
            out.append(clean[:120])
        if len(out) >= 12:
            break
    return out


def detect_installed_packages(command: str) -> list[str]:
    """Return package/tool names from package-manager install commands in a shell string."""
    packages: list[str] = []
    text = str(command or "")
    for pattern in _INSTALL_PATTERNS:
        for match in pattern.finditer(text):
            for pkg in _split_arg_tokens(match.group(1) or ""):
                if pkg and pkg not in packages:
                    packages.append(pkg)
    return packages[:20]


def _is_availability_check(command: str) -> bool:
    text = str(command or "")
    if _WHICH_PREFIX_RE.match(text):
        return True
    if _FOR_CHECK_RE.match(text):
        # If the loop also runs a real tool later, treat it as usage rather than only a check.
        rest = re.sub(r"^\s*for\s+\w+\s+in\s+.*?\bcommand\s+-[vV]\b", "", text, count=1,
                      flags=re.I | re.S)
        rest = re.sub(r"\b(?:do|done|echo|printf|ls|test|find|head|tail|grep|cat)\b", " ", rest)
        return not any(_tool_regex(t).search(rest) for t in KNOWN_TOOLS
                       if t not in ("python", "python3", "node", "git", "curl", "wget"))
    return False


_TOOL_REGEX_CACHE: dict[str, re.Pattern[str]] = {}


def _tool_regex(name: str) -> re.Pattern[str]:
    pat = _TOOL_REGEX_CACHE.get(name)
    if pat is None:
        pat = re.compile(r"(?<![A-Za-z0-9_.-])" + re.escape(name) + r"(?![A-Za-z0-9_.-])", re.I)
        _TOOL_REGEX_CACHE[name] = pat
    return pat


def extract_tool_mentions(command: str, known_tools: list[str] | tuple[str, ...] | None = None
                           ) -> tuple[list[str], list[str]]:
    """Return (used_tools, checked_tools) mentioned in one shell command."""
    text = str(command or "")
    check_only = _is_availability_check(text)
    names = list(dict.fromkeys([*(known_tools or []), *KNOWN_TOOLS]))
    used: list[str] = []
    checked: list[str] = []
    for name in names:
        if not name or not _tool_regex(name).search(text):
            continue
        if check_only:
            checked.append(name)
        else:
            used.append(name)
    return used, checked


def _agent_names(agents: list[dict[str, Any]]) -> dict[str, str]:
    return {str(a.get("id") or ""): str(a.get("name") or "") for a in agents if isinstance(a, dict)}


def summarize_run_tools(run: dict[str, Any], actions: list[dict[str, Any]],
                        agents: list[dict[str, Any]]) -> dict[str, Any]:
    """Build the operator-facing tools summary for one run."""
    agent_names = _agent_names(agents)
    inventory_targets: list[dict[str, Any]] = []
    merged_tools: set[str] = set()
    merged_wordlists: set[str] = set()
    any_nuclei = False
    for rt in run.get("targets") or []:
        if not isinstance(rt, dict):
            continue
        summary = rt.get("summary") if isinstance(rt.get("summary"), dict) else {}
        inv = summary.get("sandboxInventory") if isinstance(summary, dict) else {}
        if not isinstance(inv, dict) or not inv:
            continue
        tools = [str(x) for x in (inv.get("availableTools") or []) if str(x or "").strip()]
        words = [str(x) for x in (inv.get("wordlists") or []) if str(x or "").strip()]
        nuclei = bool(inv.get("nucleiTemplates"))
        merged_tools.update(tools)
        merged_wordlists.update(words)
        any_nuclei = any_nuclei or nuclei
        entry: dict[str, Any] = {
            "targetId": rt.get("targetId") or "",
            "availableTools": tools,
            "wordlists": words,
            "nucleiTemplates": nuclei,
        }
        if inv.get("probeNote"):
            entry["probeNote"] = _clip(inv.get("probeNote"), 300)
        inventory_targets.append(entry)

    used_map: dict[str, dict[str, Any]] = {}
    checked_map: dict[str, dict[str, Any]] = {}
    installed: list[dict[str, Any]] = []
    mcp_map: dict[tuple[str, str], dict[str, Any]] = {}
    skill_map: dict[tuple[str, str], dict[str, Any]] = {}
    sandbox_count = 0
    mcp_count = 0
    skill_count = 0

    known_tools = sorted(merged_tools) if merged_tools else None

    for action in actions:
        if not isinstance(action, dict):
            continue
        tool_name = str(action.get("tool") or "")
        args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
        res = action.get("result") if isinstance(action.get("result"), dict) else {}
        agent_id = str(action.get("agentId") or args.get("agentId") or "")
        agent_name = str(args.get("agentName") or agent_names.get(agent_id) or agent_id or "engine")
        step = args.get("step") if args.get("step") is not None else action.get("step")
        if tool_name == "sandbox.exec":
            sandbox_count += 1
            command = str(args.get("command") or "")
            used, checked = extract_tool_mentions(command, known_tools=known_tools)
            pkgs = detect_installed_packages(command)
            # A pure package-manager install command installs tools rather than executing
            # them; keep those packages in installedDuringRun instead of usedTools.
            if pkgs and not re.search(r"[;&|\n]", command.strip()):
                pkg_set = {p.lower() for p in pkgs}
                used = [t for t in used if t.lower() not in pkg_set]
            sample = {
                "actionId": action.get("id"),
                "agentId": agent_id or None,
                "agentName": agent_name,
                "step": step,
                "command": _clip(command, 360),
                "ok": bool(action.get("ok")),
                "exitCode": res.get("exitCode"),
            }
            for name in used:
                bucket = used_map.setdefault(name.lower(), {
                    "tool": name.lower(), "count": 0, "agents": [], "samples": [],
                })
                bucket["count"] += 1
                if agent_name not in bucket["agents"]:
                    bucket["agents"].append(agent_name)
                if len(bucket["samples"]) < 4:
                    bucket["samples"].append(sample)
            for name in checked:
                bucket = checked_map.setdefault(name.lower(), {
                    "tool": name.lower(), "count": 0, "agents": [], "samples": [],
                })
                bucket["count"] += 1
                if agent_name not in bucket["agents"]:
                    bucket["agents"].append(agent_name)
                if len(bucket["samples"]) < 2:
                    bucket["samples"].append(sample)
            if pkgs:
                installed.append({
                    "actionId": action.get("id"),
                    "agentId": agent_id or None,
                    "agentName": agent_name,
                    "step": step,
                    "createdAt": action.get("createdAt"),
                    "command": _clip(command, 420),
                    "ok": bool(action.get("ok")),
                    "exitCode": res.get("exitCode"),
                    "packages": pkgs,
                })
        elif tool_name == "mcp.call":
            mcp_count += 1
            server = str(args.get("server") or "cybersecurity-tool-enforcer")
            key = (server, str(args.get("tool") or "unknown"))
            bucket = mcp_map.setdefault(key, {
                "server": server, "tool": key[1], "count": 0, "okCount": 0,
                "agents": [], "samples": [],
            })
            bucket["count"] += 1
            if action.get("ok"):
                bucket["okCount"] += 1
            if agent_name not in bucket["agents"]:
                bucket["agents"].append(agent_name)
            if len(bucket["samples"]) < 3:
                bucket["samples"].append({
                    "actionId": action.get("id"),
                    "agentId": agent_id or None,
                    "agentName": agent_name,
                    "step": step,
                    "ok": bool(action.get("ok")),
                    "arguments": _clip(_json_preview(args.get("arguments")), 280),
                    "resultPreview": _clip(action.get("outputText") or res.get("textPreview") or res.get("error") or "", 260),
                })
        elif tool_name == "skill.call":
            skill_count += 1
            action_kind = str(args.get("action") or "")
            input_val = str(args.get("input") or "")
            resolved = str(res.get("id") or "") if action_kind == "load" else ""
            skill_id = resolved or input_val
            key = (action_kind, skill_id)
            bucket = skill_map.setdefault(key, {
                "action": action_kind, "input": input_val, "id": skill_id,
                "count": 0, "okCount": 0, "agents": [],
            })
            bucket["count"] += 1
            if action.get("ok"):
                bucket["okCount"] += 1
            if agent_name not in bucket["agents"]:
                bucket["agents"].append(agent_name)
        elif tool_name == "skill.preload":
            skill_count += 1
            skill_id = str(args.get("input") or res.get("id") or "")
            key = ("preload", skill_id)
            bucket = skill_map.setdefault(key, {
                "action": "preload", "input": skill_id, "id": skill_id,
                "count": 0, "okCount": 0, "agents": [],
            })
            bucket["count"] += 1
            if action.get("ok"):
                bucket["okCount"] += 1
            if agent_name not in bucket["agents"]:
                bucket["agents"].append(agent_name)

    def _sorted_buckets(mapping: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        return sorted(mapping.values(), key=lambda x: (-int(x.get("count") or 0), x.get("tool") or ""))

    used_tools = _sorted_buckets(used_map)
    checked_tools = _sorted_buckets(checked_map)
    mcp_tools = sorted(mcp_map.values(), key=lambda x: (-int(x.get("count") or 0), x["server"], x["tool"]))
    skills = sorted(skill_map.values(), key=lambda x: (x["action"], x.get("id") or ""))
    return {
        "runId": run.get("id") or "",
        "status": run.get("status") or "",
        "summary": {
            "sandboxCommands": sandbox_count,
            "mcpCalls": mcp_count,
            "skillCalls": skill_count,
            "distinctToolsUsed": len(used_tools),
            "distinctToolsChecked": len(checked_tools),
            "installedCommands": len(installed),
            "availableToolCount": len(merged_tools),
            "wordlistCount": len(merged_wordlists),
            "nucleiTemplates": any_nuclei,
        },
        "inventory": {
            "targets": inventory_targets,
            "availableTools": sorted(merged_tools),
            "wordlists": sorted(merged_wordlists),
            "nucleiTemplates": any_nuclei,
        },
        "usedTools": used_tools,
        "checkedTools": checked_tools,
        "installedDuringRun": installed,
        "mcpTools": mcp_tools,
        "skills": skills,
    }


def _json_preview(value: Any) -> str:
    import json
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        return str(value or "")
