"""Cybersecurity Tool Enforcer MCP server.

The server is a tool-selection contract for agents: before improvising shell
commands, an agent asks this server which cybersecurity tool fits the task,
checks whether it is installed, gets an environment-specific install plan,
installs it when missing, and verifies the result.
"""

from __future__ import annotations

import json
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from . import installer
from .catalogue import UnknownTool, load
from .environment import detect_environment
from .version import __version__

INSTRUCTIONS = """\
Cybersecurity Tool Enforcer is the tool-selection and installation authority for
security work. Its job is to stop agents from guessing tools or assembling
multiple ad-hoc shell commands when a purpose-built security tool exists.

Follow this contract for every security task:
1. Call recommend_tool with the task in plain language (or search_tools when you
   already have keywords). Use the returned best tool instead of improvising.
2. Call check_installed for the chosen tool.
3. If it is missing, call install_plan to get the correct command or guide for
   this machine, then install_tool with dry_run=false (review the command first).
4. Call verify_install and only rely on the tool when verified or installed is true.
5. If recommend_tool has no good match, refine the task and search again. Never
   silently fall back to guesswork or a pile of unrelated shell commands.

Rules:
- Use tools only on systems you own or are explicitly authorized to test.
- Prefer the recommended tool over manual pipelines, even when the pipeline
  seems quicker, so results are reproducible and auditable.
- install_tool defaults to dry_run=true. Privileged methods require allow_root=true
  and passwordless sudo; otherwise the server returns the exact manual command.
- The catalogue is seeded from awesome-cybersecurity-tools and can be extended by
  editing data/tools.json or rerunning scripts/build_catalogue.py.
"""

READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True
)
MUTATING = ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=True
)
DESTRUCTIVE = ToolAnnotations(
    readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True
)


def _error(name: str) -> str:
    return (
        f"Unknown tool {name!r}. Use search_tools or list_tools to find a valid id, "
        "then pass that id."
    )


def _limit(value: int, default: int, maximum: int) -> int:
    try:
        value = int(value)
    except (TypeError, ValueError):
        return default
    return max(1, min(value, maximum))


def build_server() -> FastMCP:
    catalogue = load()
    server = FastMCP(
        name="cybersecurity-tool-enforcer",
        instructions=INSTRUCTIONS,
    )
    server._mcp_server.version = __version__

    @server.tool(
        name="environment_info",
        title="Detect the local install environment",
        description=(
            "Report the operating system, distro, architecture, available package "
            "managers (apt/dnf/brew/...), language runtimes (go/pipx/cargo/npm/...), "
            "and whether root/sudo is usable. Call this before planning installs."
        ),
        annotations=READ_ONLY,
    )
    def environment_info() -> dict[str, Any]:
        env = detect_environment()
        return {
            "environment": env.as_dict(),
            "can_install_user_local": any(
                name in env.runtimes for name in ("go", "pipx", "cargo", "npm")
            ),
            "can_install_system": bool(env.package_managers) and env.can_elevate(),
        }

    @server.tool(
        name="list_categories",
        title="List catalogue categories",
        description=(
            "List every security category in the catalogue with a description and the "
            "number of tools. Use it to orient a broad request before searching."
        ),
        annotations=READ_ONLY,
    )
    def list_categories() -> list[dict[str, Any]]:
        return catalogue.categories()

    @server.tool(
        name="list_tools",
        title="Browse the tool catalogue",
        description=(
            "Browse catalogue tools with an optional keyword query and category filter. "
            "Returns id, name, category, purpose and whether an install method is curated."
        ),
        annotations=READ_ONLY,
    )
    def list_tools(
        query: str = "",
        category: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit = _limit(limit, 50, 200)
        offset = max(0, int(offset))
        hits = catalogue.search(query, category=category, limit=limit, offset=offset)
        tools = [
            {
                "id": tool["id"],
                "name": tool["name"],
                "category": tool["primary_category"],
                "categories": tool["categories"],
                "purpose": tool["purpose"],
                "curated_install": any(
                    method["kind"] != "manual" for method in tool.get("install", [])
                ),
            }
            for _, tool, _ in hits
        ]
        return {"count": len(tools), "offset": offset, "tools": tools}

    @server.tool(
        name="search_tools",
        title="Search the tool catalogue",
        description=(
            "Rank cybersecurity tools against a keyword task. Prefer recommend_tool for "
            "a natural-language task; use search_tools when you want raw ranked matches."
        ),
        annotations=READ_ONLY,
    )
    def search_tools(
        query: str, category: str | None = None, limit: int = 10
    ) -> dict[str, Any]:
        limit = _limit(limit, 10, 50)
        hits = catalogue.search(query, category=category, limit=limit)
        return {
            "query": query,
            "category": category,
            "results": [
                {
                    "id": tool["id"],
                    "name": tool["name"],
                    "category": tool["primary_category"],
                    "purpose": tool["purpose"],
                    "score": round(score, 2),
                    "why": why,
                }
                for score, tool, why in hits
            ],
        }

    @server.tool(
        name="recommend_tool",
        title="Choose the right tool for a task",
        description=(
            "Given a security task in plain language, return the best tool, ranked "
            "alternatives, why each matched, and the enforced next steps (check, plan, "
            "install, verify). Call this before running any security tool or ad-hoc "
            "shell pipeline."
        ),
        annotations=READ_ONLY,
    )
    def recommend_tool(
        task: str, category: str | None = None, limit: int = 5
    ) -> dict[str, Any]:
        limit = _limit(limit, 5, 20)
        recommendation = catalogue.recommend(task, category=category, limit=limit)
        env = detect_environment()
        for item in [recommendation.get("best"), *recommendation.get("alternatives", [])]:
            if not item:
                continue
            try:
                tool = catalogue.get(item["id"])
            except UnknownTool:
                continue
            statuses = installer.assess_tool(tool, env)
            runnable = [s for s in statuses if s.runnable and s.method.get("command")]
            item["installable_here"] = bool(runnable)
            item["preferred_install_kind"] = runnable[0].method.get("kind") if runnable else None
            item["state"] = installer.verify(tool)
        return recommendation

    @server.tool(
        name="get_tool",
        title="Show one tool in full",
        description=(
            "Return the full catalogue record for a tool: purpose, capabilities, use "
            "cases, requirements, install methods, verification and provenance, plus "
            "which methods work on this machine."
        ),
        annotations=READ_ONLY,
    )
    def get_tool(tool: str) -> dict[str, Any]:
        try:
            record = catalogue.get(tool)
        except UnknownTool:
            return {"error": _error(tool)}
        env = detect_environment()
        return {
            "tool": record,
            "environment_fit": [s.as_dict() for s in installer.assess_tool(record, env)],
            "state": installer.verify(record),
        }

    @server.tool(
        name="compare_tools",
        title="Compare tools side by side",
        description=(
            "Compare two or more tools on purpose, capabilities, use cases, requirements, "
            "license, OS support, binaries and install methods. Use it when several tools "
            "look plausible and you need to justify one."
        ),
        annotations=READ_ONLY,
    )
    def compare_tools(tools: list[str]) -> dict[str, Any]:
        return catalogue.compare(tools)

    @server.tool(
        name="check_installed",
        title="Check whether a tool is installed",
        description=(
            "Check the tool's known binaries on PATH and run its version probe. Returns "
            "installed, verified, binary paths and the probe output."
        ),
        annotations=READ_ONLY,
    )
    def check_installed(tool: str) -> dict[str, Any]:
        try:
            return installer.check(tool)
        except UnknownTool:
            return {"error": _error(tool)}

    @server.tool(
        name="install_plan",
        title="Get an environment-specific install plan",
        description=(
            "Return the selected install method for this machine, the exact argv/shell "
            "command (or guide), whether it is runnable now, elevation needs, alternatives "
            "and current verification state. This does not execute anything."
        ),
        annotations=READ_ONLY,
    )
    def install_plan(tool: str, method: str | None = None) -> dict[str, Any]:
        try:
            return installer.plan(tool, method)
        except UnknownTool:
            return {"error": _error(tool)}
        except KeyError as exc:
            return {"error": str(exc)}

    @server.tool(
        name="install_tool",
        title="Install a tool using the selected method",
        description=(
            "Install a catalogue tool. Defaults to dry_run=true, which only returns the "
            "plan. With dry_run=false it runs the selected argv (no shell interpolation) "
            "and re-verifies. Privileged methods require allow_root=true and passwordless "
            "sudo; otherwise the exact manual command is returned."
        ),
        annotations=DESTRUCTIVE,
    )
    def install_tool(
        tool: str,
        method: str | None = None,
        dry_run: bool = True,
        allow_root: bool = False,
        timeout: int = 1200,
    ) -> dict[str, Any]:
        try:
            return installer.install(
                tool,
                method,
                dry_run=dry_run,
                allow_root=allow_root,
                timeout=max(30, min(int(timeout), 3600)),
            )
        except UnknownTool:
            return {"error": _error(tool)}
        except KeyError as exc:
            return {"error": str(exc)}

    @server.tool(
        name="verify_install",
        title="Verify a tool installation",
        description=(
            "Re-check binaries and run the version probe after an install or when you "
            "need evidence that the tool is usable. Prefer verified=true over a claim."
        ),
        annotations=READ_ONLY,
    )
    def verify_install(tool: str) -> dict[str, Any]:
        try:
            return installer.check(tool)
        except UnknownTool:
            return {"error": _error(tool)}

    @server.tool(
        name="catalogue_stats",
        title="Catalogue statistics and provenance",
        description=(
            "Show catalogue size, curated-install count, per-category counts and the "
            "upstream source used to seed it."
        ),
        annotations=READ_ONLY,
    )
    def catalogue_stats() -> dict[str, Any]:
        return catalogue.stats()

    @server.resource(
        "cybertools://catalogue/stats",
        name="Cybersecurity tool catalogue stats",
        description="JSON snapshot of catalogue size, categories and provenance.",
        mime_type="application/json",
    )
    def stats_resource() -> str:
        return json.dumps(catalogue.stats(), indent=2, ensure_ascii=False)

    @server.prompt(
        name="tool-first-workflow",
        description="Force a tool-first workflow for a cybersecurity task.",
    )
    def tool_first_workflow(task: str, category: str | None = None) -> str:
        recommendation = catalogue.recommend(task, category=category, limit=3)
        best = recommendation.get("best") or {}
        lines = [
            f"Task: {task}",
            "",
            "Run this workflow and do not improvise shell pipelines:",
            "1. recommend_tool (already done below).",
            f"2. check_installed for {best.get('id', '<best tool>')}.",
            "3. install_plan if it is missing.",
            "4. install_tool with dry_run=false after reviewing the command.",
            "5. verify_install and record the tool id, version and command used.",
        ]
        if recommendation.get("best"):
            lines += [
                "",
                f"Recommended: {best.get('name')} ({best.get('id')})",
                f"Purpose: {best.get('purpose')}",
                f"Enforcement: {recommendation.get('enforcement')}",
            ]
        return "\n".join(lines)

    return server


def main() -> None:
    server = build_server()
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
