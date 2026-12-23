"""Command-line access to the catalogue, for humans and quick checks."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import installer
from .catalogue import UnknownTool, load
from .environment import detect_environment


def _print(value: Any) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cyber-tool-enforcer")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("serve", help="run the MCP server on stdio")

    sub.add_parser("env", help="show the detected environment")
    sub.add_parser("stats", help="show catalogue statistics")
    sub.add_parser("categories", help="list catalogue categories")

    p_list = sub.add_parser("list", help="browse the catalogue")
    p_list.add_argument("query", nargs="?", default="")
    p_list.add_argument("--category")
    p_list.add_argument("--limit", type=int, default=25)
    p_list.add_argument("--offset", type=int, default=0)

    p_search = sub.add_parser("search", help="rank tools for a query")
    p_search.add_argument("query")
    p_search.add_argument("--category")
    p_search.add_argument("--limit", type=int, default=10)

    p_recommend = sub.add_parser("recommend", help="recommend a tool for a task")
    p_recommend.add_argument("task")
    p_recommend.add_argument("--category")
    p_recommend.add_argument("--limit", type=int, default=5)

    p_show = sub.add_parser("show", help="show one tool")
    p_show.add_argument("tool")

    p_compare = sub.add_parser("compare", help="compare tools")
    p_compare.add_argument("tools", nargs="+")

    p_check = sub.add_parser("check", help="check whether a tool is installed")
    p_check.add_argument("tool")

    p_plan = sub.add_parser("plan", help="show the install plan")
    p_plan.add_argument("tool")
    p_plan.add_argument("--method")

    p_install = sub.add_parser("install", help="install a tool")
    p_install.add_argument("tool")
    p_install.add_argument("--method")
    p_install.add_argument("--execute", action="store_true", help="actually run the command")
    p_install.add_argument("--allow-root", action="store_true")
    p_install.add_argument("--timeout", type=int, default=1200)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    catalogue = load()

    if args.command == "serve":
        from .mcp_server import main as serve

        serve()
        return 0

    if args.command == "env":
        _print(detect_environment().as_dict())
        return 0
    if args.command == "stats":
        _print(catalogue.stats())
        return 0
    if args.command == "categories":
        _print(catalogue.categories())
        return 0

    if args.command == "list":
        hits = catalogue.search(args.query, category=args.category, limit=args.limit, offset=args.offset)
        _print(
            [
                {
                    "id": tool["id"],
                    "name": tool["name"],
                    "category": tool["primary_category"],
                    "purpose": tool["purpose"],
                }
                for _, tool, _ in hits
            ]
        )
        return 0

    if args.command == "search":
        hits = catalogue.search(args.query, category=args.category, limit=args.limit)
        _print(
            [
                {
                    "id": tool["id"],
                    "name": tool["name"],
                    "score": round(score, 2),
                    "why": why,
                    "purpose": tool["purpose"],
                }
                for score, tool, why in hits
            ]
        )
        return 0

    if args.command == "recommend":
        _print(catalogue.recommend(args.task, category=args.category, limit=args.limit))
        return 0

    if args.command == "show":
        try:
            _print(catalogue.get(args.tool))
        except UnknownTool as exc:
            print(f"unknown tool: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.command == "compare":
        _print(catalogue.compare(args.tools))
        return 0

    if args.command == "check":
        try:
            _print(installer.check(args.tool))
        except UnknownTool as exc:
            print(f"unknown tool: {exc}", file=sys.stderr)
            return 2
        return 0

    if args.command == "plan":
        try:
            _print(installer.plan(args.tool, args.method))
        except UnknownTool as exc:
            print(f"unknown tool: {exc}", file=sys.stderr)
            return 2
        except KeyError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        return 0

    if args.command == "install":
        try:
            result = installer.install(
                args.tool,
                args.method,
                dry_run=not args.execute,
                allow_root=args.allow_root,
                timeout=args.timeout,
            )
        except UnknownTool as exc:
            print(f"unknown tool: {exc}", file=sys.stderr)
            return 2
        except KeyError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        _print(result)
        return 0 if result.get("ok") else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
