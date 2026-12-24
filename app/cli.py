"""CLI entry points for the standalone RedTeam Harness."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import __version__
from .config import ConfigError, load_config


def _load(path: str):
    try:
        return load_config(path)
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)


def cmd_validate(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    llm = cfg.llm_public()
    warnings: list[str] = []
    if not cfg.targets:
        warnings.append("no targets configured — add one from Settings or config.yaml")
    if not llm["configured"]:
        if llm.get("provider") == "codex":
            detail = "the 'codex' CLI was not found on PATH"
        elif llm.get("keyRequired"):
            detail = f"LLM API key is not resolvable ({cfg.llm.apiKeyFile} / env {cfg.llm.apiKeyEnv})"
        else:
            detail = "the configured LLM provider is not ready"
        warnings.append(
            f"LLM is not ready ({detail}); live agentic runs will fail until a working LLM is configured"
        )
    out: dict[str, Any] = {
        "ok": True, "service": cfg.name, "version": __version__, "phase": cfg.phase, "phaseName": cfg.phaseName,
        "authorizationBasis": cfg.public_config()["authorizationBasis"],
        "dataDir": str(cfg.data_path()), "db": str(cfg.db_path()),
        "llm": llm,
        "engine": cfg.engine.model_dump(),
        "targets": [t.public_dict() for t in cfg.targets], "warnings": warnings,
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def cmd_init_db(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    from .db import Database
    data_dir = cfg.data_path()
    data_dir.mkdir(parents=True, exist_ok=True)
    db = Database(cfg.db_path())
    print(json.dumps({"ok": True, "db": str(db.path), "stats": db.stats()}, indent=2))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    try:
        import uvicorn
    except ImportError:
        print("uvicorn is not installed; run: .venv/bin/pip install -r requirements.txt", file=sys.stderr)
        return 1
    from .api import create_app
    app = create_app(cfg)
    print(f"{cfg.name} {__version__} — phase {cfg.phase} ({cfg.phaseName}) — http://{args.host}:{args.port}/")
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg = _load(args.config)
    from .db import Database
    from .engine import RunConflictError, RunEngine
    from .kg import KnowledgeGraph
    data_dir = cfg.data_path()
    data_dir.mkdir(parents=True, exist_ok=True)
    db = Database(cfg.db_path())
    db.mark_interrupted_runs()
    kg = KnowledgeGraph(db)
    engine = RunEngine(lambda: cfg, db, kg)
    target_ids = [args.target] if args.target else None
    try:
        run = engine.start_run(goal=args.goal, target_ids=target_ids)
    except (RunConflictError, ValueError) as exc:
        print(f"RUN ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"Started {run['id']} for target(s): {', '.join(run['targetIds'])}", file=sys.stderr)
    final = engine.wait_for_run(run["id"], timeout=args.timeout)
    out = {
        "runId": run["id"],
        "status": (final or {}).get("status"),
        "error": (final or {}).get("error"),
        "summary": (final or {}).get("summary"),
        "targets": [{"targetId": t["targetId"], "status": t["status"], "requests": t["requests"],
                     "findings": t["findings"], "newFindings": t["newFindings"]}
                    for t in (final or {}).get("targets") or []],
        "db": str(db.path),
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out["status"] == "completed" else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="redteam-harness", description="RedTeam Harness — agentic red-team recon console")
    p.add_argument("--version", action="version", version=f"RedTeam Harness {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("validate-config", help="Validate config and show secret availability (no secrets printed)")
    v.add_argument("--config", "-c", default="config.yaml")
    v.set_defaults(func=cmd_validate)

    i = sub.add_parser("init-db", help="Initialise the standalone SQLite database")
    i.add_argument("--config", "-c", default="config.yaml")
    i.set_defaults(func=cmd_init_db)

    s = sub.add_parser("serve", help="Run API + console backend")
    s.add_argument("--config", "-c", default="config.yaml")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8013)
    s.add_argument("--log-level", default="info")
    s.set_defaults(func=cmd_serve)

    r = sub.add_parser("run", help="Run one full-spectrum red-team pass synchronously")
    r.add_argument("--config", "-c", default="config.yaml")
    r.add_argument("--goal", "-g", default=None)
    r.add_argument("--target", default=None, help="Restrict the run to one configured target id")
    r.add_argument("--timeout", type=float, default=300.0)
    r.set_defaults(func=cmd_run)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
