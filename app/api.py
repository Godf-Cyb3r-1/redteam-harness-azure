"""FastAPI application for the standalone RedTeam Harness."""
from __future__ import annotations

import ipaddress
import re
import threading
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, ValidationError

from . import __version__, intelligence_api, intel_api
from .ask import AskError, answer_run_question
from .config import AppConfig, ConfigError, extract_target_values, normalize_program_id
from .db import FINDING_STATUSES, Database
from .engine import RunConflictError, RunEngine, resolve_host
from .kg import BOARD_KEY, KnowledgeGraph
from .llm import LLMError, test_connection
from .llm_billing import fetch_vendor_usage
from .recon import fetch_http
from .report import render_report_html
from .settings import SettingsError, SettingsManager
from .toolusage import summarize_run_tools
from .vuln_report import (
    ChromiumError,
    generate_finding_report,
    render_finding_report_pdf,
    render_report_html as render_finding_report_html,
    render_report_markdown,
    resolve_managed_screenshot_bytes,
    validate_screenshot_url,
)


class RunRequest(BaseModel):
    goal: str | None = None
    targetIds: list[str] | None = None
    programId: str | None = None
    text: str | None = None


class AskRequest(BaseModel):
    question: str = ""
    targetId: str | None = None
    agentId: str | None = None


class TaskRequest(BaseModel):
    task: str = ""
    targetId: str | None = None
    agentId: str | None = None
    autoResume: bool = False


class FindingPatch(BaseModel):
    status: str
    note: str = ""


class FindingReportRequest(BaseModel):
    captureScreenshot: bool = True
    screenshotUrl: str | None = None


def _finding_report_export_links(finding_id: str) -> dict[str, str]:
    base = f"/api/findings/{finding_id}/report"
    return {
        "json": f"{base}?format=json",
        "md": f"{base}?format=md",
        "html": f"{base}?format=html",
        "pdf": f"{base}?format=pdf",
    }


def _finding_report_payload(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "available": True,
        "findingId": record["findingId"],
        "targetId": record["targetId"],
        "generatedAt": record["generatedAt"],
        "title": record["title"],
        "report": record["report"],
        "screenshots": record["screenshots"],
        "screenshotStatus": record["screenshotStatus"],
        "llm": record["llm"],
        "meta": record["meta"],
        "export": _finding_report_export_links(str(record["findingId"])),
    }


def _validation_message(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        parts: list[str] = []
        for err in exc.errors()[:6]:
            loc = ".".join(str(x) for x in (err.get("loc") or ())) or "body"
            msg = str(err.get("msg") or "invalid value")
            if msg.startswith("Value error, "):
                msg = msg[len("Value error, "):]
            parts.append(f"{loc}: {msg}")
        return "; ".join(parts) or "Invalid request."
    return str(exc)


def _slim_run(run: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": run["id"], "status": run["status"], "goal": run["goal"], "startedAt": run["startedAt"],
        "requests": run["requests"], "findings": run["findings"], "newFindings": run["newFindings"],
        "targetIds": run["targetIds"], "program": run.get("program") or "",
        "stopRequested": run["stopRequested"],
        "resumeCount": run.get("resumeCount", 0), "attempt": run.get("attempt", 1),
        "targets": [{"targetId": t["targetId"], "status": t["status"], "requests": t["requests"],
                     "findings": t["findings"], "newFindings": t["newFindings"]} for t in run.get("targets") or []],
    }


def create_app(config: AppConfig) -> FastAPI:
    data_dir = config.data_path()
    data_dir.mkdir(parents=True, exist_ok=True)
    db = Database(config.db_path())
    db.mark_interrupted_runs()
    db.purge_orphan_target_data({t.id for t in config.targets})
    kg = KnowledgeGraph(db)
    settings = SettingsManager(config)
    engine = RunEngine(lambda: settings.config, db, kg)
    lock = threading.RLock()

    app = FastAPI(title="RedTeam Harness", version=__version__, docs_url="/docs", redoc_url=None)
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=False,
                       allow_methods=["*"], allow_headers=["*"])
    app.state.settings = settings
    app.state.db = db
    app.state.kg = kg
    app.state.engine = engine

    @app.middleware("http")
    async def _config_watch(request: Any, call_next: Any) -> Any:
        try:
            settings.maybe_reload()
        except Exception:
            pass
        return await call_next(request)

    @app.exception_handler(ConfigError)
    async def _config_error(_request: Any, exc: ConfigError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(SettingsError)
    async def _settings_error(_request: Any, exc: SettingsError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    def current_targets() -> list[dict[str, Any]]:
        return [t.public_dict() for t in settings.config.targets]

    def run_detail(run_id: str) -> dict[str, Any]:
        run = db.get_run(run_id)
        if run is None:
            raise HTTPException(404, f"Run '{run_id}' not found.")
        by_id = {t.id: t for t in settings.config.targets}
        for rt in run["targets"]:
            t = by_id.get(rt["targetId"])
            summary = rt.get("summary") or {}
            rt["url"] = t.url if t else None
            rt["host"] = t.host if t else summary.get("host")
            rt["kind"] = t.kind if t else None
            rt["description"] = t.description if t else ""
            rt["program"] = t.program if t else str(summary.get("program") or "")
            rt["configured"] = t is not None
        agents = db.list_agents(run_id=run_id)
        children_by_parent: dict[str, list[dict[str, Any]]] = {}
        for agent in agents:
            parent_id = agent.get("parentId")
            if parent_id:
                children_by_parent.setdefault(str(parent_id), []).append(agent)
        actions = db.list_actions(run_id)
        usage_by_agent = db.llm_usage_by_agent(run_id)
        run_findings = {str(f["id"]): f for f in db.list_run_findings(run_id)}
        recorded_by_agent: dict[str, list[dict[str, Any]]] = {}
        for action in actions:
            if action.get("tool") != "finding.record" or not action.get("ok"):
                continue
            agent_id = str(action.get("agentId") or "")
            finding_id = str((action.get("result") or {}).get("findingId") or "")
            finding = run_findings.get(finding_id)
            if not agent_id or finding is None:
                continue
            bucket = recorded_by_agent.setdefault(agent_id, [])
            if any(str(f["id"]) == finding_id for f in bucket):
                continue
            bucket.append({
                "id": finding["id"], "fingerprint": finding["fingerprint"], "title": finding["title"],
                "severity": finding["severity"], "category": finding["category"],
                "status": finding["status"], "confidence": finding["confidence"],
                "description": finding["description"], "location": finding["location"],
                "evidence": finding["evidence"], "remediation": finding["remediation"],
                "isNew": finding.get("isNew"),
            })
        for agent in agents:
            children = children_by_parent.get(str(agent["id"]), [])
            agent["delegations"] = [{
                "id": child["id"], "name": child["name"], "role": child["role"],
                "objective": child["objective"], "status": child["status"],
                "summary": child.get("summary") or "", "error": child.get("error"),
                "steps": child.get("steps", 0), "requests": child.get("requests", 0),
                "findings": child.get("findings", 0),
            } for child in children]
            agent["recordedFindings"] = recorded_by_agent.get(str(agent["id"]), [])
            if str(agent["id"]) in usage_by_agent:
                agent["llmUsage"] = usage_by_agent[str(agent["id"])]
        run["agents"] = agents
        run["llmUsage"] = db.llm_usage_summary(run_id=run_id)["totals"]
        report = db.get_report(run_id)
        run["report"] = (
            {"available": True, "title": report["title"], "generatedAt": report["generatedAt"],
             "source": report["source"], "meta": report["meta"]}
            if report else {"available": False}
        )
        return run

    # ------------------------------------------------------------------ service
    @app.get("/api")
    def api_root() -> dict[str, Any]:
        cfg = settings.config
        return {"service": cfg.name, "version": __version__, "phase": cfg.phase,
                "phaseName": cfg.phaseName, "api": "/api/status", "docs": "/docs"}

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        cfg = settings.config
        return {"status": "ok", "service": cfg.name, "version": __version__,
                "phase": cfg.phase, "phaseName": cfg.phaseName}

    @app.get("/api/status")
    def api_status() -> dict[str, Any]:
        cfg = settings.config
        counts = db.finding_counts()
        stats = db.stats()
        open_findings = int(counts["byStatus"].get("open", 0))
        active = db.get_active_run()
        latest = db.list_runs(limit=1)
        return {
            "service": {"name": cfg.name, "version": __version__, "phase": cfg.phase,
                        "phaseName": cfg.phaseName},
            "config": cfg.public_config(),
            "stats": {
                "targets": len(cfg.targets), "runs": stats["runs"], "agents": stats["agents"],
                "findings": counts["total"],
                "openFindings": open_findings, "triaged": int(counts["total"]) - open_findings,
                "requests": db.request_total(), "events": stats["events"],
                "nodes": stats["nodes"], "edges": stats["edges"], "reports": stats["reports"],
            },
            "findings": counts,
            "activeRun": _slim_run(active) if active else None,
            "latestRun": latest[0] if latest else None,
        }

    # ------------------------------------------------------------------ config: targets
    @app.get("/api/targets")
    def list_targets() -> dict[str, Any]:
        return {"targets": current_targets()}

    @app.get("/api/programs")
    def list_programs() -> dict[str, Any]:
        programs = settings.config.programs_public()
        return {"programs": programs, "count": len(programs)}

    @app.get("/api/config")
    def get_public_config() -> dict[str, Any]:
        return settings.config.public_config()

    @app.post("/api/config/targets")
    def save_target(payload: dict[str, Any] = Body(...)) -> JSONResponse:
        try:
            if isinstance(payload, dict) and isinstance(payload.get("targets"), list):
                results, created_count, updated_count = settings.upsert_target_batch(payload)
                return JSONResponse(
                    status_code=201 if created_count else 200,
                    content={"created": bool(created_count), "createdCount": created_count,
                             "updatedCount": updated_count, "results": results,
                             "targets": current_targets()},
                )
            target, created = settings.upsert_target(payload)
        except ValidationError as exc:
            raise HTTPException(400, _validation_message(exc)) from exc
        except SettingsError as exc:
            raise HTTPException(400, str(exc)) from exc
        return JSONResponse(status_code=201 if created else 200,
                            content={"target": target, "created": created, "targets": current_targets()})

    @app.delete("/api/config/targets/{target_id}")
    def delete_target(target_id: str) -> dict[str, Any]:
        with lock:
            active = db.get_active_run()
            if active is not None and target_id in (active.get("targetIds") or []):
                raise HTTPException(409, f"Target '{target_id}' is part of active run '{active['id']}'. Stop the run before removing it.")
            if not settings.delete_target(target_id):
                raise HTTPException(404, f"Target '{target_id}' is not configured.")
            purged = db.delete_target_data(target_id)
        return {"deleted": target_id, "targets": current_targets(), "purged": purged}

    @app.post("/api/config/targets/{target_id}/test")
    def test_target(target_id: str) -> dict[str, Any]:
        target = settings.config.target(target_id)
        if target is None:
            raise HTTPException(404, f"Target '{target_id}' is not configured.")
        if target.kind in ("web", "api"):
            res = fetch_http(target.url, method="GET", follow_redirects=False)
            ok = bool(res.get("ok"))
            dns = resolve_host(target.host)
            if ok:
                message = f"Reachable — HTTP {res.get('statusCode')} in {res.get('durationMs')} ms"
                if res.get("redirects"):
                    message += f" (redirect not followed in test: {res['redirects'][0].get('to')})"
            else:
                message = f"Unreachable — {res.get('error') or res.get('errorCode') or 'request failed'}"
            return {
                "ok": ok, "targetId": target_id, "url": target.url, "finalUrl": res.get("finalUrl"),
                "statusCode": res.get("statusCode"), "durationMs": res.get("durationMs"),
                "error": None if ok else (res.get("error") or res.get("errorCode")),
                "redirects": res.get("redirects") or [], "dns": dns, "message": message,
            }
        if target.kind in ("domain", "wildcard"):
            dns = resolve_host(target.host)
            ok = bool(dns.get("addresses") or dns.get("names"))
            detail = ", ".join([*(dns.get("addresses") or [])[:3], *(dns.get("names") or [])[:2]])
            message = (f"Resolved — {detail}" if ok
                       else f"Unresolved — {dns.get('error') or 'no addresses returned'}")
            return {
                "ok": ok, "targetId": target_id, "url": target.url, "finalUrl": None,
                "statusCode": None, "durationMs": dns.get("durationMs"),
                "error": None if ok else (dns.get("error") or "no addresses returned"),
                "redirects": [], "dns": dns, "message": message,
            }
        # ip / cidr / ip_range: validate the specification and report its address span.
        dns: dict[str, Any] = {"addresses": [], "names": [], "error": None, "durationMs": 0,
                               "host": target.host}
        if target.kind == "ip":
            dns["addresses"] = [target.url]
            message = f"Valid IP target — {target.url}"
        elif target.kind == "cidr":
            network = ipaddress.ip_network(target.url, strict=False)
            message = f"Valid CIDR target — {network} ({network.num_addresses} address(es))"
        else:
            start_s, end_s = target.url.split("-", 1)
            start, end = ipaddress.ip_address(start_s), ipaddress.ip_address(end_s)
            message = f"Valid IP range target — {target.url} ({int(end) - int(start) + 1} address(es))"
        return {
            "ok": True, "targetId": target_id, "url": target.url, "finalUrl": None,
            "statusCode": None, "durationMs": 0, "error": None, "redirects": [],
            "dns": dns, "message": message,
        }

    # ------------------------------------------------------------------ config: llm
    @app.put("/api/config/llm")
    def update_llm(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        try:
            llm = settings.update_llm(payload)
        except ValidationError as exc:
            raise HTTPException(400, _validation_message(exc)) from exc
        except SettingsError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"llm": llm, "config": settings.config.public_config()}

    @app.post("/api/config/llm/test")
    def test_llm() -> dict[str, Any]:
        settings.maybe_reload()
        return test_connection(
            settings.config,
            usage_sink=lambda record: db.add_llm_usage(kind="connection_test", usage=record),
        )

    @app.get("/api/llm/usage")
    def get_llm_usage(runId: str | None = Query(default=None),
                      targetId: str | None = Query(default=None),
                      refresh: bool = Query(default=False)) -> dict[str, Any]:
        if runId and db.get_run(runId) is None:
            raise HTTPException(404, f"Run '{runId}' not found.")
        summary = db.llm_usage_summary(run_id=runId, target_id=targetId)
        vendor = fetch_vendor_usage(settings.config, force=refresh)
        return {
            "runId": runId, "targetId": targetId,
            "totals": summary["totals"], "byModel": summary["byModel"],
            "vendor": vendor,
        }

    # ------------------------------------------------------------------ config: engine
    @app.put("/api/config/engine")
    def update_engine(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        try:
            engine_cfg = settings.update_engine(payload)
        except ValidationError as exc:
            raise HTTPException(400, _validation_message(exc)) from exc
        except SettingsError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"engine": engine_cfg, "config": settings.config.public_config()}

    # ------------------------------------------------------------------ findings
    @app.get("/api/findings")
    def list_findings(targetId: str | None = Query(default=None), severity: str | None = Query(default=None),
                      status: str | None = Query(default=None), q: str | None = Query(default=None),
                      limit: int = Query(default=1000, ge=1, le=5000)) -> dict[str, Any]:
        items = db.list_findings(target_id=targetId, severity=severity, status=status, q=q, limit=limit)
        return {"findings": items, "count": len(items)}

    @app.get("/api/findings/{finding_id}")
    def get_finding(finding_id: str) -> dict[str, Any]:
        finding = db.get_finding(finding_id)
        if finding is None:
            raise HTTPException(404, f"Finding '{finding_id}' not found.")
        return {"finding": finding}

    @app.patch("/api/findings/{finding_id}")
    def patch_finding(finding_id: str, payload: FindingPatch) -> dict[str, Any]:
        existing = db.get_finding(finding_id)
        if existing is None:
            raise HTTPException(404, f"Finding '{finding_id}' not found.")
        status = str(payload.status or "").strip().lower()
        if status not in FINDING_STATUSES:
            raise HTTPException(400, f"status must be one of: {', '.join(FINDING_STATUSES)}")
        note = str(payload.note or "").strip()[:2000]
        if status == existing["status"] and (not note or note == existing.get("statusNote")):
            return {"finding": existing, "changed": False}
        updated = db.update_finding_status(finding_id, status, note, actor="operator")
        assert updated is not None
        kg.sync_finding_status(updated)
        db.add_event(
            run_id=None, target_id=existing["targetId"], stage=None, type="finding.status",
            message=f"Finding {finding_id} triaged: {existing['status']} → {status} · {existing['title']}",
            payload={"findingId": finding_id, "title": existing["title"], "fromStatus": existing["status"],
                     "toStatus": status, "note": note, "severity": existing["severity"]},
        )
        return {"finding": updated, "changed": True}

    # ------------------------------------------------------------------ per-finding vulnerability reports
    @app.post("/api/findings/{finding_id}/report")
    def create_finding_report(finding_id: str,
                              payload: FindingReportRequest | None = Body(default=None)) -> dict[str, Any]:
        payload = payload or FindingReportRequest()
        existing = db.get_finding(finding_id)
        if existing is None:
            raise HTTPException(404, f"Finding '{finding_id}' not found.")
        explicit_url: str | None = None
        if payload.screenshotUrl is not None:
            try:
                explicit_url = validate_screenshot_url(payload.screenshotUrl)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
        try:
            record = generate_finding_report(
                db, settings.config, finding_id,
                capture_screenshot=bool(payload.captureScreenshot),
                screenshot_url=explicit_url,
            )
        except LLMError as exc:
            raise HTTPException(502, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return _finding_report_payload(record)

    @app.get("/api/findings/{finding_id}/report")
    def get_finding_report(finding_id: str, format: str = Query(default="json", pattern="^(json|md|html|pdf)$"),
                           download: bool = Query(default=False)) -> Response:
        if db.get_finding(finding_id) is None:
            raise HTTPException(404, f"Finding '{finding_id}' not found.")
        record = db.get_finding_report(finding_id)
        if record is None:
            raise HTTPException(404, f"No report is stored for finding '{finding_id}'.")
        if format == "json":
            return JSONResponse(_finding_report_payload(record))
        safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", finding_id) or "finding"
        filename = f"finding-report-{safe_id}"
        if format == "md":
            body: str | bytes = render_report_markdown(record, data_dir)
            media_type, filename = "text/markdown; charset=utf-8", filename + ".md"
        elif format == "html":
            body = render_finding_report_html(record, data_dir)
            media_type, filename = "text/html; charset=utf-8", filename + ".html"
        else:
            try:
                body = render_finding_report_pdf(record, settings.config)
            except ChromiumError as exc:
                raise HTTPException(503, str(exc)) from exc
            media_type, filename = "application/pdf", filename + ".pdf"
        disposition = "attachment" if download else "inline"
        return Response(content=body, media_type=media_type,
                        headers={"Content-Disposition": f'{disposition}; filename="{filename}"'})

    @app.get("/api/findings/{finding_id}/report/screenshots/{shot_id}")
    def get_finding_report_screenshot(finding_id: str, shot_id: str) -> Response:
        if db.get_finding(finding_id) is None:
            raise HTTPException(404, f"Finding '{finding_id}' not found.")
        record = db.get_finding_report(finding_id)
        if record is None:
            raise HTTPException(404, f"No report is stored for finding '{finding_id}'.")
        data = resolve_managed_screenshot_bytes(record, shot_id, data_dir)
        if data is None:
            raise HTTPException(404, "Screenshot not found or failed integrity verification.")
        return Response(content=data, media_type="image/png",
                        headers={"Cache-Control": "private, no-store"})

    # ------------------------------------------------------------------ runs
    @app.post("/api/runs", status_code=201)
    def create_run(payload: RunRequest | None = Body(default=None)) -> dict[str, Any]:
        payload = payload or RunRequest()
        run_text = str(payload.text or "").strip()
        run_goal = str(payload.goal or "").strip() or (run_text or None)
        target_ids = list(payload.targetIds) if payload.targetIds else None
        parsed_values: list[str] = []
        added_targets: list[dict[str, Any]] = []
        matched_targets: list[dict[str, Any]] = []
        if run_text:
            parsed_values = extract_target_values(run_text)
            if parsed_values and payload.programId:
                raise HTTPException(
                    400, "Use either programId or explicit target values in text, not both."
                )
            if parsed_values:
                matched_targets, added_targets = settings.ensure_targets(
                    parsed_values, description="Added from run input",
                )
                target_ids = [str(t["id"]) for t in matched_targets]
        try:
            run = engine.start_run(goal=run_goal, target_ids=target_ids,
                                   program_id=payload.programId)
        except RunConflictError as exc:
            raise HTTPException(409, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        result: dict[str, Any] = {"run": run_detail(run["id"])}
        if parsed_values:
            result["parsedTargets"] = parsed_values
            result["matchedTargets"] = matched_targets
        if added_targets:
            result["addedTargets"] = added_targets
        return result

    @app.get("/api/runs")
    def list_runs(limit: int = Query(default=50, ge=1, le=500), targetId: str | None = Query(default=None)) -> dict[str, Any]:
        runs = db.list_runs(limit=limit, target_id=targetId)
        return {"runs": runs, "activeRun": _slim_run(db.get_active_run()) if db.get_active_run() else None}

    @app.post("/api/runs/{run_id}/resume")
    def resume_run(run_id: str) -> dict[str, Any]:
        try:
            run = engine.resume_run(run_id)
        except RunConflictError as exc:
            raise HTTPException(409, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from exc
        if run is None:
            raise HTTPException(404, f"Run '{run_id}' not found.")
        return {"run": run_detail(run_id), "resumed": True}

    @app.post("/api/runs/{run_id}/stop")
    def stop_run(run_id: str) -> dict[str, Any]:
        before = db.get_run(run_id)
        if before is None:
            raise HTTPException(404, f"Run '{run_id}' not found.")
        already_requested = bool(before.get("stopRequested"))
        run = engine.stop_run(run_id)
        if run is None:
            raise HTTPException(404, f"Run '{run_id}' not found.")
        was_active = run["status"] in ("queued", "running")
        if not was_active:
            message = f"Run already {run['status']}."
        elif already_requested:
            message = ("Stop already requested — cancelling the in-flight LLM/tool call, skipping pending "
                       "work and the report narrative.")
        else:
            message = ("Stop requested — cancelling the in-flight LLM/tool call; pending work and the "
                       "report narrative will be skipped.")
        return {"run": run_detail(run_id), "stopRequested": was_active and bool(run["stopRequested"]),
                "message": message}

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        return {"run": run_detail(run_id)}

    @app.get("/api/runs/{run_id}/trace")
    def get_run_trace(run_id: str) -> dict[str, Any]:
        run = run_detail(run_id)
        actions = db.list_actions(run_id)
        try:
            cognitive_summary = db.cognitive_summary(run_id)
        except Exception:
            cognitive_summary = {}
        return {"run": run, "agents": run["agents"], "actions": actions,
                "tools": summarize_run_tools(run, actions, run["agents"]),
                "leads": db.list_leads(run_id=run_id, limit=1000),
                "observations": db.list_observations(run_id=run_id, limit=500),
                "cognitive": cognitive_summary,
                "findings": db.list_run_findings(run_id)}

    @app.get("/api/runs/{run_id}/cognitive")
    def get_run_cognitive(run_id: str, targetId: str | None = Query(default=None),
                          limit: int = Query(default=200, ge=1, le=1000)) -> dict[str, Any]:
        if db.get_run(run_id) is None:
            raise HTTPException(404, f"Run '{run_id}' not found.")
        return {
            "runId": run_id,
            "targetId": targetId,
            "summary": db.cognitive_summary(run_id, targetId),
            "observations": db.list_cognitive_observations(run_id=run_id, target_id=targetId, limit=limit),
            "hypotheses": db.list_cognitive_hypotheses(run_id=run_id, target_id=targetId, limit=limit),
            "experiments": db.list_cognitive_experiments(run_id=run_id, target_id=targetId, limit=limit),
            "planReviews": db.list_cognitive_plan_reviews(run_id=run_id, target_id=targetId, limit=min(limit, 100)),
            "techniques": db.technique_summary(run_id, targetId),
            "techniqueTests": db.list_technique_tests(run_id=run_id, target_id=targetId, limit=min(limit, 500)),
        }

    @app.get("/api/runs/{run_id}/tools")
    def get_run_tools(run_id: str) -> dict[str, Any]:
        run = run_detail(run_id)
        actions = db.list_actions(run_id)
        return summarize_run_tools(run, actions, run["agents"])

    @app.get("/api/leads")
    def list_leads(runId: str | None = Query(default=None), targetId: str | None = Query(default=None),
                   programId: str | None = Query(default=None), status: str | None = Query(default=None),
                   limit: int = Query(default=500, ge=1, le=2000)) -> dict[str, Any]:
        program = None
        if programId:
            try:
                program = normalize_program_id(programId)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
        leads = db.list_leads(run_id=runId, target_id=targetId, program=program,
                              status=status, limit=limit)
        return {"leads": leads, "count": len(leads)}

    @app.get("/api/runs/{run_id}/leads")
    def list_run_leads(run_id: str, status: str | None = Query(default=None)) -> dict[str, Any]:
        if db.get_run(run_id) is None:
            raise HTTPException(404, f"Run '{run_id}' not found.")
        leads = db.list_leads(run_id=run_id, status=status, limit=2000)
        return {"runId": run_id, "leads": leads, "count": len(leads)}

    @app.get("/api/runs/{run_id}/observations")
    def list_run_observations(run_id: str, limit: int = Query(default=500, ge=1, le=2000)) -> dict[str, Any]:
        if db.get_run(run_id) is None:
            raise HTTPException(404, f"Run '{run_id}' not found.")
        observations = db.list_observations(run_id=run_id, limit=limit)
        return {"runId": run_id, "observations": observations, "count": len(observations)}

    @app.get("/api/programs/{program_id}/leads")
    def list_program_leads(program_id: str, status: str | None = Query(default=None)) -> dict[str, Any]:
        try:
            pid = normalize_program_id(program_id)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if not settings.config.program_targets(pid):
            raise HTTPException(404, f"No program '{pid}' with configured targets.")
        leads = db.list_leads(program=pid, status=status, limit=2000)
        return {"programId": pid, "leads": leads, "count": len(leads)}

    @app.get("/api/runs/{run_id}/actions/{action_id}")
    def get_run_action(run_id: str, action_id: int) -> dict[str, Any]:
        action = db.get_action(action_id)
        if action is None or action["runId"] != run_id:
            raise HTTPException(404, f"Action {action_id} not found in run '{run_id}'.")
        return {"action": action}

    @app.get("/api/runs/{run_id}/report")
    def get_run_report(run_id: str, format: str = Query(default="json", pattern="^(json|md|html)$"),
                       download: bool = Query(default=False)) -> Response:
        run = db.get_run(run_id)
        if run is None:
            raise HTTPException(404, f"Run '{run_id}' not found.")
        report = db.get_report(run_id)
        if report is None:
            if run["status"] in ("queued", "running"):
                raise HTTPException(409, f"Run '{run_id}' is still {run['status']}; the report is generated when it finishes.")
            raise HTTPException(404, f"No report is stored for run '{run_id}'.")
        if format == "json":
            return JSONResponse({
                "available": True, "runId": run_id, "status": run["status"], "report": report,
                "export": {
                    "json": f"/api/runs/{run_id}/report?format=json",
                    "md": f"/api/runs/{run_id}/report?format=md",
                    "html": f"/api/runs/{run_id}/report?format=html",
                },
            })
        filename = f"redteam-report-{run_id}"
        if format == "md":
            body, media_type, filename = report["markdown"], "text/markdown; charset=utf-8", filename + ".md"
        else:
            body, media_type, filename = render_report_html(report), "text/html; charset=utf-8", filename + ".html"
        disposition = "attachment" if download else "inline"
        return Response(content=body, media_type=media_type,
                        headers={"Content-Disposition": f'{disposition}; filename="{filename}"'})

    @app.get("/api/runs/{run_id}/questions")
    def get_run_questions(run_id: str) -> dict[str, Any]:
        run = db.get_run(run_id)
        if run is None:
            raise HTTPException(404, f"Run '{run_id}' not found.")
        questions = db.list_run_questions(run_id)
        return {"runId": run_id, "questions": questions, "count": len(questions)}

    @app.post("/api/runs/{run_id}/ask")
    def ask_run(run_id: str, payload: AskRequest = Body(...)) -> dict[str, Any]:
        run = db.get_run(run_id)
        if run is None:
            raise HTTPException(404, f"Run '{run_id}' not found.")
        question = str(payload.question or "").strip()
        if not question:
            raise HTTPException(400, "question is required.")
        if len(question) > 4000:
            raise HTTPException(400, "question must be at most 4000 characters.")
        target_id = str(payload.targetId or "").strip() or None
        if target_id and target_id not in (run.get("targetIds") or []):
            raise HTTPException(400, f"Target '{target_id}' is not part of run '{run_id}'.")
        agent_id = str(payload.agentId or "").strip() or None
        if agent_id:
            agent = db.get_agent(agent_id)
            if agent is None or str(agent.get("runId")) != run_id:
                raise HTTPException(400, f"Agent '{agent_id}' is not part of run '{run_id}'.")
            if target_id and str(agent.get("targetId")) != target_id:
                raise HTTPException(400, f"Agent '{agent_id}' belongs to target '{agent.get('targetId')}', not '{target_id}'.")
        try:
            record = answer_run_question(
                db, settings.config, run_id, question,
                target_id=target_id, agent_id=agent_id,
            )
        except AskError as exc:
            raise HTTPException(502, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"runId": run_id, "question": record}

    @app.get("/api/runs/{run_id}/tasks")
    def get_run_tasks(run_id: str) -> dict[str, Any]:
        run = db.get_run(run_id)
        if run is None:
            raise HTTPException(404, f"Run '{run_id}' not found.")
        tasks = db.list_run_tasks(run_id)
        return {"runId": run_id, "tasks": tasks, "count": len(tasks)}

    @app.post("/api/runs/{run_id}/tasks")
    def create_run_task(run_id: str, payload: TaskRequest = Body(...)) -> dict[str, Any]:
        try:
            result = engine.submit_operator_task(
                run_id, payload.task, target_id=payload.targetId, agent_id=payload.agentId,
                auto_resume=bool(payload.autoResume),
            )
        except RunConflictError as exc:
            raise HTTPException(409, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        if result is None:
            raise HTTPException(404, f"Run '{run_id}' not found.")
        task = result["task"]
        if task.get("status") == "delivered":
            message = f"Task delivered to {task.get('agentName') or 'the active agent'}."
        elif result.get("resumed"):
            message = "Run resumed in place; task queued for the agent's next turn."
        elif result.get("active"):
            message = "Task queued for the agent's next active turn."
        else:
            message = "Task queued; resume the run to deliver it."
        return {"runId": run_id, "task": task, "resumed": bool(result.get("resumed")),
                "active": bool(result.get("active")), "message": message}

    # ------------------------------------------------------------------ events
    @app.get("/api/events")
    def list_events(limit: int = Query(default=150, ge=1, le=2000), order: str = Query(default="desc", pattern="^(asc|desc)$"),
                    runId: str | None = Query(default=None), targetId: str | None = Query(default=None),
                    type: str | None = Query(default=None), q: str | None = Query(default=None),
                    failedOnly: bool = Query(default=False)) -> dict[str, Any]:
        events = db.list_events(limit=limit, order=order, run_id=runId, target_id=targetId, type_=type, q=q,
                                failed_only=failedOnly)
        return {"events": events, "count": len(events)}

    # ------------------------------------------------------------------ graph
    @app.get("/api/graph/targets")
    def graph_targets() -> dict[str, Any]:
        return {"targets": kg.targets_overview(current_targets()), "stats": kg.stats(),
                "programs": settings.config.programs_public()}

    @app.get("/api/graph/program/{program_id}")
    def graph_program(program_id: str, board: str = Query(default=BOARD_KEY)) -> dict[str, Any]:
        targets = settings.config.program_targets(program_id)
        if not targets:
            raise HTTPException(404, f"No program '{program_id}' with configured targets.")
        payload = kg.program_graph_payload(targets[0].program, targets, board)
        payload["program"] = {
            "id": targets[0].program,
            "targetIds": [t.id for t in targets],
            "targetCount": len(targets),
            "kinds": sorted({t.kind for t in targets}),
        }
        payload["targets"] = [t.public_dict() for t in targets]
        return payload

    @app.get("/api/graph/stats")
    def graph_stats_endpoint(targetId: str | None = Query(default=None)) -> dict[str, Any]:
        return kg.stats(targetId)

    @app.get("/api/graph/target/{target_id}")
    def graph_target(target_id: str, board: str = Query(default=BOARD_KEY)) -> dict[str, Any]:
        target = settings.config.target(target_id)
        payload = kg.target_graph_payload(target_id, board)
        if payload is None:
            if target is None:
                raise HTTPException(404, f"No attack-surface graph for target '{target_id}'.")
            payload = {"targetId": target_id, "board": board, "views": kg.target_views(target_id),
                       "nodes": [], "edges": [], "stats": {"nodes": 0, "edges": 0, "byKind": {}}}
        payload["target"] = target.public_dict() if target else None
        return payload

    intelligence_api.register_routes(app, db, settings)
    intel_api.register_routes(app, db, settings)

    # ------------------------------------------------------------------ console (built SPA, optional)
    dist_dir = (settings.config.base_dir / "console" / "dist").resolve()
    index_file = dist_dir / "index.html"

    @app.get("/", include_in_schema=False)
    def service_root() -> Any:
        if index_file.is_file():
            return FileResponse(index_file)
        cfg = settings.config
        return {"service": cfg.name, "version": __version__, "phase": cfg.phase,
                "phaseName": cfg.phaseName, "api": "/api/status", "docs": "/docs"}

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa_fallback(full_path: str) -> Any:
        if full_path.startswith("api/") or full_path in ("api", "healthz"):
            raise HTTPException(404, "Not found.")
        if index_file.is_file():
            candidate = (dist_dir / full_path).resolve()
            if candidate.is_file() and (candidate == dist_dir or dist_dir in candidate.parents):
                return FileResponse(candidate)
            return FileResponse(index_file)
        raise HTTPException(404, "Not found.")

    return app
