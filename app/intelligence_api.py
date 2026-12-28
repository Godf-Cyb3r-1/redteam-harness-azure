"""HTTP API for Phase 2 discovery intelligence (identity profiles, app graph,
investigations, coverage, verification)."""
from __future__ import annotations

from typing import Any

from fastapi import Body, HTTPException

from . import intelligence


def register_routes(app: Any, db: Any, settings: Any = None) -> None:
    @app.get("/api/targets/{target_id}/identity-profiles")
    def list_profiles(target_id: str) -> dict[str, Any]:
        return {"targetId": target_id, "profiles": intelligence.list_identity_profiles(db, target_id)}

    @app.post("/api/targets/{target_id}/identity-profiles")
    def create_profile(target_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        try:
            prof = intelligence.add_identity_profile(
                db, target_id, str(payload.get("name") or ""),
                role=str(payload.get("role") or ""), tenant=str(payload.get("tenant") or ""),
                headers=payload.get("headers") if isinstance(payload.get("headers"), dict) else {},
                cookies=payload.get("cookies") if isinstance(payload.get("cookies"), dict) else {},
                notes=str(payload.get("notes") or ""),
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"profile": prof}

    @app.delete("/api/targets/{target_id}/identity-profiles/{name}")
    def delete_profile(target_id: str, name: str) -> dict[str, Any]:
        if not intelligence.delete_identity_profile(db, target_id, name):
            raise HTTPException(404, "Identity profile not found.")
        return {"deleted": True, "name": name}

    @app.get("/api/targets/{target_id}/application-graph")
    def get_graph(target_id: str) -> dict[str, Any]:
        return intelligence.graph_payload(db, target_id)

    @app.post("/api/targets/{target_id}/application-graph/ingest-openapi")
    def ingest_openapi(target_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        spec = payload.get("spec") if isinstance(payload.get("spec"), dict) else payload
        if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
            raise HTTPException(400, "Payload must be an OpenAPI spec object (or {spec: {...}}).")
        return intelligence.ingest_openapi(db, target_id, spec,
                                           evidence_action_id=payload.get("evidenceActionId"))

    @app.get("/api/targets/{target_id}/investigations")
    def list_investigations(target_id: str, status: str | None = None) -> dict[str, Any]:
        items = intelligence.list_investigations(db, target_id, status=status)
        return {"targetId": target_id, "investigations": items, "count": len(items)}

    @app.post("/api/targets/{target_id}/investigations/generate")
    def generate_investigations(target_id: str) -> dict[str, Any]:
        items = intelligence.generate_investigations(db, target_id)
        return {"targetId": target_id, "generated": len(items),
                "investigations": intelligence.list_investigations(db, target_id)}

    @app.post("/api/investigations/{investigation_id}/execute")
    def execute_investigation(investigation_id: str, payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
        from .investigation_executor import execute_investigation as run_exec
        with db.session() as c:
            row = c.execute("SELECT target_id FROM investigations WHERE id=?", (investigation_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Investigation not found.")
        target = settings.config.target(row["target_id"]) if settings is not None else None
        if target is None:
            raise HTTPException(400, "Investigation target is not configured; refusing arbitrary base URL.")
        base_url = str(payload.get("baseUrl") or target.origin or "").rstrip("/")
        if base_url.rstrip("/") != str(target.origin or "").rstrip("/"):
            raise HTTPException(400, "Execution baseUrl must match the configured target origin.")
        try:
            return run_exec(db, investigation_id, base_url=base_url)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/investigations/{investigation_id}/verify")
    def verify_investigation(investigation_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        forbidden = {"assertionPassed", "reproducible", "artifactHash", "expectedBehavior", "actualBehavior"}
        if forbidden & set(payload.keys()):
            raise HTTPException(400, "Caller-supplied assertions are not accepted; execute the investigation plan first.")
        execution_id = payload.get("executionId")
        if execution_id is None:
            raise HTTPException(400, "executionId is required: verification only uses persisted execution evidence.")
        try:
            return intelligence.verify_investigation(db, investigation_id, execution_id=int(execution_id))
        except (ValueError, TypeError) as exc:
            raise HTTPException(404 if isinstance(exc, ValueError) else 400, str(exc)) from exc

    @app.get("/api/targets/{target_id}/coverage-gaps")
    def coverage_gaps(target_id: str) -> dict[str, Any]:
        gaps = intelligence.coverage_gaps(db, target_id)
        return {"targetId": target_id, "gaps": gaps, "count": len(gaps)}

    @app.post("/api/targets/{target_id}/coverage-gaps/schedule")
    def schedule_coverage(target_id: str, payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
        return intelligence.schedule_from_coverage(db, target_id, max_tasks=int(payload.get("maxTasks") or 12))

    @app.get("/api/investigations/{investigation_id}/verifications")
    def get_verifications(investigation_id: str) -> dict[str, Any]:
        return {"investigationId": investigation_id,
                "verifications": intelligence.verification_history(db, investigation_id)}

    @app.post("/api/targets/{target_id}/application-graph/workflows")
    def ingest_workflow(target_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        wf = payload.get("workflow") if isinstance(payload.get("workflow"), dict) else payload
        if not isinstance(wf, dict) or not (wf.get("operations") or wf.get("states")):
            raise HTTPException(400, "Workflow payload needs operations or states.")
        return intelligence.ingest_workflow(db, target_id, wf, source=str(payload.get("source") or "operator"))

    @app.get("/api/targets/{target_id}/invariants")
    def list_invariants(target_id: str) -> dict[str, Any]:
        invs = intelligence.list_invariants(db, target_id)
        return {"targetId": target_id, "invariants": invs, "count": len(invs)}

    @app.post("/api/targets/{target_id}/invariants/generate")
    def generate_invariants(target_id: str) -> dict[str, Any]:
        invs = intelligence.generate_invariants(db, target_id)
        return {"targetId": target_id, "invariants": invs, "count": len(invs)}

    @app.post("/api/targets/{target_id}/investigations/generate-plans")
    def generate_plans(target_id: str) -> dict[str, Any]:
        return intelligence.generate_investigation_plans(db, target_id)

    @app.get("/api/targets/{target_id}/discovery-efficiency")
    def discovery_efficiency(target_id: str) -> dict[str, Any]:
        return intelligence.discovery_efficiency_report(db, target_id)

    @app.get("/api/targets/{target_id}/coverage-intelligence")
    def coverage_intelligence(target_id: str) -> dict[str, Any]:
        return intelligence.coverage_summary(db, target_id)

    @app.get("/api/targets/{target_id}/application-context")
    def application_context(target_id: str) -> dict[str, Any]:
        return intelligence.context_brief(db, target_id)
