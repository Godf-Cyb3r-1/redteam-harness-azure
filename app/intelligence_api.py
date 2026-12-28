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

    @app.post("/api/targets/{target_id}/interactions")
    def record_interaction(target_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        from . import discovery
        if not payload.get("method") or not payload.get("path"):
            raise HTTPException(400, "method and path are required")
        return discovery.record_interaction(db, target_id, method=str(payload["method"]), path=str(payload["path"]),
                                            status=payload.get("status"), identity=str(payload.get("identity") or ""),
                                            request_body=payload.get("requestBody"),
                                            response_excerpt=str(payload.get("responseExcerpt") or ""),
                                            evidence_action_id=payload.get("evidenceActionId"),
                                            source=str(payload.get("source") or "observation"))

    @app.get("/api/targets/{target_id}/interactions")
    def list_interactions(target_id: str) -> dict[str, Any]:
        from . import discovery
        items = discovery.list_interactions(db, target_id)
        return {"targetId": target_id, "interactions": items, "count": len(items)}

    @app.post("/api/targets/{target_id}/workflows/mine")
    def mine_workflows(target_id: str) -> dict[str, Any]:
        from . import discovery
        return discovery.mine_workflows(db, target_id)

    @app.post("/api/targets/{target_id}/context-tasks/identify")
    def identify_context(target_id: str) -> dict[str, Any]:
        from . import discovery
        tasks = discovery.identify_context_gaps(db, target_id)
        return {"targetId": target_id, "tasks": tasks, "count": len(tasks)}

    @app.post("/api/targets/{target_id}/context-tasks/execute")
    def execute_context(target_id: str, payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
        from . import discovery
        return discovery.execute_context_tasks(db, target_id, max_tasks=int(payload.get("maxTasks") or 8))

    @app.post("/api/targets/{target_id}/behavior/correlate")
    def correlate_behavior(target_id: str) -> dict[str, Any]:
        from . import discovery
        return discovery.correlate_behavior(db, target_id)

    @app.post("/api/targets/{target_id}/execution-queue/process")
    def process_queue(target_id: str, payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
        from . import discovery
        target = settings.config.target(target_id) if settings is not None else None
        if target is None:
            raise HTTPException(400, "Target is not configured; refusing arbitrary base URL.")
        base_url = str(payload.get("baseUrl") or target.origin or "").rstrip("/")
        if base_url.rstrip("/") != str(target.origin or "").rstrip("/"):
            raise HTTPException(400, "baseUrl must match configured target origin.")
        return discovery.process_execution_queue(db, base_url, target_id=target_id,
                                                 max_tasks=int(payload.get("maxTasks") or 3))

    @app.post("/api/investigations/{investigation_id}/queue")
    def queue_investigation(investigation_id: str, payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
        from . import discovery
        with db.session() as c:
            row = c.execute("SELECT target_id FROM investigations WHERE id=?", (investigation_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Investigation not found.")
        try:
            return discovery.enqueue_execution(db, row["target_id"], investigation_id,
                                               requested_by=str(payload.get("requestedBy") or "operator"))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/api/targets/{target_id}/browser-steps")
    def record_browser_step(target_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        from . import relationships
        req = ("sequenceId", "method", "path")
        if any(not payload.get(k) for k in req):
            raise HTTPException(400, "sequenceId, method and path are required")
        return relationships.record_browser_step(
            db, target_id, sequence_id=str(payload["sequenceId"]), step_index=int(payload.get("stepIndex") or 0),
            ui_action=str(payload.get("uiAction") or ""), ui_state=str(payload.get("uiState") or ""),
            route_url=str(payload.get("routeUrl") or ""), method=str(payload["method"]), path=str(payload["path"]),
            status=payload.get("status"), identity=str(payload.get("identity") or ""),
            response_excerpt=str(payload.get("responseExcerpt") or ""),
            evidence_action_id=payload.get("evidenceActionId"))

    @app.post("/api/targets/{target_id}/workflows/mine-browser")
    def mine_browser_workflows(target_id: str) -> dict[str, Any]:
        from . import relationships
        return relationships.mine_browser_workflows(db, target_id)

    @app.post("/api/targets/{target_id}/relationships/discover")
    def discover_relationships(target_id: str) -> dict[str, Any]:
        from . import relationships
        return relationships.discover_relationships(db, target_id)

    @app.get("/api/targets/{target_id}/authorization-model")
    def authorization_model(target_id: str) -> dict[str, Any]:
        from . import relationships
        return relationships.build_authorization_model(db, target_id)

    @app.post("/api/targets/{target_id}/differentials/discover")
    def discover_differentials(target_id: str) -> dict[str, Any]:
        from . import relationships
        return relationships.advanced_differentials(db, target_id)

    @app.post("/api/targets/{target_id}/source-runtime/correlate")
    def correlate_source_runtime(target_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        from . import relationships
        facts = payload.get("facts") if isinstance(payload.get("facts"), list) else []
        if not facts:
            raise HTTPException(400, "facts array is required")
        return relationships.correlate_source_runtime(db, target_id, facts)

    @app.get("/api/targets/{target_id}/context-gap-analysis")
    def context_gap_analysis(target_id: str) -> dict[str, Any]:
        from . import relationships
        return relationships.context_gap_analysis(db, target_id)

    @app.get("/api/targets/{target_id}/context-report")
    def context_report(target_id: str) -> dict[str, Any]:
        from . import discovery
        return discovery.context_report(db, target_id)

    @app.post("/api/invariants/{invariant_id}/validate")
    def validate_invariant(invariant_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        from . import discovery
        try:
            return discovery.validate_invariant(
                db, invariant_id, passed=bool(payload.get("passed")),
                evidence=payload.get("evidence") if isinstance(payload.get("evidence"), dict) else {},
                artifact_hash=str(payload.get("artifactHash") or ""))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/api/targets/{target_id}/discovery-efficiency")
    def discovery_efficiency(target_id: str) -> dict[str, Any]:
        return intelligence.discovery_efficiency_report(db, target_id)

    @app.get("/api/targets/{target_id}/coverage-intelligence")
    def coverage_intelligence(target_id: str) -> dict[str, Any]:
        return intelligence.coverage_summary(db, target_id)

    @app.get("/api/targets/{target_id}/application-context")
    def application_context(target_id: str) -> dict[str, Any]:
        return intelligence.context_brief(db, target_id)
