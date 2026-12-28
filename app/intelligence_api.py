"""HTTP API for Phase 2 discovery intelligence (identity profiles, app graph,
investigations, coverage, verification)."""
from __future__ import annotations

from typing import Any

from fastapi import Body, HTTPException

from . import intelligence


def register_routes(app: Any, db: Any) -> None:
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

    @app.post("/api/investigations/{investigation_id}/verify")
    def verify_investigation(investigation_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        try:
            result = intelligence.verify_investigation(
                db, investigation_id,
                expected_behavior=str(payload.get("expectedBehavior") or payload.get("expected") or ""),
                actual_behavior=str(payload.get("actualBehavior") or payload.get("actual") or ""),
                assertion_passed=payload.get("assertionPassed") if isinstance(payload.get("assertionPassed"), bool) else None,
                reproducible=bool(payload.get("reproducible")),
                artifact_hash=str(payload.get("artifactHash") or ""),
                evidence=payload.get("evidence") if isinstance(payload.get("evidence"), dict) else {},
                notes=str(payload.get("notes") or ""),
            )
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from exc
        return result

    @app.get("/api/investigations/{investigation_id}/verifications")
    def get_verifications(investigation_id: str) -> dict[str, Any]:
        return {"investigationId": investigation_id,
                "verifications": intelligence.verification_history(db, investigation_id)}

    @app.get("/api/targets/{target_id}/coverage-intelligence")
    def coverage_intelligence(target_id: str) -> dict[str, Any]:
        return intelligence.coverage_summary(db, target_id)

    @app.get("/api/targets/{target_id}/application-context")
    def application_context(target_id: str) -> dict[str, Any]:
        return intelligence.context_brief(db, target_id)
