"""HTTP API for external intelligence providers (HexBrain adapter)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import Body, HTTPException

from . import intelligence


def _provider_from_settings(db: Any, settings: Any, *, transport: str | None = None) -> Any:
    if settings is None:
        raise HTTPException(400, "Settings are unavailable; provider configuration is required.")
    cfg = settings.config.intelProviders.hexbrain
    if not cfg.enabled:
        raise HTTPException(400, "HexBrain provider is disabled in configuration (intelProviders.hexbrain.enabled=false).")
    from .intel_providers.hexbrain import create_hexbrain_provider
    intelligence.ensure_schema(db)
    try:
        return create_hexbrain_provider(cfg, base_dir=settings.config.base_dir, db=db, transport=transport)
    except Exception as exc:
        raise HTTPException(400, f"Provider configuration is invalid: {type(exc).__name__}: {str(exc)[:200]}") from exc


def register_routes(app: Any, db: Any, settings: Any = None) -> None:
    @app.get("/api/targets/{target_id}/intel/health")
    def intel_health(target_id: str, check: int = 0) -> dict[str, Any]:
        cfg = settings.config.intelProviders.hexbrain if settings is not None else None
        base = {
            "targetId": target_id,
            "provider": "hexbrain",
            "configured": bool(cfg and cfg.enabled),
            "publicConfig": settings.config.intel_providers_public()["hexbrain"] if settings is not None else {},
            "sync": _safe_sync_status(db),
            "counts": _safe_counts(db),
        }
        if cfg is None or not check:
            return base
        from .intel_providers.hexbrain import create_hexbrain_provider
        intelligence.ensure_schema(db)
        try:
            provider = create_hexbrain_provider(cfg, base_dir=settings.config.base_dir, db=db) if cfg.enabled else None
            if provider is None:
                return {**base, "health": {"ok": False, "status": "disabled", "provider": "hexbrain"}}
            return {**base, "health": provider.health_check()}
        except Exception as exc:
            return {**base, "health": {"ok": False, "status": "error", "error": type(exc).__name__}}

    @app.get("/api/targets/{target_id}/intel/status")
    def intel_status(target_id: str) -> dict[str, Any]:
        return {"targetId": target_id, "provider": "hexbrain", "sync": _safe_sync_status(db),
                "counts": _safe_counts(db),
                "negativeLearning": _safe_feedback(db)}

    @app.get("/api/targets/{target_id}/intel/records")
    def intel_records(target_id: str, type: str = "", status: str = "", q: str = "",
                      limit: int = 100, offset: int = 0) -> dict[str, Any]:
        from .intel_providers import sync
        items = sync.list_records(db, provider="hexbrain", record_type=type, source_status=status,
                                  q=q, limit=min(max(int(limit), 1), 500), offset=max(0, int(offset)))
        return {"targetId": target_id, "records": items, "count": len(items),
                "untrusted": True, "referenceOnly": True}

    @app.post("/api/targets/{target_id}/intel/sync")
    def intel_sync(target_id: str, payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
        provider = _provider_from_settings(db, settings, transport=payload.get("transport"))
        from .intel_providers import sync
        queries = payload.get("queries") if isinstance(payload.get("queries"), dict) else None
        try:
            return sync.sync_hexbrain(db, provider, target_id=target_id, queries=queries,
                                      max_requests=int(payload.get("maxRequests") or provider.config.max_requests_per_sync),
                                      page_size=min(max(int(payload.get("pageSize") or 25), 1), 25),
                                      max_pages_per_sync=min(max(int(payload.get("maxPages") or 5), 1), 50))
        except Exception as exc:
            raise HTTPException(400, f"Sync failed safely: {type(exc).__name__}: {str(exc)[:240]}") from exc

    @app.post("/api/targets/{target_id}/intel/local-import")
    def intel_local_import(target_id: str, payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        from .intel_providers import sync
        from .intel_providers.schemas import IntelRecord
        dataset = payload.get("dataset")
        records = payload.get("records")
        path = payload.get("path")
        try:
            if isinstance(records, list):
                recs = [IntelRecord.from_dict({**r, "provider": r.get("provider") or "hexbrain"})
                        for r in records if isinstance(r, dict)]
                saved = sync.save_records(db, recs)
                if target_id and recs:
                    saved["graph"] = sync.project_records_to_graph(db, target_id, provider="hexbrain")
                return {"targetId": target_id, "recordsNormalized": len(recs), **saved}
            if dataset is not None:
                return sync.sync_local_dataset(db, payload=dataset, target_id=target_id,
                                               max_records=min(int(payload.get("maxRecords") or 2000), 5000))
            if path:
                if settings is None:
                    raise HTTPException(400, "Local path import requires configured dataDir.")
                root = settings.config.data_path().resolve()
                p = Path(str(path)).expanduser().resolve()
                if not p.is_relative_to(root):
                    raise HTTPException(400, "Local dataset path must be inside the configured dataDir.")
                return sync.sync_local_dataset(db, path=str(p), target_id=target_id,
                                               max_records=min(int(payload.get("maxRecords") or 2000), 5000))
        except HTTPException:
            raise
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        except Exception as exc:
            raise HTTPException(400, f"Local import failed safely: {type(exc).__name__}") from exc
        raise HTTPException(400, "dataset, records, or dataDir-contained path is required")

    @app.post("/api/targets/{target_id}/intel/discover")
    def intel_discover(target_id: str, payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
        from .intel_providers import integration
        provider = _provider_from_settings(db, settings, transport=payload.get("transport"))
        try:
            return integration.refresh_intel_for_target(
                db, target_id, provider,
                max_features=min(max(int(payload.get("maxFeatures") or 3), 1), 10),
                max_topics=min(max(int(payload.get("maxTopics") or 2), 1), 6),
                max_technologies=min(max(int(payload.get("maxTechnologies") or 3), 1), 10),
                include_reports=bool(payload.get("includeReports", True)))
        except Exception as exc:
            raise HTTPException(400, f"Targeted intelligence refresh failed safely: {type(exc).__name__}: {str(exc)[:200]}") from exc

    @app.post("/api/targets/{target_id}/intel/hypotheses")
    def intel_hypotheses(target_id: str, payload: dict[str, Any] = Body(default={})) -> dict[str, Any]:
        from .intel_providers import integration
        return integration.generate_intel_hypotheses_report(
            db, target_id, provider="hexbrain", program=str(payload.get("program") or ""),
            include_context_only=bool(payload.get("includeContextOnly", True)),
            max_hypotheses=min(max(int(payload.get("maxHypotheses") or 12), 1), 30))

    @app.post("/api/targets/{target_id}/intel/retrieve")
    def intel_retrieve(target_id: str) -> dict[str, Any]:
        from .intel_providers import integration
        res = integration.retrieve_relevant_intel(db, target_id, provider="hexbrain")
        # compact response: record metadata without huge excerpts
        out = {"provider": res["provider"], "recordsScanned": res["recordsScanned"], "features": []}
        for e in res["features"]:
            out["features"].append({
                "feature": {k: e["feature"].get(k) for k in ("featureKey", "label", "method", "path", "component")},
                "patterns": [{"recordId": p["record"]["id"], "title": p["record"]["title"],
                              "score": p["score"], "testPattern": p["testPattern"],
                              "vulnerabilityClass": p["vulnerabilityClass"],
                              "sourceUrl": p["record"]["source_url"]} for p in e["patterns"]],
                "techniques": [{"recordId": t["id"], "title": t["title"]} for t in e["techniques"]],
                "negativeMatches": [{"recordId": n["id"], "title": n["title"], "status": n["source_status"]} for n in e["negativeMatches"]],
            })
        out["technologies"] = [{"technology": e["technology"]["name"], "version": e["technology"].get("version"),
                                "cves": [{"recordId": c["id"], "title": c["title"]} for c in e["cves"]]}
                               for e in res["technologies"]]
        out["protections"] = [{"protection": e["protection"]["protection"],
                               "bypasses": [{"recordId": b["id"], "title": b["title"]} for b in e["bypasses"]]}
                              for e in res["protections"]]
        return {"targetId": target_id, **out}

    @app.post("/api/targets/{target_id}/intel/graph-link")
    def intel_graph_link(target_id: str) -> dict[str, Any]:
        from .intel_providers import integration
        return integration.link_intel_to_target_graph(db, target_id, provider="hexbrain")

    @app.get("/api/targets/{target_id}/intel/negative-prior")
    def intel_negative_prior(target_id: str, feature: str = "", vulnerabilityClass: str = "",
                             program: str = "", patternKey: str = "") -> dict[str, Any]:
        from .intel_providers import sync
        return {"targetId": target_id, **sync.negative_prior(
            db, "hexbrain", feature=feature, vulnerability_class=vulnerabilityClass,
            program=program, pattern_key=patternKey)}


def _safe_sync_status(db: Any) -> dict[str, Any]:
    try:
        from .intel_providers import sync
        return sync.get_sync_status(db, "hexbrain")
    except Exception:
        return {"provider": "hexbrain", "streams": [], "count": 0}


def _safe_counts(db: Any) -> dict[str, Any]:
    try:
        from .intel_providers import sync
        return sync.record_counts(db, "hexbrain")
    except Exception:
        return {"total": 0, "byType": {}, "lastVerifiedAt": ""}


def _safe_feedback(db: Any) -> dict[str, Any]:
    try:
        from .intel_providers import sync
        return sync.intel_feedback_summary(db, provider="hexbrain")
    except Exception:
        return {"attempts": 0, "outcomes": {}, "failures": 0, "failureRate": 0.0, "confirmed": 0}
