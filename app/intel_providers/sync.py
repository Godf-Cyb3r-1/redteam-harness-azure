"""Persistence, incremental synchronization, graph projection and negative-outcome learning
for normalized external intelligence."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import normalizer
from .base import BaseIntelProvider, ProviderBudgetExceeded, ProviderError, ProviderValidationError
from .schemas import (
    IntelRecord, NEGATIVE_STATUSES, content_hash, normalize_status, slugify, utc_now,
)


def _class_family(text: str) -> str:
    s = str(text or "").lower()
    if any(k in s for k in ("idor", "insecure direct object", "broken object", "bola", "access control",
                            "authorization", "authorisation", "privilege", "tenant", "ownership", "broken access")):
        return "object_authorization"
    if any(k in s for k in ("business logic", "race condition", "workflow")):
        return "workflow_logic"
    return "manual"


def _db():
    # imported lazily so provider modules stay standalone until persistence is used
    from .. import intelligence
    from ..db import Database
    return intelligence, Database


def _ensure(db: Any) -> None:
    intelligence, _ = _db()
    intelligence.ensure_schema(db)


# --------------------------------------------------------------------------- persistence
def save_records(db: Any, records: list[IntelRecord]) -> dict[str, Any]:
    _ensure(db)
    inserted = updated = unchanged = invalid = 0
    record_ids: list[str] = []
    by_type: dict[str, int] = {}
    errors: list[dict[str, Any]] = []
    for rec in records:
        errs = rec.validate() if isinstance(rec, IntelRecord) else ["not an IntelRecord"]
        if errs:
            invalid += 1
            errors.append({"source_id": getattr(rec, "source_id", ""), "errors": errs[:3]})
            continue
        record_ids.append(rec.id)
        by_type[rec.record_type] = by_type.get(rec.record_type, 0) + 1
        with db.session() as c:
            row = c.execute("SELECT content_hash FROM intel_records WHERE id=?", (rec.id,)).fetchone()
            if row is None:
                c.execute(
                    """INSERT INTO intel_records(id,provider,record_type,source_id,source_url,title,published_at,
                       ingested_at,last_verified_at,license,usage_json,confidence,evidence_type,source_status,
                       content_hash,untrusted,data_json,normalized_text)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (rec.id, rec.provider, rec.record_type, rec.source_id, rec.source_url, rec.title,
                     rec.published_at, rec.ingested_at, rec.last_verified_at, rec.license,
                     json.dumps(rec.usage, ensure_ascii=False, default=str)[:4000], float(rec.confidence),
                     rec.evidence_type, rec.source_status, rec.content_hash, 1,
                     json.dumps(rec.data, ensure_ascii=False, default=str)[:200000],
                     rec.normalized_text[:20000]))
                inserted += 1
            elif str(row["content_hash"]) != rec.content_hash:
                c.execute(
                    """UPDATE intel_records SET source_url=?, title=?, published_at=?, last_verified_at=?,
                       license=?, usage_json=?, confidence=?, evidence_type=?, source_status=?, content_hash=?,
                       untrusted=1, data_json=?, normalized_text=? WHERE id=?""",
                    (rec.source_url, rec.title, rec.published_at, rec.last_verified_at, rec.license,
                     json.dumps(rec.usage, ensure_ascii=False, default=str)[:4000], float(rec.confidence),
                     rec.evidence_type, rec.source_status, rec.content_hash,
                     json.dumps(rec.data, ensure_ascii=False, default=str)[:200000],
                     rec.normalized_text[:20000], rec.id))
                updated += 1
            else:
                c.execute("UPDATE intel_records SET last_verified_at=?, ingested_at=COALESCE(NULLIF(ingested_at,''),?) WHERE id=?",
                          (rec.last_verified_at, rec.ingested_at, rec.id))
                unchanged += 1
    return {"inserted": inserted, "updated": updated, "unchanged": unchanged, "invalid": invalid,
            "totalProcessed": len(records), "recordIds": record_ids, "recordsByType": by_type,
            "errors": errors[:20]}


def _record_row(row: Any) -> dict[str, Any]:
    try:
        usage = json.loads(row["usage_json"] or "{}")
    except Exception:
        usage = {}
    try:
        data = json.loads(row["data_json"] or "{}")
    except Exception:
        data = {}
    return {
        "id": row["id"], "record_type": row["record_type"], "provider": row["provider"],
        "source_id": row["source_id"], "source_url": row["source_url"], "title": row["title"],
        "published_at": row["published_at"], "ingested_at": row["ingested_at"],
        "last_verified_at": row["last_verified_at"], "license": row["license"], "usage": usage,
        "confidence": float(row["confidence"]), "evidence_type": row["evidence_type"],
        "source_status": row["source_status"], "content_hash": row["content_hash"],
        "untrusted": bool(row["untrusted"]), "data": data, "normalized_text": row["normalized_text"],
    }


def list_records(db: Any, *, provider: str = "", record_type: str = "", source_status: str = "",
                 q: str = "", limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
    _ensure(db)
    where: list[str] = []
    args: list[Any] = []
    if provider:
        where.append("provider=?"); args.append(provider)
    if record_type:
        where.append("record_type=?"); args.append(record_type)
    if source_status:
        where.append("source_status=?"); args.append(source_status)
    if q:
        where.append("(title LIKE ? OR normalized_text LIKE ? OR source_id LIKE ?)")
        like = f"%{q[:100]}%"; args.extend([like, like, like])
    sql = "SELECT * FROM intel_records" + (" WHERE " + " AND ".join(where) if where else "")
    sql += " ORDER BY confidence DESC, id LIMIT ? OFFSET ?"
    args.extend([max(1, min(int(limit), 1000)), max(0, int(offset))])
    with db.session() as c:
        rows = c.execute(sql, args).fetchall()
    return [_record_row(r) for r in rows]


def get_records_by_ids(db: Any, record_ids: list[str]) -> list[dict[str, Any]]:
    _ensure(db)
    ids = [str(i) for i in record_ids if i][:500]
    if not ids:
        return []
    placeholders = ",".join("?" for _ in ids)
    with db.session() as c:
        rows = c.execute(f"SELECT * FROM intel_records WHERE id IN ({placeholders})", ids).fetchall()
    by_id = {r["id"]: _record_row(r) for r in rows}
    return [by_id[i] for i in ids if i in by_id]


def record_counts(db: Any, provider: str = "") -> dict[str, Any]:
    _ensure(db)
    with db.session() as c:
        if provider:
            rows = c.execute("SELECT record_type, COUNT(*) n FROM intel_records WHERE provider=? GROUP BY record_type", (provider,)).fetchall()
            total = c.execute("SELECT COUNT(*) n FROM intel_records WHERE provider=?", (provider,)).fetchone()["n"]
            last = c.execute("SELECT MAX(last_verified_at) t FROM intel_records WHERE provider=?", (provider,)).fetchone()["t"]
        else:
            rows = c.execute("SELECT record_type, COUNT(*) n FROM intel_records GROUP BY record_type").fetchall()
            total = c.execute("SELECT COUNT(*) n FROM intel_records").fetchone()["n"]
            last = c.execute("SELECT MAX(last_verified_at) t FROM intel_records").fetchone()["t"]
    return {"total": int(total), "byType": {r["record_type"]: int(r["n"]) for r in rows},
            "lastVerifiedAt": last or ""}


# --------------------------------------------------------------------------- graph projection
def project_records_to_graph(db: Any, target_id: str, *, provider: str = "hexbrain",
                             records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Project normalized records and intelligence relationships into the target graph."""
    intelligence, _ = _db()
    intelligence.ensure_schema(db)
    if records is None:
        records = list_records(db, provider=provider, limit=5000)
    if not records:
        return {"nodes": 0, "edges": 0, "records": 0}
    nodes_created = 0
    edges_created = 0
    graph = intelligence.graph_payload(db, target_id)
    existing_nodes = {n["key"] for n in graph["nodes"]}
    existing_edges = {(e["from"], e["to"], e["relation"]) for e in graph["edges"]}

    def node(key: str, kind: str, name: str, props: dict[str, Any]) -> str:
        nonlocal nodes_created
        if key not in existing_nodes:
            nodes_created += 1
            existing_nodes.add(key)
        intelligence.upsert_node(db, target_id, key, kind, name, props,
                                 source=f"intel:{provider}", confidence="observed")
        return key

    def edge(src: str, dst: str, relation: str, props: dict[str, Any] | None = None) -> None:
        nonlocal edges_created
        key = (src, dst, relation)
        if key not in existing_edges:
            edges_created += 1
            existing_edges.add(key)
        intelligence.upsert_edge(db, target_id, src, dst, relation, properties=props or {},
                                 source=f"intel:{provider}", confidence="observed")

    record_nodes: dict[str, str] = {}
    report_nodes: dict[str, str] = {}
    class_nodes: dict[str, str] = {}
    tech_nodes: dict[str, str] = {}
    protection_nodes: dict[str, str] = {}
    workflow_nodes: dict[str, str] = {}

    def rnode(rec: dict[str, Any]) -> str:
        if rec["id"] in record_nodes:
            return record_nodes[rec["id"]]
        props = {
            "recordId": rec["id"], "provider": rec["provider"], "recordType": rec["record_type"],
            "sourceId": rec["source_id"], "sourceUrl": rec["source_url"], "title": rec["title"],
            "confidence": rec["confidence"], "evidenceType": rec["evidence_type"],
            "sourceStatus": rec["source_status"], "license": rec["license"],
            "publishedAt": rec["published_at"], "ingestedAt": rec["ingested_at"],
            "lastVerifiedAt": rec["last_verified_at"], "untrusted": True,
            "usage": rec.get("usage") or {},
        }
        key = node(intelligence._node_kind_key(rec["record_type"], rec["id"]),
                   rec["record_type"], rec["title"] or rec["source_id"], props)
        record_nodes[rec["id"]] = key
        data = rec.get("data") or {}
        if rec["record_type"] in ("disclosed_report", "negative_report") and data.get("report_id") is not None:
            report_nodes[str(data["report_id"])] = key
        return key

    def class_node(class_name: str, source_record: dict[str, Any] | None = None) -> str | None:
        name = str(class_name or "").strip()
        if not name:
            return None
        key_name = slugify(name)
        if key_name in class_nodes:
            return class_nodes[key_name]
        # prefer an actual vulnerability_class record node if available
        for rec in records:
            if rec["record_type"] == "vulnerability_class":
                d = rec.get("data") or {}
                aliases = {slugify(d.get("name")), slugify(d.get("class_id"))}
                if key_name in aliases:
                    kn = rnode(rec)
                    class_nodes[key_name] = kn
                    return kn
        kn = node(intelligence._node_kind_key("vulnerability_class", f"ref:{provider}:{key_name}"),
                  "vulnerability_class", name,
                  {"name": name, "provider": provider, "referenceOnly": True, "untrusted": True,
                   "confidence": 0.5, "evidenceType": "derived_aggregate"})
        class_nodes[key_name] = kn
        return kn

    def report_node_by_id(rid: Any) -> str:
        rid_s = str(rid)
        if rid_s in report_nodes:
            return report_nodes[rid_s]
        kn = node(intelligence._node_kind_key("disclosed_report", f"ref:{provider}:{rid_s}"),
                  "disclosed_report", f"Historical report #{rid_s}",
                  {"provider": provider, "sourceId": f"report:{rid_s}", "referenceOnly": True,
                   "untrusted": True, "sourceUrl": f"https://hackerone.com/reports/{rid_s}",
                   "confidence": 0.45, "evidenceType": "public_disclosure"})
        report_nodes[rid_s] = kn
        return kn

    # first pass: record nodes + class map
    for rec in records:
        rnode(rec)
    for rec in records:
        if rec["record_type"] == "vulnerability_class":
            d = rec.get("data") or {}
            for key in {slugify(d.get("name")), slugify(d.get("class_id"))}:
                if key:
                    class_nodes.setdefault(key, record_nodes[rec["id"]])

    # index negative reports and reports for cross-links
    negative_ids = [r for r in records if r["record_type"] == "negative_report"]
    for rec in negative_ids:
        d = rec.get("data") or {}
        rk = record_nodes[rec["id"]]
        cls = d.get("vulnerability_class") or d.get("weakness") or ""
        cn = class_node(cls, rec)
        if cn:
            edge(rk, cn, "classified_as", {"recordId": rec["id"]})
            edge(cn, rk, "cautioned_by_negative_report", {"recordId": rec["id"], "status": rec["source_status"]})
        for tag in d.get("caution_tags") or []:
            ck = node(intelligence._node_kind_key("caution_condition", f"{provider}:{tag}"),
                      "caution_condition", str(tag),
                      {"condition": str(tag), "provider": provider, "untrusted": True})
            edge(rk, ck, "invalidates_or_cautions", {"condition": str(tag)})
        method = node(intelligence._node_kind_key("verification_method", f"{provider}:confirm_new_condition"),
                      "verification_method", "confirm new condition before retest",
                      {"method": "confirm_new_condition_before_retest", "provider": provider,
                       "referenceOnly": True, "untrusted": True})
        edge(rk, method, "has_verification_method")

    for rec in records:
        rk = record_nodes[rec["id"]]
        data = rec.get("data") or {}
        rt = rec["record_type"]
        if rt == "disclosed_report":
            cls = data.get("vulnerability_class") or data.get("weakness") or ""
            cn = class_node(cls, rec)
            if cn:
                edge(rk, cn, "classified_as", {"recordId": rec["id"]})
            method_name = "reproduce_in_scope_http_sequence" if (data.get("requests_seen") or data.get("writeup_excerpt")) else "review_public_report"
            mk = node(intelligence._node_kind_key("verification_method", f"{provider}:{method_name}"),
                      "verification_method", method_name,
                      {"method": method_name, "provider": provider, "referenceOnly": True, "untrusted": True})
            edge(rk, mk, "has_verification_method", {"recordId": rec["id"]})
            if data.get("prompt_injection_suspected"):
                edge(rk, node(intelligence._node_kind_key("caution_condition", f"{provider}:prompt_injection_untrusted"),
                              "caution_condition", "untrusted_content_warning",
                              {"condition": "untrusted_content_warning", "provider": provider}),
                     "invalidates_or_cautions")
        elif rt == "testing_technique":
            cls = data.get("vulnerability_class") or data.get("topic") or ""
            cn = class_node(cls, rec)
            if cn:
                edge(cn, rk, "has_testing_technique", {"recordId": rec["id"]})
            if data.get("example_report_id") is not None:
                rn = report_node_by_id(data["example_report_id"])
                edge(rk, rn, "derived_from_report", {"recordId": rec["id"]})
        elif rt == "feature_pattern":
            cls = data.get("vulnerability_class") or ""
            cn = class_node(cls, rec)
            if cn:
                edge(rk, cn, "associated_class", {"recordId": rec["id"]})
            for ex in data.get("examples") or []:
                if isinstance(ex, dict) and ex.get("report_id") is not None:
                    rn = report_node_by_id(ex["report_id"])
                    edge(rk, rn, "has_historical_vulnerability",
                         {"recordId": rec["id"], "exampleUrl": ex.get("url") or ""})
            # negative reports matching the same class are linked as cautionary evidence
            for nr in negative_ids:
                nd = nr.get("data") or {}
                if cls and cls.lower() in f"{nd.get('vulnerability_class','')} {nd.get('weakness','')}".lower():
                    edge(rk, record_nodes[nr["id"]], "cautioned_by_negative_report",
                         {"status": nr["source_status"]})
            # workflow pattern -> business logic test
            if data.get("workflow_pattern") or re.search(r"business logic|race condition|logic", f"{data.get('feature','')} {cls}", re.I):
                wk = node(intelligence._node_kind_key("workflow_pattern", f"{provider}:{slugify(data.get('feature',''))}"),
                          "workflow_pattern", str(data.get("feature") or "workflow"),
                          {"feature": str(data.get("feature") or ""), "provider": provider, "untrusted": True})
                workflow_nodes[wk] = str(data.get("feature") or "workflow")
                edge(rk, wk, "models_workflow")
                target = cn or rk
                edge(wk, target, "business_logic_test", {"vulnerabilityClass": cls, "recordId": rec["id"]})
        elif rt == "bypass_technique":
            got = [str(x) for x in (data.get("got_past") or []) if str(x).strip()]
            if data.get("protection") and data["protection"] not in ("any", "none"):
                got.append(str(data["protection"]))
            for prot in sorted(set(got))[:6]:
                pk = protection_nodes.get(slugify(prot))
                if pk is None:
                    pk = node(intelligence._node_kind_key("protection", f"ref:{provider}:{slugify(prot)}"),
                              "protection", prot, {"name": prot, "provider": provider, "untrusted": True})
                    protection_nodes[slugify(prot)] = pk
                edge(pk, rk, "historical_bypass", {"recordId": rec["id"], "gotPast": prot})
            if data.get("source_report_id") is not None:
                edge(rk, report_node_by_id(data["source_report_id"]), "bypass_evidence_from")
        elif rt == "cve":
            cid = data.get("cve_id") or ""
            if not cid:
                continue
            tech_name = str(data.get("technology_name") or data.get("product") or "").strip()
            tech_key_base = slugify(tech_name)
            version = str(data.get("technology_version") or "")
            tkey = tech_nodes.get(f"{tech_key_base}:{slugify(version) if version else 'any'}")
            if tkey is None:
                tkey = node(intelligence._node_kind_key("technology", f"ref:{provider}:{slugify(tech_name)}:{slugify(version) if version else 'any'}"),
                            "technology", f"{tech_name} {version}".strip() or "unknown technology",
                            {"name": tech_name, "version": version, "provider": provider, "untrusted": True})
                tech_nodes[f"{tech_key_base}:{slugify(version) if version else 'any'}"] = tkey
            edge(tkey, rk, "has_known_cve", {"recordId": rec["id"], "versionFit": data.get("version_fit"),
                                             "hasCheck": bool(data.get("has_check"))})
        elif rt == "technology":
            name = str(data.get("name") or "")
            version = str(data.get("version") or "")
            key = f"{slugify(name)}:{slugify(version) if version else 'any'}"
            tkey = node(intelligence._node_kind_key("technology", f"ref:{provider}:{slugify(name)}:{slugify(version) if version else 'any'}"),
                        "technology", f"{name} {version}".strip(), {"name": name, "version": version,
                                                                   "provider": provider, "untrusted": True})
            tech_nodes[key] = tkey
        elif rt == "payload_reference":
            topic = str(data.get("topic") or "").strip()
            if topic:
                ref = node(intelligence._node_kind_key("payload_topic", f"ref:{provider}:{slugify(topic)}"),
                           "payload_topic", topic, {"topic": topic, "provider": provider, "untrusted": True})
                edge(rk, ref, "payload_for_topic", {"referenceOnly": True})
        elif rt == "program_history":
            prog = str(data.get("program") or "")
            pnode = node(intelligence._node_kind_key("program_reference", f"{provider}:{slugify(prog)}"),
                         "program_reference", prog, {"program": prog, "provider": provider, "untrusted": True})
            edge(rk, pnode, "for_program")
            for rej in data.get("often_rejected") or []:
                if isinstance(rej, dict) and rej.get("vuln_class"):
                    cn = class_node(str(rej["vuln_class"]))
                    if cn:
                        edge(pnode, cn, "often_rejects_class",
                             {"informative_or_na": rej.get("informative_or_na"), "of": rej.get("of"),
                              "recordId": rec["id"]})
        elif rt == "attack_surface_reference":
            prog = str(data.get("program") or "")
            pnode = node(intelligence._node_kind_key("program_reference", f"{provider}:{slugify(prog)}"),
                         "program_reference", prog, {"program": prog, "provider": provider, "untrusted": True})
            edge(rk, pnode, "observed_attack_surface_for", {"inScopeGuaranteed": False})
    intelligence.refresh_coverage(db, target_id)
    return {"nodes": nodes_created, "edges": edges_created, "records": len(records)}


# --------------------------------------------------------------------------- sync state
def _state_get(db: Any, provider: str, stream: str) -> dict[str, Any]:
    _ensure(db)
    with db.session() as c:
        row = c.execute("SELECT * FROM intel_sync_state WHERE provider=? AND stream=?", (provider, stream)).fetchone()
    if row is None:
        return {"cursor": 0, "status": "idle", "last_synced_at": "", "metadata": {}}
    try:
        meta = json.loads(row["metadata_json"] or "{}")
    except Exception:
        meta = {}
    return {"cursor": int(row["cursor"] or 0), "status": row["status"], "last_synced_at": row["last_synced_at"], "metadata": meta}


def _state_set(db: Any, provider: str, stream: str, *, cursor: int | None = None, status: str | None = None,
               metadata: dict[str, Any] | None = None) -> None:
    _ensure(db)
    cur = _state_get(db, provider, stream)
    new_cursor = cur["cursor"] if cursor is None else int(cursor)
    new_status = cur["status"] if status is None else str(status)
    new_meta = cur["metadata"] if metadata is None else dict(metadata)
    with db.session() as c:
        c.execute("""INSERT INTO intel_sync_state(provider,stream,cursor,status,last_synced_at,metadata_json)
                     VALUES(?,?,?,?,?,?) ON CONFLICT(provider,stream) DO UPDATE SET cursor=excluded.cursor,
                     status=excluded.status, last_synced_at=excluded.last_synced_at, metadata_json=excluded.metadata_json""",
                  (provider, stream[:120], new_cursor, new_status[:40], utc_now(),
                   json.dumps(new_meta, ensure_ascii=False, default=str)[:8000]))


def get_sync_status(db: Any, provider: str = "") -> dict[str, Any]:
    _ensure(db)
    with db.session() as c:
        if provider:
            rows = c.execute("SELECT * FROM intel_sync_state WHERE provider=? ORDER BY stream", (provider,)).fetchall()
        else:
            rows = c.execute("SELECT * FROM intel_sync_state ORDER BY provider, stream").fetchall()
    out = []
    for r in rows:
        try:
            meta = json.loads(r["metadata_json"] or "{}")
        except Exception:
            meta = {}
        out.append({"provider": r["provider"], "stream": r["stream"], "cursor": int(r["cursor"] or 0),
                    "status": r["status"], "lastSyncedAt": r["last_synced_at"], "metadata": meta})
    return {"provider": provider or "all", "streams": out, "count": len(out)}


def _sum_merge(acc: dict[str, Any], part: dict[str, Any]) -> None:
    for k in ("inserted", "updated", "unchanged", "invalid"):
        acc[k] = int(acc.get(k, 0)) + int(part.get(k, 0))
    acc.setdefault("recordIds", [])
    acc["recordIds"].extend(part.get("recordIds") or [])
    by_type = acc.setdefault("recordsByType", {})
    for k, v in (part.get("recordsByType") or {}).items():
        by_type[k] = int(by_type.get(k, 0)) + int(v)
    acc.setdefault("errors", []).extend(part.get("errors") or [])


def _normalize_and_save(db: Any, provider_name: str, tool: str, args: dict[str, Any], data: dict[str, Any],
                        *, target_id: str = "", max_chars: int = 12000) -> dict[str, Any]:
    records = normalizer.normalize_tool_result(tool, args, data, provider=provider_name, max_chars=max_chars)
    part = save_records(db, records)
    if target_id and records:
        part["graph"] = project_records_to_graph(db, target_id, provider=provider_name)
    return part


def _sync_search_stream(db: Any, provider: BaseIntelProvider, args: dict[str, Any], *, target_id: str,
                        page_size: int, max_pages: int) -> tuple[dict[str, Any], bool]:
    provider_name = provider.provider_name
    stream = "search:" + hashlib.sha1(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()[:16]
    st = _state_get(db, provider_name, stream)
    meta = dict(st["metadata"])
    had_completed = st["status"] == "completed" or bool(meta.get("completed_before"))
    offset = 0 if had_completed else int(st["cursor"] or 0)
    acc = {"inserted": 0, "updated": 0, "unchanged": 0, "invalid": 0, "recordIds": [], "recordsByType": {}, "errors": []}
    pages_done = 0
    budget_hit = False
    while pages_done < max_pages:
        try:
            data = provider.search_reports(
                query=str(args.get("query") or ""), topic=str(args.get("topic") or ""),
                program=str(args.get("program") or ""), status=str(args.get("status") or ""),
                limit=page_size, offset=offset, use_cache=False)
        except ProviderBudgetExceeded:
            budget_hit = True
            break
        except ProviderError:
            raise
        part = _normalize_and_save(db, provider_name, "hexbrain_search_reports",
                                   {**args, "offset": offset}, data, target_id="",
                                   max_chars=provider.config.max_content_chars)
        _sum_merge(acc, part)
        pages_done += 1
        items = data.get("reports") if isinstance(data.get("reports"), list) else []
        total = int(data.get("total") or 0)
        has_more = bool(data.get("has_more")) or (offset + len(items) < total)
        nxt = data.get("next_offset")
        next_offset = int(nxt) if isinstance(nxt, (int, float)) else offset + len(items)
        collected = int(meta.get("collected") or 0) + len(records_for_len(part))
        if had_completed and part["inserted"] == 0 and part["updated"] == 0:
            # incremental cycle caught up: no new/changed records on first page
            meta.update({"completed_before": True, "lastCycleInserted": 0, "lastCycleUpdated": 0,
                         "lastRunAt": utc_now(), "pagesLastRun": pages_done})
            _state_set(db, provider_name, stream, cursor=0, status="completed", metadata=meta)
            return {**acc, "stream": stream, "pages": pages_done, "total": total, "completed": True}, budget_hit
        if not has_more or not items:
            meta.update({"completed_before": True, "lastRunAt": utc_now(), "pagesLastRun": pages_done})
            _state_set(db, provider_name, stream, cursor=0, status="completed", metadata=meta)
            return {**acc, "stream": stream, "pages": pages_done, "total": total, "completed": True}, budget_hit
        offset = next_offset
        _state_set(db, provider_name, stream, cursor=offset, status="in_progress",
                   metadata={**meta, "pageSize": page_size, "args": args, "lastRunAt": utc_now()})
    _state_set(db, provider_name, stream, cursor=offset, status="in_progress",
               metadata={**meta, "pageSize": page_size, "args": args, "lastRunAt": utc_now(),
                         "pagesLastRun": pages_done})
    return {**acc, "stream": stream, "pages": pages_done, "completed": False,
            "nextOffset": offset, "budgetExhausted": budget_hit}, budget_hit


def records_for_len(part: dict[str, Any]) -> list[int]:
    # count records processed in this page from summary fields
    n = int(part.get("inserted", 0)) + int(part.get("updated", 0)) + int(part.get("unchanged", 0))
    return list(range(n))


def _build_sync_tasks(queries: dict[str, Any]) -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    def add(kind: str, **kw: Any) -> None:
        tasks.append({"kind": kind, **kw})
    if queries.get("includeClasses", True):
        add("classes")
    reports = queries.get("reports") or []
    if isinstance(reports, (str, dict)):
        reports = [reports]
    for r in reports:
        if isinstance(r, str):
            add("search", args={"query": r[:200]})
        elif isinstance(r, dict):
            add("search", args={k: str(r.get(k) or "")[:200] for k in ("query", "topic", "program", "status") if r.get(k)})
    for rid in queries.get("reportIds") or []:
        add("report", report_id=rid)
    for t in queries.get("topics") or []:
        add("playbook", **(t if isinstance(t, dict) else {"topic": str(t)}))
    for t in queries.get("bypasses") or []:
        add("bypasses", **(t if isinstance(t, dict) else {"protection": str(t)}))
    for t in queries.get("payloads") or []:
        add("payloads", **(t if isinstance(t, dict) else {"topic": str(t)}))
    for t in queries.get("features") or []:
        add("feature", **(t if isinstance(t, dict) else {"feature": str(t)}))
    techs = queries.get("technologies") or []
    if techs:
        flat = []
        for t in techs if isinstance(techs, list) else [techs]:
            if isinstance(t, list):
                flat.extend(str(x) for x in t)
            else:
                flat.append(str(t))
        for i in range(0, len(flat), 15):
            add("cves", technologies=flat[i:i + 15])
    for cid in queries.get("cveIds") or []:
        add("cve", cve_id=str(cid))
    for p in queries.get("programs") or []:
        add("program", **(p if isinstance(p, dict) else {"program": str(p)}))
    for p in queries.get("attackSurface") or []:
        add("attack_surface", **(p if isinstance(p, dict) else {"program": str(p)}))
    return tasks


def sync_hexbrain(db: Any, provider: BaseIntelProvider, *, target_id: str = "",
                  queries: dict[str, Any] | None = None, max_requests: int | None = None,
                  page_size: int = 25, max_pages_per_sync: int = 5) -> dict[str, Any]:
    """Run a bounded, resumable, incremental synchronization from HexBrain.

    Cursor/queue progress is stored in intel_sync_state; duplicate records are
    content-hash deduped and paged search streams resume from their saved offset.
    """
    _ensure(db)
    provider_name = provider.provider_name
    started = time.monotonic()
    q = dict(provider.config.sync_queries or {})
    if isinstance(queries, dict):
        q.update(queries)
    tasks = _build_sync_tasks(q)
    queue_state = _state_get(db, provider_name, "queue")
    meta = dict(queue_state["metadata"])
    idx = int(queue_state["cursor"] or 0)
    if idx >= len(tasks):
        idx = 0
    cycles_done = int(meta.get("cycles") or 0)
    tasks_completed = 0
    budget_hit = False
    errors: list[dict[str, Any]] = []
    acc = {"inserted": 0, "updated": 0, "unchanged": 0, "invalid": 0, "recordIds": [],
           "recordsByType": {}, "errors": []}
    provider.begin_session(max_requests if max_requests is not None else provider.config.max_requests_per_sync)
    try:
        while idx < len(tasks):
            if provider.session_limit is not None and provider.session_requests >= provider.session_limit:
                budget_hit = True
                break
            task = tasks[idx]
            kind = task.get("kind")
            try:
                if kind == "classes":
                    data = provider.list_classes(use_cache=False)
                    part = _normalize_and_save(db, provider_name, "hexbrain_list_classes", {}, data,
                                               target_id="", max_chars=provider.config.max_content_chars)
                    _sum_merge(acc, part)
                elif kind == "search":
                    part, hit = _sync_search_stream(db, provider, task.get("args") or {}, target_id="",
                                                    page_size=page_size, max_pages=max_pages_per_sync)
                    _sum_merge(acc, {k: part[k] for k in ("inserted", "updated", "unchanged", "invalid",
                                                          "recordIds", "recordsByType", "errors")})
                    if not part.get("completed") or hit:
                        # keep the queue on this search stream until its pages are exhausted
                        budget_hit = bool(hit or budget_hit)
                        _state_set(db, provider_name, "queue", cursor=idx, status="in_progress",
                                   metadata={**meta, "cycles": cycles_done, "inProgressTask": task})
                        break
                elif kind == "report":
                    data = provider.get_report(int(task.get("report_id") or 0), use_cache=False)
                    part = _normalize_and_save(db, provider_name, "hexbrain_get_report",
                                               {"id": task.get("report_id")}, data, target_id="",
                                               max_chars=provider.config.max_content_chars)
                    _sum_merge(acc, part)
                elif kind == "playbook":
                    args = {k: task.get(k) for k in ("topic", "program", "limit", "excerpt_chars") if task.get(k)}
                    data = provider.get_testing_playbook(str(task.get("topic") or ""),
                                                         program=str(task.get("program") or ""),
                                                         limit=int(task.get("limit") or 5),
                                                         excerpt_chars=int(task.get("excerpt_chars") or 2500),
                                                         use_cache=False)
                    part = _normalize_and_save(db, provider_name, "hexbrain_get_testing_playbook", args, data,
                                               target_id="", max_chars=provider.config.max_content_chars)
                    _sum_merge(acc, part)
                elif kind == "bypasses":
                    args = {k: task.get(k) for k in ("protection", "blocked_by", "topic", "program", "limit") if task.get(k)}
                    data = provider.find_bypasses(protection=str(task.get("protection") or ""),
                                                  blocked_by=str(task.get("blocked_by") or ""),
                                                  topic=str(task.get("topic") or ""),
                                                  program=str(task.get("program") or ""),
                                                  limit=int(task.get("limit") or 5), use_cache=False)
                    part = _normalize_and_save(db, provider_name, "hexbrain_find_bypasses", args, data,
                                               target_id="", max_chars=provider.config.max_content_chars)
                    _sum_merge(acc, part)
                elif kind == "payloads":
                    args = {k: task.get(k) for k in ("topic", "need", "limit") if task.get(k)}
                    data = provider.find_payloads(topic=str(task.get("topic") or ""), need=str(task.get("need") or ""),
                                                  limit=int(task.get("limit") or 4), use_cache=False)
                    part = _normalize_and_save(db, provider_name, "hexbrain_find_payloads", args, data,
                                               target_id="", max_chars=provider.config.max_content_chars)
                    _sum_merge(acc, part)
                elif kind == "feature":
                    args = {k: task.get(k) for k in ("feature", "program", "limit") if task.get(k)}
                    data = provider.plan_tests(str(task.get("feature") or ""), program=str(task.get("program") or ""),
                                               limit=int(task.get("limit") or 6), use_cache=False)
                    part = _normalize_and_save(db, provider_name, "hexbrain_plan_tests", args, data,
                                               target_id="", max_chars=provider.config.max_content_chars)
                    _sum_merge(acc, part)
                elif kind == "cves":
                    techs = task.get("technologies") or []
                    data = provider.find_cves(techs, use_cache=False)
                    part = _normalize_and_save(db, provider_name, "hexbrain_find_cves", {"technologies": techs}, data,
                                               target_id="", max_chars=provider.config.max_content_chars)
                    _sum_merge(acc, part)
                elif kind == "cve":
                    cid = str(task.get("cve_id") or "")
                    data = provider.get_cve(cid, use_cache=False)
                    part = _normalize_and_save(db, provider_name, "hexbrain_get_cve", {"id": cid}, data,
                                               target_id="", max_chars=provider.config.max_content_chars)
                    _sum_merge(acc, part)
                elif kind == "program":
                    data = provider.get_program_history(str(task.get("program") or ""),
                                                        limit=int(task.get("limit") or 8), use_cache=False)
                    part = _normalize_and_save(db, provider_name, "hexbrain_get_program_history",
                                               {"program": task.get("program")}, data, target_id="",
                                               max_chars=provider.config.max_content_chars)
                    _sum_merge(acc, part)
                elif kind == "attack_surface":
                    data = provider.get_attack_surface(str(task.get("program") or ""),
                                                       domain=str(task.get("domain") or ""),
                                                       contains=str(task.get("contains") or ""),
                                                       limit=int(task.get("limit") or 60),
                                                       offset=int(task.get("offset") or 0), use_cache=False)
                    part = _normalize_and_save(db, provider_name, "hexbrain_get_attack_surface",
                                               {"program": task.get("program")}, data, target_id="",
                                               max_chars=provider.config.max_content_chars)
                    _sum_merge(acc, part)
                idx += 1
                tasks_completed += 1
                _state_set(db, provider_name, "queue", cursor=idx, status="in_progress",
                           metadata={**meta, "cycles": cycles_done, "taskCount": len(tasks), "lastRunAt": utc_now()})
            except ProviderBudgetExceeded:
                budget_hit = True
                _state_set(db, provider_name, "queue", cursor=idx, status="in_progress",
                           metadata={**meta, "cycles": cycles_done, "lastRunAt": utc_now()})
                break
            except ProviderError as exc:
                errors.append({"task": kind, "error": str(exc)[:240], "type": type(exc).__name__})
                idx += 1
                if type(exc).__name__ == "ProviderAuthError":
                    break
        if idx >= len(tasks):
            idx = 0
            cycles_done += 1
            status = "idle"
        else:
            status = "in_progress"
        _state_set(db, provider_name, "queue", cursor=idx, status=status,
                   metadata={**meta, "cycles": cycles_done, "taskCount": len(tasks),
                             "lastRunAt": utc_now(), "lastErrors": errors[-5:]})
        if target_id:
            graph = project_records_to_graph(db, target_id, provider=provider_name)
            acc["graph"] = graph
    finally:
        provider.end_session()
    duration_ms = int((time.monotonic() - started) * 1000)
    return {
        "ok": not errors or len(errors) < max(1, tasks_completed + len(errors)),
        "provider": provider_name, "tasksTotal": len(tasks), "tasksCompletedThisRun": tasks_completed,
        "queueCursor": idx, "cycles": cycles_done, "budgetExhausted": budget_hit,
        "requestsMade": provider.requests_made, "sessionRequests": provider.session_requests,
        "cacheHits": provider.cache_hits, "retries": provider.retries,
        "inserted": acc["inserted"], "updated": acc["updated"], "unchanged": acc["unchanged"],
        "invalid": acc["invalid"], "recordIds": acc["recordIds"][:500],
        "recordsByType": acc.get("recordsByType") or {}, "errors": errors,
        "graph": acc.get("graph"), "durationMs": duration_ms,
    }


# --------------------------------------------------------------------------- local datasets
def _hexbrain_sqlite_records(path: Path, *, provider_name: str, max_records: int, max_chars: int) -> list[IntelRecord]:
    records: list[IntelRecord] = []
    uri = "file:" + quote(str(path.resolve())) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "reports" in tables:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(reports)")}
            select_cols = [c for c in (
                "id", "title", "program", "program_name", "severity", "weakness", "weakness_guess", "cve_ids",
                "bounty", "votes", "reporter", "substate", "asset_type", "asset", "disclosed_at",
                "submitted_at", "summary", "body", "detail_at") if c in cols]
            if select_cols:
                rows = conn.execute(f"SELECT {','.join(select_cols)} FROM reports LIMIT ?", (max_records,)).fetchall()
                for row in rows:
                    d = dict(row)
                    cves = []
                    if d.get("cve_ids"):
                        try:
                            parsed = json.loads(d["cve_ids"])
                            if isinstance(parsed, list):
                                cves = [str(x) for x in parsed]
                        except Exception:
                            pass
                    raw = {
                        "id": d.get("id"), "title": d.get("title") or "",
                        "program": d.get("program_name") or d.get("program") or "",
                        "severity": d.get("severity"), "weakness": d.get("weakness") or "",
                        "status": d.get("substate") or "reported", "bounty_usd": d.get("bounty"),
                        "votes": d.get("votes") or 0, "asset_type": d.get("asset_type") or "",
                        "asset": d.get("asset") or "", "disclosed_at": d.get("disclosed_at") or "",
                        "submitted_at": d.get("submitted_at") or "", "summary": d.get("summary") or "",
                        "writeup": d.get("body") or "", "cve_ids": cves,
                        "url": f"https://hackerone.com/reports/{d.get('id')}" if d.get("id") is not None else "",
                    }
                    if "weakness_guess" in cols:
                        raw["weakness_guess"] = d.get("weakness_guess") or ""
                        if not raw["weakness"] and raw["weakness_guess"]:
                            raw["weakness_is_guess"] = True
                    records.append(normalizer.normalize_report(raw, provider=provider_name,
                                                               max_chars=max_chars, local=True))
                    if len(records) >= max_records:
                        break
        if "cves" in tables and len(records) < max_records:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(cves)")}
            wanted = [c for c in ("id", "name", "severity", "description", "vendor", "product", "cvss",
                                  "cwe", "template_path", "check_summary", "kev", "kev_added",
                                  "kev_ransomware", "epss", "verified") if c in cols]
            if wanted:
                for row in conn.execute(f"SELECT {','.join(wanted)} FROM cves LIMIT ?",
                                        (max(0, max_records - len(records)),)).fetchall():
                    d = dict(row)
                    raw = {"id": d.get("id"), "name": d.get("name") or "", "severity": d.get("severity"),
                           "product": d.get("product") or "", "exploited_in_wild": bool(d.get("kev")),
                           "used_by_ransomware": bool(d.get("kev_ransomware")),
                           "exploit_likelihood_percent": round(float(d["epss"]) * 1000) / 10 if d.get("epss") is not None else None,
                           "has_check": bool(d.get("template_path")), "check_verified": bool(d.get("verified")),
                           "how_to_confirm": d.get("check_summary") or "", "version_fit": "unknown"}
                    rec = normalizer._normalize_cve_entry(raw, provider=provider_name, now=utc_now())
                    if rec:
                        records.append(rec)
                    if len(records) >= max_records:
                        break
        if "cve_info" in tables and len(records) < max_records:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(cve_info)")}
            wanted = [c for c in ("id", "title", "cvss", "product", "fixed", "kev", "published") if c in cols]
            if wanted:
                seen_cves = {r.source_id for r in records if r.record_type == "cve"}
                for row in conn.execute(f"SELECT {','.join(wanted)} FROM cve_info LIMIT ?",
                                        (max(0, max_records - len(records)) * 2,)).fetchall():
                    d = dict(row)
                    sid = f"cve:{str(d.get('id') or '').upper()}"
                    if sid in seen_cves:
                        continue
                    raw = {"id": d.get("id"), "name": d.get("title") or "", "product": d.get("product") or "",
                           "has_check": False, "exploited_in_wild": bool(d.get("kev")), "version_fit": "unknown"}
                    rec = normalizer._normalize_cve_entry(raw, provider=provider_name, now=utc_now())
                    if rec:
                        records.append(rec); seen_cves.add(sid)
                    if len(records) >= max_records:
                        break
        if "techniques" in tables and len(records) < max_records:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(techniques)")}
            wanted = [c for c in ("topic", "path", "text", "url") if c in cols]
            if wanted:
                for row in conn.execute(f"SELECT {','.join(wanted)} FROM techniques LIMIT ?",
                                        (max(0, max_records - len(records)) * 5,)).fetchall():
                    d = dict(row)
                    if not d.get("text"):
                        continue
                    recs = normalizer.normalize_payloads({"scope": "local sqlite import", "results": [{
                        "topic": d.get("topic") or "unknown", "section": d.get("path") or "",
                        "text": str(d.get("text"))[:max_chars], "source_url": d.get("url") or ""}]},
                        provider=provider_name)
                    records.extend(recs[:max(0, max_records - len(records))])
                    if len(records) >= max_records:
                        break
        if "program_assets" in tables and len(records) < max_records:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(program_assets)")}
            if "handle" in cols and "total" in cols:
                for row in conn.execute("SELECT * FROM program_assets LIMIT ?", (max(0, max_records - len(records)),)).fetchall():
                    d = dict(row)
                    records.append(normalizer.normalize_attack_surface({
                        "program": d.get("handle") or "unknown", "total_subdomains": d.get("total") or 0,
                        "hosts": [], "updated": d.get("source_updated") or "",
                        "in_scope_guaranteed": False}, provider=provider_name)[0])
                    if len(records) >= max_records:
                        break
    finally:
        conn.close()
    return records[:max_records]


def sync_local_dataset(db: Any, *, path: str = "", payload: Any = None,
                       provider_name: str = "hexbrain", target_id: str = "",
                       max_records: int = 2000, max_bytes: int = 5 * 1024 * 1024,
                       max_chars: int = 12000) -> dict[str, Any]:
    """Ingest a local JSON/JSONL/CSV dataset or read-only HexBrain SQLite snapshot (no code execution)."""
    _ensure(db)
    records: list[IntelRecord] = []
    source_label = "payload"
    if path:
        p = Path(path).expanduser()
        if not p.is_file():
            raise ProviderValidationError(f"local dataset not found: {p}")
        if p.stat().st_size > max_bytes:
            raise ProviderValidationError(f"local dataset exceeds {max_bytes} bytes")
        source_label = str(p)
        head = p.read_bytes()[:16]
        if head.startswith(b"SQLite format 3"):
            records = _hexbrain_sqlite_records(p, provider_name=provider_name, max_records=max_records,
                                               max_chars=max_chars)
        else:
            text = p.read_text(encoding="utf-8", errors="replace")
            suffix = p.suffix.lower()
            if suffix == ".csv":
                rows = []
                for row in csv.DictReader(io.StringIO(text)):
                    link = str(row.get("link") or "")
                    rid = link.rstrip("/").split("/")[-1] if link else ""
                    rows.append({"id": rid if rid.isdigit() else None, "title": row.get("title") or "",
                                 "program": row.get("program") or "", "weakness": row.get("vuln_type") or "",
                                 "votes": int(row.get("upvotes") or 0) if str(row.get("upvotes") or "0").isdigit() else 0,
                                 "bounty_usd": float(row["bounty"]) if str(row.get("bounty") or "").replace(".", "", 1).isdigit() else None,
                                 "status": "reported", "url": link})
                    if len(rows) >= max_records:
                        break
                data = {"reports": rows}
            elif suffix == ".jsonl":
                items = []
                for line in text.splitlines():
                    if line.strip():
                        try:
                            items.append(json.loads(line))
                        except Exception:
                            continue
                        if len(items) >= max_records:
                            break
                data = items
            else:
                data = json.loads(text)
            records = normalizer.normalize_bundle(data, provider=provider_name, max_chars=max_chars,
                                                  max_records=max_records)
    elif payload is not None:
        records = normalizer.normalize_bundle(payload, provider=provider_name, max_chars=max_chars,
                                              max_records=max_records)
    else:
        raise ProviderValidationError("path or payload is required for local dataset ingestion")
    stats = save_records(db, records)
    if target_id and records:
        stats["graph"] = project_records_to_graph(db, target_id, provider=provider_name)
    return {"ok": True, "provider": provider_name, "source": source_label,
            "recordsNormalized": len(records), **stats}


# --------------------------------------------------------------------------- negative outcomes / feedback
_VALID_OUTCOMES = {"confirmed", "rejected", "inconclusive", "probable"}


def record_verification_outcome(db: Any, investigation_id: str, verification_status: str,
                                 target_id: str = "") -> dict[str, Any]:
    """Persist a verification outcome for intel-backed investigations to learn from failures."""
    _ensure(db)
    outcome = str(verification_status or "").lower()
    if outcome not in _VALID_OUTCOMES:
        return {"recorded": False, "reason": f"unsupported outcome '{verification_status}'"}
    with db.session() as c:
        row = c.execute("SELECT * FROM investigations WHERE id=?", (investigation_id,)).fetchone()
    if row is None:
        return {"recorded": False, "reason": "investigation not found"}
    try:
        supporting = json.loads(row["supporting_evidence"] or "{}")
    except Exception:
        supporting = {}
    if not isinstance(supporting, dict):
        return {"recorded": False, "reason": "not intel-backed"}
    record_ids = supporting.get("intelRecordIds") or []
    if not isinstance(record_ids, list) or not record_ids:
        return {"recorded": False, "reason": "not intel-backed"}
    provider = str(supporting.get("intelProvider") or "hexbrain")[:40]
    feature_key = str(supporting.get("intelFeatureKey") or "")[:200]
    pattern_key = str(supporting.get("intelPattern") or "")[:160]
    vuln_class = str(supporting.get("intelVulnerabilityClass") or "")[:200]
    with db.session() as c:
        cur = c.execute("""INSERT INTO intel_feedback(provider,investigation_id,target_id,record_ids_json,
                           feature_key,pattern_key,vulnerability_class,outcome,created_at)
                           VALUES(?,?,?,?,?,?,?,?,?)""",
                        (provider, investigation_id, target_id or row["target_id"],
                         json.dumps(record_ids[:50]), feature_key, pattern_key, vuln_class,
                         outcome, utc_now()))
        fid = int(cur.lastrowid)
    return {"recorded": True, "feedbackId": fid, "provider": provider, "outcome": outcome,
            "recordIds": record_ids[:50]}


def intel_feedback_summary(db: Any, *, provider: str = "hexbrain", feature_key: str = "",
                           pattern_key: str = "", vulnerability_class: str = "") -> dict[str, Any]:
    _ensure(db)
    where = ["provider=?"]; args: list[Any] = [provider]
    if feature_key:
        where.append("feature_key=?"); args.append(feature_key)
    if pattern_key:
        where.append("pattern_key=?"); args.append(pattern_key)
    if vulnerability_class:
        where.append("vulnerability_class=?"); args.append(vulnerability_class)
    with db.session() as c:
        rows = c.execute(f"SELECT outcome, COUNT(*) n FROM intel_feedback WHERE {' AND '.join(where)} GROUP BY outcome",
                         args).fetchall()
    counts = {r["outcome"]: int(r["n"]) for r in rows}
    attempts = sum(counts.values())
    failures = counts.get("rejected", 0) + counts.get("inconclusive", 0)
    return {"attempts": attempts, "outcomes": counts, "failures": failures,
            "failureRate": round(failures / attempts, 3) if attempts else 0.0,
            "confirmed": counts.get("confirmed", 0)}


def negative_prior(db: Any, provider: str = "hexbrain", *, feature: str = "", vulnerability_class: str = "",
                   program: str = "", technology: str = "", pattern_key: str = "") -> dict[str, Any]:
    """Compute a cautionary priority penalty from negative reports, program rejections and failed tests.
    Absence of library records never produces a negative/secure conclusion."""
    _ensure(db)
    penalty = 0
    reasons: list[str] = []
    caution_ids: list[str] = []
    class_low = str(vulnerability_class or "").strip().lower()
    feature_tokens = {w for w in re.findall(r"[a-z0-9_-]{2,}", str(feature or "").lower())}
    program_low = str(program or "").strip().lower()

    with db.session() as c:
        neg_rows = c.execute("SELECT * FROM intel_records WHERE provider=? AND record_type='negative_report' LIMIT 500",
                             (provider,)).fetchall()
        prog_rows = c.execute("SELECT * FROM intel_records WHERE provider=? AND record_type='program_history' LIMIT 100",
                              (provider,)).fetchall()
    for row in neg_rows:
        rec = _record_row(row)
        data = rec.get("data") or {}
        rec_class = f"{data.get('vulnerability_class','')} {data.get('weakness','')}".lower()
        rec_prog = str(data.get("program") or "").lower()
        text_tokens = set(re.findall(r"[a-z0-9_-]{2,}", rec.get("normalized_text", "").lower()))
        class_match = bool(class_low and (
            class_low in rec_class or (rec_class.strip() and rec_class.strip() in class_low)
            or any(tok in rec_class for tok in re.findall(r"[a-z]{4,}", class_low))
            or (_class_family(class_low) != "manual" and _class_family(rec_class) == _class_family(class_low))))
        feature_match = bool(feature_tokens & text_tokens) if feature_tokens else False
        prog_match = bool(program_low and rec_prog and program_low == rec_prog)
        if not (class_match or feature_match or (prog_match and class_match)):
            continue
        add = 0
        if class_match:
            add += 3
        if feature_match:
            add += 4
        if prog_match:
            add += 6
        if add == 0:
            continue
        penalty += add
        caution_ids.append(rec["id"])
        tags = ", ".join(data.get("caution_tags") or []) or rec.get("source_status", "")
        reasons.append(f"negative report #{data.get('report_id', rec['source_id'])} ({rec.get('source_status')}; "
                       f"{tags}) matches class/program/feature context")
    for row in prog_rows:
        rec = _record_row(row)
        data = rec.get("data") or {}
        if program_low and str(data.get("program") or "").lower() != program_low:
            continue
        for rej in data.get("often_rejected") or []:
            if not isinstance(rej, dict):
                continue
            rc = str(rej.get("vuln_class") or "").lower()
            if not rc or (class_low and class_low not in rc and rc not in class_low):
                continue
            no, of = int(rej.get("informative_or_na") or 0), int(rej.get("of") or 0)
            if of >= 5 and no / max(1, of) >= 0.25:
                penalty += 8
                caution_ids.append(rec["id"])
                reasons.append(f"program history: {rej.get('vuln_class')} often closed informative/N/A ({no}/{of})")
    fb = intel_feedback_summary(db, provider=provider, pattern_key=str(pattern_key or "")[:160],
                                vulnerability_class=str(vulnerability_class or "")[:200])
    if fb["attempts"] == 0 and not pattern_key and not vulnerability_class:
        fb = intel_feedback_summary(db, provider=provider, feature_key=str(feature or "")[:200])
    if fb["attempts"] >= 2 and fb["failureRate"] >= 0.5:
        add = min(15, int(round(10 * fb["failureRate"])))
        penalty += add
        reasons.append(f"recent intel-backed tests performed poorly ({fb['failures']}/{fb['attempts']} rejected or inconclusive)")
    penalty = max(0, min(40, int(penalty)))
    return {"penalty": penalty, "reasons": reasons[:10], "cautionRecordIds": list(dict.fromkeys(caution_ids))[:20],
            "feedback": fb, "absence_is_not_evidence": True,
            "note": "No matching negative record does not imply the target is secure or that a vulnerability is absent."}
