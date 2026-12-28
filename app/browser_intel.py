"""Milestone 6: live browser instrumentation and runtime observation.

- Raw Chrome DevTools Protocol (CDP) WebSocket client + browser adapter using the
  Python standard library only (navigation/click/fill/submit/storage capture).
- BrowserObserver feeds navigation, UI actions, request/response pairs, storage
  metadata and session transitions into the interaction DB, browser_events log
  and Application Intelligence Graph, then triggers workflow mining, invariant /
  investigation generation and relationship discovery.
- External Playwright/CDP collectors may feed the same event schema through
  ingest_browser_events()/API/agent action; no raw cookie/token values are stored.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import select
import socket
import ssl
import struct
import time
import urllib.request
from typing import Any, Callable
from urllib.parse import urlsplit

from . import discovery, intelligence, relationships
from .db import Database, now_iso

AUTH_STORAGE_RE = re.compile(r"(token|session|jwt|auth|csrf|sid|api[_-]?key|access|refresh)", re.I)
SENSITIVE_KEY_RE = re.compile(r"(password|passwd|secret|token|api[_-]?key|authorization|cookie|set-cookie|ssn|credit|card)", re.I)
SENSITIVE_RESPONSE_RE = re.compile(r"(password|passwd|secret|token|api_?key|ssn|credit_?card|card_?number|iban|salary)", re.I)
TENANT_KEYS = {k.lower() for k in relationships.TENANT_FIELDS}
EXTERNAL_SAFE_EVENT_KEYS = {"type", "eventType", "event", "requestId", "method", "path", "status",
                            "uiAction", "uiState", "routeUrl", "sequenceId", "identity"}


def _sha(value: Any) -> str:
    return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()


def _jload(raw: Any, default: Any) -> Any:
    try:
        val = json.loads(raw) if raw else default
        return val
    except Exception:
        return default


def _sanitize(obj: Any, *, depth: int = 0) -> Any:
    """Remove secret material from persisted browser event metadata."""
    if depth > 6:
        return "[depth-limit]"
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if SENSITIVE_KEY_RE.search(ks) and not isinstance(v, (dict, list)):
                raw = str(v)
                out[ks] = {"redacted": True, "sha256": _sha(raw)[:16], "length": len(raw)}
            elif ks.lower() in ("body", "responsebody", "response_body", "postdata", "post_data") and isinstance(v, str):
                # response excerpts are evidence; request bodies get truncated and secret-redacted
                out[ks] = _redact_text(v)[:8000]
            else:
                out[ks] = _sanitize(v, depth=depth + 1)
        return out
    if isinstance(obj, list):
        return [_sanitize(v, depth=depth + 1) for v in obj[:200]]
    if isinstance(obj, str):
        if len(obj) > 8000:
            return obj[:8000]
        return obj
    return obj


def _redact_text(text: str) -> str:
    def repl(m: re.Match[str]) -> str:
        return m.group(1) + '"[REDACTED]"'
    return re.sub(r'("(?:password|passwd|secret|token|api[_-]?key|authorization|cookie)"\s*:\s*)"[^"]*"',
                  repl, text, flags=re.I)


def _sanitize_headers(headers: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not isinstance(headers, dict):
        return out
    for k, v in list(headers.items())[:60]:
        ks = str(k)
        if SENSITIVE_KEY_RE.search(ks):
            raw = str(v)
            out[ks] = {"redacted": True, "sha256": _sha(raw)[:16], "length": len(raw)}
        else:
            out[ks] = str(v)[:200]
    return out


def _parse_path(url: str, base_url: str = "") -> tuple[str, bool]:
    """Return (path_with_query, external_relative_to_base)."""
    try:
        u = urlsplit(url)
    except Exception:
        return "/", False
    if u.scheme in ("", None):
        path = url if url.startswith("/") else "/" + url
        return path[:500], False
    if u.scheme not in ("http", "https"):
        return "/", True
    bu = urlsplit(base_url) if base_url else None
    external = bool(bu and bu.netloc and u.netloc and u.netloc != bu.netloc)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    return path[:500], external


def _derive_state_from_url(url: str) -> str:
    try:
        path = urlsplit(url).path if "://" in url else str(url).split("?")[0]
    except Exception:
        path = str(url)
    segs = [s for s in path.split("/") if s]
    for seg in reversed(segs):
        if seg.isdigit() or re.fullmatch(discovery.UUID_RE, seg):
            continue
        if seg.lower() in ("api", "v1", "v2", "v3", "index.html"):
            continue
        return seg[:60]
    return "root"


def _extract_ids(path: str, body: Any) -> dict[str, str]:
    ids: dict[str, str] = {}
    for seg in str(path).split("?")[0].split("/"):
        if seg.isdigit() or re.fullmatch(discovery.UUID_RE, seg):
            ids.setdefault("id", seg[:80])
    if isinstance(body, dict):
        for k, v in list(body.items())[:40]:
            if isinstance(v, (str, int)) and (str(k).lower() in ("id", "uuid", "key") or str(k).lower().endswith("id")):
                ids.setdefault(str(k), str(v)[:80])
            elif isinstance(v, dict):
                for k2, v2 in list(v.items())[:20]:
                    if isinstance(v2, (str, int)) and (str(k2).lower() in ("id", "uuid") or str(k2).lower().endswith("id")):
                        ids.setdefault(str(k2), str(v2)[:80])
    return ids


def _boundary_fields(body: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                if str(k).lower() in TENANT_KEYS and isinstance(v, (str, int)):
                    out.setdefault(str(k), [])
                    if str(v)[:80] not in out[str(k)]:
                        out[str(k)].append(str(v)[:80])
                elif isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(o, list):
            for v in o[:20]:
                walk(v)
    walk(body)
    return out


def _sensitive_fields(body: Any) -> list[str]:
    found: list[str] = []

    def walk(o: Any) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                if SENSITIVE_RESPONSE_RE.search(str(k)) and isinstance(v, (str, int)):
                    if str(k) not in found:
                        found.append(str(k))
                elif isinstance(v, (dict, list)):
                    walk(v)
        elif isinstance(o, list):
            for v in o[:30]:
                walk(v)
    walk(body)
    return found[:20]


class BrowserObserver:
    """Single integrated observation pipeline for one browser interaction sequence."""

    def __init__(self, db: Database, target_id: str, sequence_id: str, *, identity: str = "",
                 base_url: str = "", source: str = "browser", evidence_action_id: int | None = None):
        intelligence.ensure_schema(db)
        self.db = db
        self.target_id = target_id
        self.sequence_id = str(sequence_id or "browser-sequence")[:80]
        self.identity = str(identity or "")
        self.base_url = str(base_url or "").rstrip("/")
        self.source = str(source or "browser")[:40]
        self.evidence_action_id = evidence_action_id
        self.current_url = ""
        self.current_path = ""
        self.current_state = ""
        self.current_state_source = ""
        self.current_action = ""
        self.pending: dict[str, dict[str, Any]] = {}
        self.processed: list[dict[str, Any]] = []
        self.driver: Any = None
        with db.session() as c:
            row = c.execute("SELECT MAX(step_index) AS m FROM browser_events WHERE target_id=? AND sequence_id=?",
                            (target_id, self.sequence_id)).fetchone()
        self._step = int(row["m"]) + 1 if row and row["m"] is not None else 0

    # -- persistence
    def _next_step(self) -> int:
        step = self._step
        self._step += 1
        return step

    def _persist(self, event_type: str, payload: dict[str, Any], *, request_id: str = "",
                 method: str = "", path: str = "", status: int | None = None,
                 interaction_id: int | None = None, evidence_action_id: int | None = None) -> tuple[int, int]:
        step = self._next_step()
        with self.db.session() as c:
            cur = c.execute(
                """INSERT INTO browser_events(target_id,sequence_id,step_index,event_type,request_id,
                   method,path,status,payload_json,interaction_id,evidence_action_id,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (self.target_id, self.sequence_id, step, event_type[:40], str(request_id or "")[:120],
                 str(method or "").upper()[:12], str(path or "")[:500], status,
                 json.dumps(_sanitize(payload), ensure_ascii=False, default=str)[:20000],
                 interaction_id, evidence_action_id if evidence_action_id is not None else self.evidence_action_id,
                 now_iso()))
            eid = int(cur.lastrowid)
        return eid, step

    def _session_node(self) -> str:
        sk = intelligence._node_kind_key("browser_session", self.sequence_id)
        with self.db.session() as c:
            existing_row = c.execute("SELECT properties_json FROM app_nodes WHERE target_id=? AND node_key=?",
                                     (self.target_id, sk)).fetchone()
        props = dict(intelligence._jload(existing_row["properties_json"], {}) if existing_row else {})
        props.setdefault("sequenceId", self.sequence_id)
        if self.identity:
            props["identity"] = self.identity
        if self.base_url:
            props["baseUrl"] = self.base_url
        props["lastRoute"] = self.current_url
        props["lastState"] = self.current_state
        props["eventCount"] = 1 if existing_row is None else int(props.get("eventCount") or 0) + 1
        intelligence.upsert_node(self.db, self.target_id, sk, "browser_session", self.sequence_id, props,
                                 source="browser", confidence="observed")
        return sk

    def _record_node(self, kind: str, name: str, props: dict[str, Any], *, key_suffix: str | None = None) -> str:
        key = intelligence._node_kind_key(kind, key_suffix or name)
        intelligence.upsert_node(self.db, self.target_id, key, kind, name, props,
                                 source="browser", confidence="observed")
        return key

    # -- events
    def emit(self, event: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(event, dict):
            return {"ok": False, "error": "event must be an object"}
        etype = str(event.get("type") or event.get("eventType") or event.get("event") or "").strip()
        norm = etype.lower()
        aliases = {
            "navigate": "navigation", "framenavigated": "navigation", "page_navigation": "navigation",
            "click": "ui_action", "fill": "ui_action", "submit": "ui_action", "form": "ui_action",
            "ui": "ui_action", "ui_action": "ui_action", "action": "ui_action",
            "request": "network_request", "network_request": "network_request",
            "response": "network_response", "network_response": "network_response",
            "storage_snapshot": "storage", "localstorage": "storage", "sessionstorage": "storage", "cookie": "storage",
            "login": "session", "logout": "session", "session_transition": "session", "session": "session",
            "network": "network",
        }
        kind = aliases.get(norm, norm)
        if kind == "network":
            return self._emit_network(event)
        if kind == "navigation":
            return self._emit_navigation(event)
        if kind == "ui_action":
            return self._emit_ui_action(event)
        if kind == "network_request":
            return self._emit_network_request(event)
        if kind == "network_response":
            return self._emit_network_response(event)
        if kind == "storage":
            return self._emit_storage(event)
        if kind == "session":
            return self._emit_session(event)
        # unknown event still logged with provenance rather than dropped
        eid, step = self._persist(norm or "unknown", event)
        return {"ok": False, "error": f"unsupported browser event type '{etype}'", "eventId": eid, "step": step}

    def _emit_navigation(self, event: dict[str, Any]) -> dict[str, Any]:
        url = str(event.get("url") or "")
        path, external = _parse_path(url, self.base_url)
        if external:
            eid, step = self._persist("navigation", {"url": url, "external": True, "skipped": True},
                                      path=path, evidence_action_id=event.get("evidenceActionId"))
            return {"ok": True, "type": "navigation", "external": True, "eventId": eid, "step": step}
        self.current_url = url
        self.current_path = path
        explicit_state = str(event.get("state") or event.get("uiState") or "").strip()
        if explicit_state:
            self.current_state = explicit_state[:200]
            self.current_state_source = "explicit"
        else:
            self.current_state = _derive_state_from_url(url)
            self.current_state_source = "route_heuristic"
        if event.get("identity"):
            self.identity = str(event["identity"])
        sk = self._session_node()
        page_key = self._record_node("browser_page", path.split("?")[0],
                                     {"path": path.split("?")[0], "lastUrl": url[:500],
                                      "stateSource": self.current_state_source})
        intelligence.upsert_edge(self.db, self.target_id, sk, page_key, "visited_page",
                                 properties={"sequenceId": self.sequence_id}, source="browser", confidence="observed")
        state_key = ""
        if self.current_state:
            state_key = self._record_node(
                "ui_state", self.current_state,
                {"state": self.current_state, "stateSource": self.current_state_source, "source": "browser_state"},
                key_suffix=f"{self.sequence_id}:{self.current_state}")
            intelligence.upsert_edge(self.db, self.target_id, sk, state_key, "in_state",
                                     properties={"source": self.current_state_source}, source="browser", confidence="observed")
            intelligence.upsert_edge(self.db, self.target_id, page_key, state_key, "shows_state",
                                     source="browser", confidence="observed")
            intelligence.register_invariant(
                self.db, self.target_id,
                f"Browser navigation reached UI state '{self.current_state}' on {path.split('?')[0]}",
                source="browser", confidence="low",
                scope={"sequenceId": self.sequence_id, "state": self.current_state, "path": path.split("?")[0]},
                rule={"type": "browser_ui_state"}, evidence={"url": url, "stateSource": self.current_state_source})
        eid, step = self._persist("navigation", {"url": url, "path": path, "state": self.current_state,
                                                 "stateSource": self.current_state_source,
                                                 "eventName": event.get("eventName") or event.get("event") or "navigate"},
                                  path=path, evidence_action_id=event.get("evidenceActionId"))
        return {"ok": True, "type": "navigation", "eventId": eid, "step": step, "path": path,
                "state": self.current_state, "stateSource": self.current_state_source}

    def _emit_ui_action(self, event: dict[str, Any]) -> dict[str, Any]:
        action = str(event.get("action") or event.get("uiAction") or event.get("name") or "action")
        selector = str(event.get("selector") or "")
        if action in ("state_snapshot", "snapshot", "snapshot_state"):
            action = "state_snapshot"
        state = str(event.get("state") or event.get("uiState") or "").strip()
        if state:
            self.current_state = state[:200]
            self.current_state_source = "explicit"
        fields = event.get("fields") if isinstance(event.get("fields"), dict) else {}
        field_meta = []
        for k, v in list(fields.items())[:20]:
            if "value" in str(k).lower() or "password" in str(k).lower() or "secret" in str(k).lower():
                field_meta.append({"name": str(k)[:80], "valueLength": len(str(v))})
            else:
                field_meta.append({"name": str(k)[:80], "value": str(v)[:100]})
        if "value" in event and not fields:
            field_meta.append({"name": selector or "value", "valueLength": len(str(event["value"]))})
        if action == "state_snapshot":
            self.current_action = "state_snapshot"
        else:
            self.current_action = action[:200]
        eid, step = self._persist("ui_action",
                                  {"action": action, "selector": selector[:200], "state": self.current_state,
                                   "fields": field_meta, "routeUrl": self.current_url,
                                   "form": event.get("form") or ""},
                                  path=self.current_path, evidence_action_id=event.get("evidenceActionId"))
        sk = self._session_node()
        action_key = self._record_node("frontend_action", action,
                                       {"action": action, "selector": selector[:200], "sequenceId": self.sequence_id,
                                        "step": step, "routeUrl": self.current_url,
                                        "fields": [f.get("name") for f in field_meta]},
                                       key_suffix=f"{self.sequence_id}:{action}:{step}")
        intelligence.upsert_edge(self.db, self.target_id, sk, action_key, "performed",
                                 properties={"step": step, "sequenceId": self.sequence_id},
                                 source="browser", confidence="observed")
        if self.current_state:
            state_key = self._record_node("ui_state", self.current_state,
                                           {"state": self.current_state, "stateSource": self.current_state_source,
                                            "source": "browser_state"},
                                           key_suffix=f"{self.sequence_id}:{self.current_state}")
            intelligence.upsert_edge(self.db, self.target_id, action_key, state_key, "observes_state",
                                     source="browser", confidence="observed")
        return {"ok": True, "type": "ui_action", "eventId": eid, "step": step, "action": action,
                "actionKey": action_key, "state": self.current_state}

    def _emit_storage(self, event: dict[str, Any]) -> dict[str, Any]:
        key = str(event.get("key") or "")
        if not key:
            entries = event.get("entries") if isinstance(event.get("entries"), list) else []
            results = [self._emit_storage({**event, **e}) for e in entries if isinstance(e, dict)]
            return {"ok": True, "type": "storage", "entries": results}
        storage_type = str(event.get("storageType") or event.get("storage_type") or "localStorage")
        raw_value = event.get("value")
        value_hash = str(event.get("valueHash") or "")
        present = bool(event.get("present", raw_value is not None))
        if raw_value is not None and not value_hash:
            value_hash = _sha(raw_value)[:32]
        value_len = int(event.get("length") or (len(str(raw_value)) if raw_value is not None else 0))
        auth_relevant = bool(AUTH_STORAGE_RE.search(key)) or bool(event.get("authRelevant"))
        payload = {"key": key[:200], "storageType": storage_type, "present": present,
                   "valueHash": value_hash, "length": value_len, "authRelevant": auth_relevant}
        eid, step = self._persist("storage", payload, path=self.current_path,
                                  evidence_action_id=event.get("evidenceActionId"))
        sk = self._session_node()
        node_key = self._record_node("browser_storage", key,
                                     {"key": key[:200], "storageType": storage_type, "present": present,
                                      "valueHash": value_hash, "length": value_len,
                                      "authRelevant": auth_relevant, "provenance": "browser_metadata"},
                                     key_suffix=f"{storage_type}:{key}")
        intelligence.upsert_edge(self.db, self.target_id, sk, node_key, "stores_metadata",
                                 properties={"authRelevant": auth_relevant}, source="browser", confidence="observed")
        if auth_relevant:
            # update session auth metadata without any secret value
            with self.db.session() as c:
                row = c.execute("SELECT properties_json FROM app_nodes WHERE target_id=? AND node_key=?",
                                (self.target_id, sk)).fetchone()
            props = _jload(row["properties_json"], {}) if row else {}
            keys = list(props.get("authStorageKeys") or [])
            if key not in keys:
                keys.append(key)
            props["authStorageKeys"] = keys[:20]
            intelligence.upsert_node(self.db, self.target_id, sk, "browser_session", self.sequence_id, props,
                                     source="browser", confidence="observed")
        return {"ok": True, "type": "storage", "eventId": eid, "step": step, "key": key,
                "authRelevant": auth_relevant, "valueHash": value_hash}

    def _emit_session(self, event: dict[str, Any]) -> dict[str, Any]:
        ev_name = str(event.get("sessionEvent") or event.get("name") or "transition")
        if event.get("identity") is not None:
            self.identity = str(event.get("identity") or "")
        authenticated = event.get("authenticated")
        eid, step = self._persist("session",
                                  {"sessionEvent": ev_name, "identity": self.identity,
                                   "authenticated": authenticated if authenticated is not None else bool(self.identity),
                                   "url": event.get("url") or self.current_url,
                                   "storageKeyCount": int(event.get("storageKeyCount") or 0)},
                                  path=self.current_path, evidence_action_id=event.get("evidenceActionId"))
        sk = self._session_node()
        with self.db.session() as c:
            row = c.execute("SELECT properties_json FROM app_nodes WHERE target_id=? AND node_key=?",
                            (self.target_id, sk)).fetchone()
        props = _jload(row["properties_json"], {}) if row else {}
        transitions = list(props.get("transitions") or [])
        transitions.append({"event": ev_name, "identity": self.identity, "step": step,
                            "authenticated": bool(self.identity) if authenticated is None else bool(authenticated)})
        props["transitions"] = transitions[-20:]
        if self.identity:
            props["identity"] = self.identity
        intelligence.upsert_node(self.db, self.target_id, sk, "browser_session", self.sequence_id, props,
                                 source="browser", confidence="observed")
        if self.identity:
            ik = intelligence._node_kind_key("identity", self.identity)
            with self.db.session() as c:
                ex = c.execute("SELECT 1 FROM app_nodes WHERE target_id=? AND node_key=?", (self.target_id, ik)).fetchone()
            if ex is None:
                intelligence.upsert_node(self.db, self.target_id, ik, "identity", self.identity, {},
                                         source="browser", confidence="observed")
            intelligence.upsert_edge(self.db, self.target_id, sk, ik, "active_identity",
                                     properties={"sessionEvent": ev_name, "step": step},
                                     source="browser", confidence="observed")
            intelligence.upsert_edge(self.db, self.target_id, ik, sk, "participates_in_session",
                                     source="browser", confidence="observed")
        return {"ok": True, "type": "session", "eventId": eid, "step": step, "identity": self.identity,
                "sessionEvent": ev_name}

    def _emit_network(self, event: dict[str, Any]) -> dict[str, Any]:
        req = event.get("request") if isinstance(event.get("request"), dict) else {}
        resp = event.get("response") if isinstance(event.get("response"), dict) else {}
        rid = str(event.get("requestId") or req.get("requestId") or resp.get("requestId") or f"req-{self._step}")
        method = str(event.get("method") or req.get("method") or "GET").upper()
        url = str(event.get("url") or req.get("url") or resp.get("url") or "")
        req_ev = {"type": "network_request", "requestId": rid, "method": method, "url": url,
                  "headers": req.get("headers") or event.get("headers") or {},
                  "postData": req.get("postData") if req.get("postData") is not None else event.get("postData"),
                  "evidenceActionId": event.get("evidenceActionId")}
        self._emit_network_request(req_ev)
        resp_ev = {"type": "network_response", "requestId": rid, "method": method, "url": url,
                   "status": resp.get("status") if resp.get("status") is not None else event.get("status"),
                   "headers": resp.get("headers") or event.get("responseHeaders") or {},
                   "body": resp.get("body") if resp.get("body") is not None else event.get("body"),
                   "uiAction": event.get("uiAction"), "uiState": event.get("uiState"),
                   "identity": event.get("identity"), "routeUrl": event.get("routeUrl"),
                   "evidenceActionId": event.get("evidenceActionId")}
        return self._emit_network_response(resp_ev)

    def _emit_network_request(self, event: dict[str, Any]) -> dict[str, Any]:
        req = event.get("request") if isinstance(event.get("request"), dict) else {}
        rid = str(event.get("requestId") or req.get("requestId") or f"req-{self._step}")
        method = str(event.get("method") or req.get("method") or "GET").upper()
        url = str(event.get("url") or req.get("url") or "")
        path, external = _parse_path(url, self.base_url)
        headers = event.get("headers") or req.get("headers") or {}
        post_data = event.get("postData") if event.get("postData") is not None else req.get("postData")
        body_text = ""
        body_obj: Any = None
        if post_data is not None:
            if isinstance(post_data, (dict, list)):
                body_text = json.dumps(_sanitize(post_data), ensure_ascii=False)[:4000]
                body_obj = post_data
            else:
                raw = str(post_data)
                try:
                    parsed = json.loads(raw)
                    body_obj = parsed
                    body_text = _redact_text(json.dumps(_sanitize(parsed), ensure_ascii=False))[:4000]
                except Exception:
                    body_text = _redact_text(raw)[:2000]
        if not external:
            self.pending[rid] = {"requestId": rid, "method": method, "url": url, "path": path,
                                 "headers": _sanitize_headers(headers), "postData": post_data,
                                 "bodyText": body_text, "bodyObj": body_obj, "external": external}
        eid, step = self._persist("network_request", {"requestId": rid, "method": method, "url": url,
                                                      "path": path, "headersRedacted": True,
                                                      "headerNames": sorted(_sanitize_headers(headers).keys()),
                                                      "bodyLength": len(body_text), "external": external},
                                  request_id=rid, method=method, path=path,
                                  evidence_action_id=event.get("evidenceActionId"))
        return {"ok": True, "type": "network_request", "eventId": eid, "step": step,
                "requestId": rid, "external": external, "method": method, "path": path}

    def _emit_network_response(self, event: dict[str, Any]) -> dict[str, Any]:
        rid = str(event.get("requestId") or "")
        pending = self.pending.pop(rid, None) if rid else None
        resp = event.get("response") if isinstance(event.get("response"), dict) else {}
        method = str(event.get("method") or (pending or {}).get("method") or "GET").upper()
        url = str(event.get("url") or (pending or {}).get("url") or event.get("path") or "")
        status_raw = event.get("status") if event.get("status") is not None else resp.get("status")
        try:
            status = int(status_raw) if status_raw is not None else None
        except Exception:
            status = None
        raw_body = event.get("body") if event.get("body") is not None else resp.get("body")
        if raw_body is None:
            raw_body = ""
        body_text = raw_body if isinstance(raw_body, str) else json.dumps(raw_body, ensure_ascii=False)
        body_obj: Any = None
        try:
            body_obj = json.loads(body_text) if body_text.strip() else None
        except Exception:
            try:
                body_obj = json.loads(str(raw_body)) if isinstance(raw_body, (dict, list)) else None
            except Exception:
                body_obj = None
        path, external = _parse_path(url, self.base_url)
        if external or not url:
            eid, step = self._persist("network_response",
                                      {"requestId": rid, "method": method, "url": url, "status": status,
                                       "external": True, "bodyLength": len(body_text)},
                                      request_id=rid, method=method, path=path, status=status,
                                      evidence_action_id=event.get("evidenceActionId"))
            return {"ok": True, "type": "network_response", "eventId": eid, "step": step,
                    "requestId": rid, "external": True, "correlated": bool(pending)}
        if event.get("identity"):
            self.identity = str(event["identity"])
        identity = str(event.get("identity") or self.identity or "")
        ui_state = str(event.get("uiState") or event.get("state") or self.current_state or "")
        ui_action = str(event.get("uiAction") or self.current_action or "")
        route_url = str(event.get("routeUrl") or self.current_url or "")
        request_body = (pending or {}).get("bodyText") or ""
        step = self._step
        rec = relationships.record_browser_step(
            self.db, self.target_id, sequence_id=self.sequence_id, step_index=step,
            ui_action=ui_action, ui_state=ui_state, route_url=route_url, method=method, path=path,
            status=status, identity=identity, request_body=request_body or None,
            response_excerpt=body_text[:8000], evidence_action_id=event.get("evidenceActionId"))
        interaction_id = int(rec["id"])
        eid, _ = self._persist("network_response",
                               {"requestId": rid, "method": method, "url": url, "path": path, "status": status,
                                "headersRedacted": True, "body": body_text[:8000],
                                "requestCorrelated": bool(pending), "identity": identity,
                                "uiAction": ui_action, "uiState": ui_state, "routeUrl": route_url},
                               request_id=rid, method=method, path=path, status=status,
                               interaction_id=interaction_id, evidence_action_id=event.get("evidenceActionId"))
        # graph integration (operation node already ensured by record_interaction)
        sk = self._session_node()
        norm = discovery.normalize_path(path)
        op_key = intelligence._node_kind_key("operation", f"{method} {norm}")
        intelligence.upsert_edge(self.db, self.target_id, sk, op_key, "observed_operation",
                                 properties={"interactionId": interaction_id, "sequenceId": self.sequence_id},
                                 source="browser", confidence="observed")
        # link the most recent frontend_action node to this backend operation
        if ui_action:
            fk = intelligence._node_kind_key("frontend_action", f"{route_url}#{ui_action}")
            intelligence.upsert_node(self.db, self.target_id, fk, "frontend_action", ui_action,
                                     {"routeUrl": route_url, "sequenceId": self.sequence_id},
                                     source="browser", confidence="observed")
            intelligence.upsert_edge(self.db, self.target_id, fk, op_key, "calls_backend",
                                     properties={"sequenceId": self.sequence_id, "interactionId": interaction_id,
                                                 "uiState": ui_state},
                                     source="browser", confidence="observed")
        # resource identifiers -> object node with sampleIds for later plan context
        ids = _extract_ids(path, body_obj)
        if ids:
            obj_key = intelligence._node_kind_key("object", f"browser:{norm}")
            existing = next((n for n in intelligence.graph_payload(self.db, self.target_id)["nodes"] if n["key"] == obj_key), None)
            props = dict((existing or {}).get("properties") or {})
            ids_merged = {**(props.get("sampleIds") or {}), **ids}
            props.update({"sampleIds": ids_merged, "resourcePath": norm, "observedSource": "browser",
                          "lastInteractionId": interaction_id})
            boundary = _boundary_fields(body_obj)
            if boundary:
                props["observedBoundaryFields"] = boundary
            tenant_obs, owner_obs = discovery.extract_boundary_metadata(body_obj)
            if tenant_obs:
                props["tenant"] = tenant_obs
            if owner_obs:
                props["owner"] = owner_obs
            state_obs = discovery.extract_observed_state(body_obj)
            if state_obs:
                props["observedState"] = state_obs
                props["state"] = {x["field"]: x["value"] for x in state_obs}
            props["observedSource"] = "browser"
            props["resourcePath"] = norm
            props.setdefault("resource", norm.strip("/").split("/")[-1] if norm.strip("/") else "root")
            intelligence.upsert_node(self.db, self.target_id, obj_key, "object", norm, props,
                                     source="browser", confidence="observed")
            intelligence.upsert_edge(self.db, self.target_id, op_key, obj_key, "browser_observed_object",
                                     properties={"interactionId": interaction_id, "sequenceId": self.sequence_id},
                                     source="browser", confidence="observed")
        sensitive = _sensitive_fields(body_obj)
        for field in sensitive:
            skey = intelligence._node_kind_key("sensitive_data", field)
            intelligence.upsert_node(self.db, self.target_id, skey, "sensitive_data", field,
                                     {"field": field, "observedIn": "browser_response"}, source="browser", confidence="observed")
            intelligence.upsert_edge(self.db, self.target_id, op_key, skey, "exposes_sensitive_data",
                                     properties={"interactionId": interaction_id},
                                     source="browser", confidence="observed")
        result = {"ok": True, "type": "network_response", "eventId": eid, "interactionId": interaction_id,
                  "requestId": rid, "method": method, "path": path, "normalizedPath": norm, "status": status,
                  "correlated": bool(pending), "identity": identity, "ids": ids,
                  "sessionKey": sk, "operationKey": op_key}
        self.processed.append(result)
        return result

    def finalize(self, *, analyze: bool = True) -> dict[str, Any]:
        sk = self._session_node()
        workflows = relationships.mine_browser_workflows(self.db, self.target_id)
        rel = relationships.discover_relationships(self.db, self.target_id)
        investigations_generated = 0
        if analyze:
            intelligence.generate_invariants(self.db, self.target_id)
            before = {i["id"] for i in intelligence.list_investigations(self.db, self.target_id)}
            intelligence.generate_investigations(self.db, self.target_id)
            after = intelligence.list_investigations(self.db, self.target_id)
            investigations_generated = sum(1 for i in after if i["id"] not in before)
        with self.db.session() as c:
            events = c.execute("SELECT COUNT(*) AS n FROM browser_events WHERE target_id=? AND sequence_id=?",
                               (self.target_id, self.sequence_id)).fetchone()["n"]
            ints = c.execute("SELECT COUNT(*) AS n FROM app_interactions WHERE target_id=? AND sequence_id=?",
                             (self.target_id, self.sequence_id)).fetchone()["n"]
        return {"sequenceId": self.sequence_id, "sessionKey": sk, "events": int(events),
                "interactions": int(ints), "workflowsMined": workflows["workflowsMined"],
                "workflows": workflows["workflows"], "relationshipsEdgesAdded": rel["edgesAdded"],
                "investigationsGenerated": investigations_generated, "analyzed": bool(analyze)}


def ingest_browser_events(db: Database, target_id: str, events: list[dict[str, Any]], *,
                          sequence_id: str = "", identity: str = "", base_url: str = "",
                          analyze: bool = True, source: str = "browser",
                          evidence_action_id: int | None = None,
                          existing_observer: BrowserObserver | None = None) -> dict[str, Any]:
    """Ingest externally collected (Playwright/CDP) browser events through the same observer pipeline."""
    events = [e for e in (events or []) if isinstance(e, dict)]
    if not sequence_id:
        for e in events:
            if e.get("sequenceId"):
                sequence_id = str(e["sequenceId"]); break
    if not sequence_id:
        fingerprint = json.dumps(events[:3], sort_keys=True, default=str) + target_id
        sequence_id = "browser-" + hashlib.sha1(fingerprint.encode()).hexdigest()[:10]
    observer = existing_observer or BrowserObserver(
        db, target_id, sequence_id, identity=identity, base_url=base_url, source=source,
        evidence_action_id=evidence_action_id)
    results = [observer.emit(e) for e in events]
    ok_count = sum(1 for r in results if r.get("ok"))
    final = observer.finalize(analyze=analyze)
    return {"targetId": target_id, "sequenceId": observer.sequence_id, "eventsProcessed": len(results),
            "eventsAccepted": ok_count, "interactionsRecorded": final["interactions"],
            "workflowsMined": final["workflowsMined"], "result": final,
            "eventResults": results}


# --------------------------------------------------------------------------- raw CDP WebSocket client
class CDPError(RuntimeError):
    pass


def _masked_frame(opcode: int, payload: bytes) -> bytes:
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header += struct.pack("!H", n)
    else:
        header.append(0x80 | 127)
        header += struct.pack("!Q", n)
    mask = os.urandom(4)
    header += mask
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(header) + masked


class CDPConnection:
    """Minimal RFC6455 WebSocket client sufficient for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, on_event: Callable[[str, dict[str, Any]], None] | None = None,
                 timeout: float = 10.0):
        self.ws_url = ws_url
        self.on_event = on_event
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self._buf = b""
        self._id = 0

    def connect(self) -> "CDPConnection":
        u = urlsplit(self.ws_url)
        if u.scheme not in ("ws", "wss") or not u.hostname:
            raise CDPError(f"invalid CDP websocket URL: {self.ws_url}")
        port = u.port or (443 if u.scheme == "wss" else 80)
        raw = socket.create_connection((u.hostname, port), self.timeout)
        if u.scheme == "wss":
            raw = ssl.create_default_context().wrap_socket(raw, server_hostname=u.hostname)
        self.sock = raw
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET {path} HTTP/1.1\r\nHost: {u.hostname}:{port}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(req.encode())
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise CDPError("connection closed during WebSocket handshake")
            data += chunk
            if len(data) > 65536:
                raise CDPError("WebSocket handshake too large")
        head, rest = data.split(b"\r\n\r\n", 1)
        self._buf = rest
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise CDPError(f"WebSocket upgrade rejected: {head[:200]!r}")
        return self

    def _read_exact(self, n: int) -> bytes:
        assert self.sock is not None
        while len(self._buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise CDPError("WebSocket connection closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        assert self.sock is not None
        self.sock.sendall(_masked_frame(opcode, payload))

    def _recv_message(self) -> str:
        fragments: list[bytes] = []
        while True:
            h = self._read_exact(2)
            b0, b1 = h[0], h[1]
            fin = bool(b0 & 0x80)
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            ln = b1 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", self._read_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", self._read_exact(8))[0]
            if ln > 64 * 1024 * 1024:
                raise CDPError("WebSocket frame too large")
            mask = self._read_exact(4) if masked else None
            payload = self._read_exact(ln)
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x9:  # ping
                self._send_frame(0xA, payload); continue
            if opcode == 0xA:
                continue
            if opcode == 0x8:
                raise CDPError("WebSocket closed by peer")
            if opcode in (0x1, 0x2):
                fragments = [payload]
            elif opcode == 0x0:
                fragments.append(payload)
            elif opcode in (0x3, 0x4, 0x5, 0x6, 0x7):
                continue
            if fin:
                return b"".join(fragments).decode("utf-8", errors="replace")

    def _dispatch(self, text: str, expected_id: int | None = None) -> dict[str, Any] | None:
        try:
            msg = json.loads(text)
        except Exception:
            return None
        if "id" in msg and expected_id is not None and msg["id"] == expected_id:
            return msg
        if "method" in msg and self.on_event:
            try:
                self.on_event(str(msg["method"]), msg.get("params") or {})
            except Exception:
                pass
        return None

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._id += 1
        rid = self._id
        self._send_frame(0x1, json.dumps({"id": rid, "method": method, "params": params or {}}).encode())
        while True:
            text = self._recv_message()
            msg = self._dispatch(text, expected_id=rid)
            if msg is None:
                continue
            if "error" in msg:
                raise CDPError(f"{method}: {msg['error']}")
            return msg.get("result") or {}

    def pump(self, duration: float = 0.5) -> int:
        """Process CDP events for up to duration seconds. Returns number of messages handled."""
        assert self.sock is not None
        end = time.monotonic() + max(0.0, duration)
        handled = 0
        while self._buf or time.monotonic() < end:
            if not self._buf:
                timeout = max(0.0, end - time.monotonic())
                if timeout <= 0:
                    break
                ready, _, _ = select.select([self.sock], [], [], min(timeout, 0.1))
                if not ready:
                    continue
            self.sock.settimeout(2.0)
            text = self._recv_message()
            self._dispatch(text)
            handled += 1
        return handled

    def close(self) -> None:
        if self.sock is not None:
            try:
                self._send_frame(0x8, b"")
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


def _resolve_cdp_ws(cdp_url: str, timeout: float = 5.0) -> str:
    if cdp_url.startswith("ws://") or cdp_url.startswith("wss://"):
        return cdp_url
    base = cdp_url.rstrip("/")
    try:
        with urllib.request.urlopen(base + "/json/list", timeout=timeout) as r:
            targets = json.loads(r.read().decode("utf-8", "replace"))
        for t in targets if isinstance(targets, list) else []:
            if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                return str(t["webSocketDebuggerUrl"])
    except Exception:
        pass
    # ask Chrome to open a new page target (modern Chrome requires PUT)
    try:
        req = urllib.request.Request(base + "/json/new?about:blank", method="PUT")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            t = json.loads(r.read().decode("utf-8", "replace"))
        if isinstance(t, dict) and t.get("webSocketDebuggerUrl"):
            return str(t["webSocketDebuggerUrl"])
    except Exception as exc:
        raise CDPError(f"could not discover CDP page target at {cdp_url}: {type(exc).__name__}") from exc
    raise CDPError(f"no debuggable page target at {cdp_url}")


class CDPBrowserAdapter:
    """Drives a Chrome/Chromium page over CDP and routes observations into BrowserObserver."""

    def __init__(self, observer: BrowserObserver, cdp_url: str, *, base_url: str = ""):
        self.observer = observer
        self.base_url = base_url.rstrip("/")
        self.ws_url = _resolve_cdp_ws(cdp_url)
        self.requests: dict[str, dict[str, Any]] = {}
        self.responses: dict[str, dict[str, Any]] = {}
        self.failed: dict[str, str] = {}
        self.ready: list[str] = []
        self._handled_ready: set[str] = set()
        self.conn = CDPConnection(self.ws_url, on_event=self._on_event).connect()
        observer.driver = self
        self.conn.call("Page.enable")
        self.conn.call("Network.enable")
        self.conn.call("Runtime.enable")

    def _on_event(self, method: str, params: dict[str, Any]) -> None:
        if method == "Network.requestWillBeSent":
            req = params.get("request") or {}
            rid = str(params.get("requestId") or "")
            self.requests[rid] = {"url": req.get("url") or "", "method": req.get("method") or "GET",
                                  "headers": req.get("headers") or {}, "postData": req.get("postData")}
            self.observer.emit({"type": "network_request", "requestId": rid, "method": req.get("method") or "GET",
                                "url": req.get("url") or "", "headers": req.get("headers") or {},
                                "postData": req.get("postData")})
        elif method == "Network.responseReceived":
            rid = str(params.get("requestId") or "")
            resp = params.get("response") or {}
            self.responses[rid] = {"status": resp.get("status"), "headers": resp.get("headers") or {},
                                   "mimeType": resp.get("mimeType") or "", "url": resp.get("url") or ""}
        elif method == "Network.loadingFinished":
            rid = str(params.get("requestId") or "")
            if rid in self.responses and rid not in self._handled_ready:
                self.ready.append(rid)
        elif method == "Network.loadingFailed":
            rid = str(params.get("requestId") or "")
            self.failed[rid] = str(params.get("errorText") or "loadingFailed")
            if rid not in self._handled_ready:
                self.ready.append(rid)
        elif method == "Page.frameNavigated":
            frame = params.get("frame") or {}
            if not frame.get("parentId"):
                self.observer.emit({"type": "navigation", "url": frame.get("url") or "",
                                    "eventName": "frameNavigated"})

    def flush_responses(self) -> list[dict[str, Any]]:
        emitted: list[dict[str, Any]] = []
        # include responses that were received but never got loadingFinished before a timeout
        pending_ready = [rid for rid in self.ready if rid not in self._handled_ready]
        for rid in list(self.responses.keys()):
            if rid not in pending_ready and rid not in self._handled_ready:
                pending_ready.append(rid)
        for rid in pending_ready:
            self._handled_ready.add(rid)
            req = self.requests.get(rid) or {}
            resp = self.responses.get(rid) or {}
            if rid in self.failed and not resp:
                res = self.observer.emit({"type": "network_response", "requestId": rid,
                                          "method": req.get("method") or "GET", "url": req.get("url") or "",
                                          "status": None, "body": "", "error": self.failed[rid]})
                emitted.append(res); continue
            body = ""
            try:
                got = self.conn.call("Network.getResponseBody", {"requestId": rid})
                body = str(got.get("body") or "")
                if got.get("base64Encoded"):
                    try:
                        body = base64.b64decode(body).decode("utf-8", "replace")
                    except Exception:
                        pass
            except Exception:
                body = ""
            res = self.observer.emit({"type": "network_response", "requestId": rid,
                                      "method": req.get("method") or "GET",
                                      "url": req.get("url") or resp.get("url") or "",
                                      "status": resp.get("status"), "headers": resp.get("headers") or {},
                                      "body": body})
            emitted.append(res)
        return emitted

    def _evaluate(self, expression: str, *, await_promise: bool = False) -> Any:
        try:
            res = self.conn.call("Runtime.evaluate", {"expression": expression, "returnByValue": True,
                                                      "awaitPromise": await_promise})
            return (res.get("result") or {}).get("value")
        except CDPError:
            return None

    def navigate(self, url: str, *, wait: float = 0.8, state: str = "") -> dict[str, Any]:
        if url.startswith("/"):
            url = self.base_url + url
        self.conn.call("Page.navigate", {"url": url})
        self.conn.pump(wait)
        if state:
            self.observer.emit({"type": "ui_action", "action": "state_snapshot", "state": state})
        emitted = self.flush_responses()
        return {"url": url, "responses": len(emitted)}

    def click(self, selector: str, *, wait: float = 0.6, state: str = "") -> dict[str, Any]:
        self.observer.emit({"type": "ui_action", "action": "click", "selector": selector,
                            "state": state or None})
        sel = json.dumps(selector)
        js = ("(() => { const el = document.querySelector(" + sel + "); if (!el) return false; "
              "el.click(); return true; })()")
        clicked = self._evaluate(js)
        self.conn.pump(wait)
        emitted = self.flush_responses()
        return {"selector": selector, "clicked": bool(clicked), "responses": len(emitted)}

    def fill(self, selector: str, value: str, *, field_name: str = "") -> dict[str, Any]:
        sel = json.dumps(selector)
        val = json.dumps(str(value))
        js = ("(() => { const el = document.querySelector(" + sel + "); if (!el) return false; "
              "el.focus(); el.value = " + val + "; el.dispatchEvent(new Event('input', {bubbles:true})); "
              "el.dispatchEvent(new Event('change', {bubbles:true})); return true; })()")
        filled = self._evaluate(js)
        self.observer.emit({"type": "ui_action", "action": "fill", "selector": selector,
                            "fields": {field_name or selector: str(value)}})
        return {"selector": selector, "filled": bool(filled)}

    def submit(self, selector: str, *, wait: float = 0.7) -> dict[str, Any]:
        self.observer.emit({"type": "ui_action", "action": "submit", "selector": selector, "form": selector})
        sel = json.dumps(selector)
        js = ("(() => { const el = document.querySelector(" + sel + "); if (!el) return false; "
              "if (el.requestSubmit) { el.requestSubmit(); } else { el.submit(); } return true; })()")
        submitted = self._evaluate(js)
        self.conn.pump(wait)
        emitted = self.flush_responses()
        return {"selector": selector, "submitted": bool(submitted), "responses": len(emitted)}

    def snapshot_state(self, state: str) -> dict[str, Any]:
        return self.observer.emit({"type": "ui_action", "action": "state_snapshot", "state": state})

    def capture_storage(self) -> dict[str, Any]:
        js = ("(() => { const out = []; for (const [store, type] of [[localStorage,'localStorage'],[sessionStorage,'sessionStorage']]) { "
              "try { for (let i=0;i<store.length;i++) { const k=store.key(i); out.push({storageType:type,key:k,value:store.getItem(k)}); } } catch(e) {} } "
              "try { (document.cookie || '').split(';').forEach(part => { const i=part.indexOf('='); if (i>0) "
              "out.push({storageType:'cookie', key:part.slice(0,i).trim(), value:part.slice(i+1).trim()}); }); } catch(e) {} return out; })()")
        entries = self._evaluate(js)
        entries = entries if isinstance(entries, list) else []
        return self.observer.emit({"type": "storage", "entries": entries})

    def run_actions(self, actions: list[dict[str, Any]]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for action in actions or []:
            if not isinstance(action, dict):
                continue
            kind = str(action.get("type") or action.get("action") or "").lower()
            if kind in ("navigate", "goto"):
                results.append(self.navigate(str(action.get("url") or "/"), state=str(action.get("state") or "")))
            elif kind == "click":
                results.append(self.click(str(action.get("selector") or ""), state=str(action.get("state") or "")))
            elif kind == "fill":
                results.append(self.fill(str(action.get("selector") or ""), str(action.get("value") or ""),
                                         field_name=str(action.get("field") or action.get("name") or "")))
            elif kind in ("submit", "form"):
                results.append(self.submit(str(action.get("selector") or "form")))
            elif kind in ("state", "snapshot", "snapshot_state"):
                results.append(self.snapshot_state(str(action.get("state") or action.get("label") or "")))
            elif kind in ("storage", "capture_storage"):
                results.append(self.capture_storage())
            elif kind == "wait":
                self.conn.pump(float(action.get("seconds") or 0.5))
                results.append({"waited": float(action.get("seconds") or 0.5)})
            else:
                results.append({"skipped": kind})
        return results

    def close(self) -> None:
        self.conn.close()


def run_cdp_capture(db: Database, target_id: str, *, cdp_url: str, base_url: str,
                    actions: list[dict[str, Any]], sequence_id: str, identity: str = "",
                    analyze: bool = True, evidence_action_id: int | None = None,
                    capture_storage: bool = True) -> dict[str, Any]:
    """Live CDP session -> integrated BrowserObserver -> graph/workflows/investigations."""
    observer = BrowserObserver(db, target_id, sequence_id, identity=identity, base_url=base_url,
                               evidence_action_id=evidence_action_id)
    adapter = CDPBrowserAdapter(observer, cdp_url, base_url=base_url)
    action_results: list[dict[str, Any]] = []
    error = ""
    try:
        action_results = adapter.run_actions(actions)
        if capture_storage:
            action_results.append(adapter.capture_storage())
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"[:400]
    finally:
        try:
            adapter.flush_responses()
        except Exception:
            pass
        adapter.close()
    final = observer.finalize(analyze=analyze)
    return {"targetId": target_id, "sequenceId": observer.sequence_id, "mode": "cdp",
            "actions": action_results, "error": error, **final}
