#!/usr/bin/env python3
"""
MITM Studio - a local web console for mitmproxy.

- Runs mitmproxy (DumpMaster) in a background asyncio thread.
- Persists flows into the same SQLite DB used by mitmproxy-mcp,
  so MCP tools can analyse anything captured here.
- Serves a single-page UI + JSON API + SSE live stream on 127.0.0.1:8082.
"""

from __future__ import annotations

import argparse
import asyncio
import fcntl
import json
import os
import queue
import re
import socket
import sqlite3
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from mitmproxy import http, options
from mitmproxy.tools.dump import DumpMaster

import analyzer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MITM_HOME = os.environ.get("MITM_STUDIO_HOME", BASE_DIR)
DB_PATH = os.environ.get("MITM_DB", os.path.join(MITM_HOME, "mitm_mcp_traffic.db"))
CA_PATH = os.environ.get(
    "MITM_CA_PATH", os.path.expanduser("~/.mitmproxy/mitmproxy-ca-cert.cer")
)
RULES_PATH = os.path.join(MITM_HOME, "mitm_studio_rules.json")
SCOPE_PATH = os.path.join(MITM_HOME, "mitm_studio_scope.json")
MODE_PATH = os.path.join(MITM_HOME, "mitm_studio_mode.json")
LOCK_PATH = os.environ.get("MITM_STUDIO_LOCK", os.path.join(MITM_HOME, "mitm_studio.lock"))
MAX_BODY = 2 * 1024 * 1024

SCHEMA = """
CREATE TABLE IF NOT EXISTS flows (
    id TEXT PRIMARY KEY,
    url TEXT,
    method TEXT,
    status_code INTEGER,
    request_headers TEXT,
    request_body TEXT,
    response_headers TEXT,
    response_body TEXT,
    timestamp REAL,
    size INTEGER
)
"""

META_SCHEMA = """
CREATE TABLE IF NOT EXISTS flow_meta (
    flow_id TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'open',
    steps TEXT NOT NULL DEFAULT '{}',
    notes TEXT NOT NULL DEFAULT '',
    actions TEXT NOT NULL DEFAULT '[]',
    updated REAL
)
"""

ANALYSIS_SCHEMA = """
CREATE TABLE IF NOT EXISTS flow_analysis (
    flow_id TEXT PRIMARY KEY,
    json TEXT NOT NULL,
    risk TEXT NOT NULL DEFAULT 'none',
    feature TEXT NOT NULL DEFAULT '',
    updated REAL
)
"""

STEPS = ["review", "inspect", "test", "verify"]
WF_STATUSES = ("open", "doing", "blocked", "done")


# --------------------------------------------------------------------------- #
# database
# --------------------------------------------------------------------------- #
class Store:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(path, check_same_thread=False, timeout=15)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute(SCHEMA)
        self.conn.execute(META_SCHEMA)
        self.conn.execute(ANALYSIS_SCHEMA)
        for col, typ in (("duration", "REAL"), ("error", "TEXT"), ("content_type", "TEXT")):
            try:
                self.conn.execute(f"ALTER TABLE flows ADD COLUMN {col} {typ}")
            except sqlite3.OperationalError:
                pass
        self.conn.commit()

    def upsert(self, row: dict):
        with self.lock:
            self.conn.execute(
                """INSERT INTO flows
                   (id,url,method,status_code,request_headers,request_body,
                    response_headers,response_body,timestamp,size,duration,error,content_type)
                   VALUES (:id,:url,:method,:status_code,:request_headers,:request_body,
                           :response_headers,:response_body,:timestamp,:size,:duration,:error,:content_type)
                   ON CONFLICT(id) DO UPDATE SET
                     status_code=excluded.status_code,
                     response_headers=excluded.response_headers,
                     response_body=excluded.response_body,
                     size=excluded.size,
                     duration=excluded.duration,
                     error=excluded.error,
                     content_type=excluded.content_type""",
                row,
            )
            self.conn.commit()

    def delete(self, flow_id: str):
        with self.lock:
            self.conn.execute("DELETE FROM flows WHERE id=?", (flow_id,))
            self.conn.execute("DELETE FROM flow_meta WHERE flow_id=?", (flow_id,))
            self.conn.execute("DELETE FROM flow_analysis WHERE flow_id=?", (flow_id,))
            self.conn.commit()

    def clear(self):
        with self.lock:
            self.conn.execute("DELETE FROM flows")
            self.conn.execute("DELETE FROM flow_meta")
            self.conn.execute("DELETE FROM flow_analysis")
            self.conn.commit()

    def get(self, flow_id: str):
        with self.lock:
            cur = self.conn.execute("SELECT * FROM flows WHERE id=?", (flow_id,))
            row = cur.fetchone()
        return dict(row) if row else None

    def all_rows(self, limit: int = 5000):
        with self.lock:
            cur = self.conn.execute(
                "SELECT * FROM flows ORDER BY timestamp ASC LIMIT ?", (limit,)
            )
            return [dict(r) for r in cur.fetchall()]

    # ---- per-request analysis ------------------------------------------- #
    def set_analysis(self, flow_id: str, analysis: dict):
        risk = str(analysis.get("risk") or "none")
        feature = str(analysis.get("feature") or "")[:200]
        with self.lock:
            self.conn.execute(
                """INSERT INTO flow_analysis (flow_id,json,risk,feature,updated)
                   VALUES (?,?,?,?,?)
                   ON CONFLICT(flow_id) DO UPDATE SET
                     json=excluded.json, risk=excluded.risk,
                     feature=excluded.feature, updated=excluded.updated""",
                (flow_id, json.dumps(analysis), risk, feature, time.time()),
            )
            self.conn.commit()

    def get_analysis(self, flow_id: str):
        with self.lock:
            row = self.conn.execute(
                "SELECT json FROM flow_analysis WHERE flow_id=?", (flow_id,)
            ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row["json"])
        except Exception:
            return None

    # ---- workflow metadata ---------------------------------------------- #
    @staticmethod
    def _meta_row(row) -> dict:
        if not row:
            steps = {k: False for k in STEPS}
            status, notes, actions, updated = "open", "", [], None
        else:
            try:
                steps_raw = json.loads(row["steps"] or "{}")
            except Exception:
                steps_raw = {}
            steps = {k: bool(steps_raw.get(k)) for k in STEPS}
            try:
                actions = json.loads(row["actions"] or "[]")
            except Exception:
                actions = []
            status = row["status"] if row["status"] in WF_STATUSES else "open"
            notes = row["notes"] or ""
            updated = row["updated"]
        done = sum(1 for v in steps.values() if v)
        return {
            "status": status,
            "steps": steps,
            "progress": done / len(STEPS),
            "done_steps": done,
            "total_steps": len(STEPS),
            "notes": notes,
            "actions": actions,
            "updated": updated,
        }

    def get_meta(self, flow_id: str) -> dict:
        with self.lock:
            row = self.conn.execute(
                "SELECT * FROM flow_meta WHERE flow_id=?", (flow_id,)
            ).fetchone()
        return self._meta_row(row)

    def update_meta(self, flow_id: str, patch: dict, action: dict | None = None) -> dict:
        meta = self.get_meta(flow_id)
        status = patch.get("status", meta["status"])
        if status not in WF_STATUSES:
            status = meta["status"]
        steps = dict(meta["steps"])
        if isinstance(patch.get("steps"), dict):
            for k, v in patch["steps"].items():
                if k in steps:
                    steps[k] = bool(v)
        notes = meta["notes"]
        if "notes" in patch and isinstance(patch["notes"], str):
            notes = patch["notes"][:20000]
        actions = list(meta["actions"])
        if action:
            actions.append(action)
        actions = actions[-60:]
        now = time.time()
        with self.lock:
            self.conn.execute(
                """INSERT INTO flow_meta (flow_id,status,steps,notes,actions,updated)
                   VALUES (?,?,?,?,?,?)
                   ON CONFLICT(flow_id) DO UPDATE SET
                     status=excluded.status, steps=excluded.steps,
                     notes=excluded.notes, actions=excluded.actions,
                     updated=excluded.updated""",
                (flow_id, status, json.dumps(steps), notes, json.dumps(actions), now),
            )
            self.conn.commit()
        out = self.get_meta(flow_id)
        return out

    def list(self, limit: int = 500):
        with self.lock:
            cur = self.conn.execute(
                "SELECT f.id,f.url,f.method,f.status_code,f.timestamp,f.size,f.duration,"
                "f.error,f.content_type,m.status AS wf_status,m.steps AS wf_steps,"
                "a.risk AS risk,a.feature AS feature "
                "FROM flows f LEFT JOIN flow_meta m ON m.flow_id=f.id "
                "LEFT JOIN flow_analysis a ON a.flow_id=f.id "
                "ORDER BY f.timestamp DESC LIMIT ?",
                (limit,),
            )
            rows = [dict(r) for r in cur.fetchall()]
        for r in rows:
            u = urlparse(r.get("url") or "")
            r["host"] = u.netloc
            r["path"] = u.path + (("?" + u.query) if u.query else "")
            r["scheme"] = u.scheme
            r["status"] = r.get("status_code")
            r["risk"] = r.get("risk") or ""
            r["feature"] = r.get("feature") or ""
            try:
                steps_raw = json.loads(r.pop("wf_steps") or "{}")
            except Exception:
                steps_raw = {}
            done = sum(1 for k in STEPS if steps_raw.get(k))
            r["wf_status"] = r.get("wf_status") or "open"
            r["wf_progress"] = done / len(STEPS)
            r["wf_done"] = done
        return rows

    def stats(self):
        with self.lock:
            n, total, errors = self.conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(size),0), "
                "COALESCE(SUM(CASE WHEN status_code>=400 OR error IS NOT NULL THEN 1 ELSE 0 END),0) "
                "FROM flows"
            ).fetchone()
            done = self.conn.execute(
                "SELECT COUNT(*) FROM flow_meta WHERE status='done'"
            ).fetchone()[0]
            blocked = self.conn.execute(
                "SELECT COUNT(*) FROM flow_meta WHERE status='blocked'"
            ).fetchone()[0]
            analyzed = self.conn.execute(
                "SELECT COUNT(*) FROM flow_analysis"
            ).fetchone()[0]
        return {
            "flows": n,
            "bytes": total,
            "errors": errors,
            "done": done,
            "blocked": blocked,
            "analyzed": analyzed,
        }


# --------------------------------------------------------------------------- #
# event bus (SSE)
# --------------------------------------------------------------------------- #
class Bus:
    def __init__(self):
        self.subs: list[queue.Queue] = []
        self.lock = threading.Lock()

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=2000)
        with self.lock:
            self.subs.append(q)
        return q

    def unsubscribe(self, q: queue.Queue):
        with self.lock:
            if q in self.subs:
                self.subs.remove(q)

    def publish(self, msg: dict):
        with self.lock:
            for q in list(self.subs):
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    pass


# --------------------------------------------------------------------------- #
# mitmproxy addon
# --------------------------------------------------------------------------- #
def _text(body: bytes | None) -> str | None:
    if not body:
        return None
    if len(body) > MAX_BODY:
        body = body[:MAX_BODY]
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _pairs(headers) -> list:
    try:
        return [[k, v] for k, v in headers.items(multi=True)]
    except Exception:
        return [[k, v] for k, v in headers.items()]


class Addon:
    def __init__(self, app: "App"):
        self.app = app

    def request(self, flow: http.HTTPFlow):
        try:
            # Rules are explicit user intent, so apply them even outside the
            # capture scope. Only recording/tagging stays scope-gated.
            self.app.apply_request_rules(flow)
            if not self.app.scope_match(flow.request.pretty_url):
                self.app.skipped += 1
                return
            self.app.tag_h1(flow)
            self.app.record(flow)
        except Exception:
            traceback.print_exc()

    def response(self, flow: http.HTTPFlow):
        try:
            # Apply rewrite rules before the scope gate so response bodies can
            # be edited for any host the user targets.
            self.app.apply_response_rules(flow)
            if not self.app.scope_match(flow.request.pretty_url):
                return
            self.app.record(flow)
        except Exception:
            traceback.print_exc()

    def error(self, flow: http.HTTPFlow):
        try:
            if not self.app.scope_match(flow.request.pretty_url):
                return
            self.app.record(flow, error=flow.error.msg if flow.error else "error")
        except Exception:
            traceback.print_exc()


# --------------------------------------------------------------------------- #
# application
# --------------------------------------------------------------------------- #
class App:
    def __init__(self, listen_port: int = 8080):
        self.store = Store(DB_PATH)
        self.bus = Bus()
        self.listen_port = listen_port
        self.capture = True
        self.rules: list[dict] = []
        self._rule_seq = 0
        self.skipped = 0
        self.scope = {
            "enabled": False,
            "hosts": [],
            "h1": "",
        }
        # Mode is per client. The browser console and the MCP agent each have
        # their own read-only flag; one must never flip the other.
        self.modes = {"agent": "agent", "web": "manual"}
        self.lock = threading.Lock()

        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._loop_forever, daemon=True)
        self.thread.start()

        self.master: DumpMaster | None = None
        self.proxy_task = None
        self.running = False
        self.start_error: str | None = None
        self._load_rules()
        self._load_scope()
        self._load_mode()

    def _loop_forever(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    # ---- rules ----------------------------------------------------------- #
    def _load_rules(self):
        try:
            with open(RULES_PATH, "r", encoding="utf-8") as f:
                self.rules = json.load(f)
            self._rule_seq = max([int(r.get("seq", 0)) for r in self.rules] or [0])
        except Exception:
            self.rules = []

    def _save_rules(self):
        try:
            with open(RULES_PATH, "w", encoding="utf-8") as f:
                json.dump(self.rules, f, indent=2)
        except Exception:
            traceback.print_exc()

    # ---- capture scope ---------------------------------------------------- #
    def _load_scope(self):
        try:
            with open(SCOPE_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                self.scope["enabled"] = bool(data.get("enabled", True))
                hosts = data.get("hosts")
                if isinstance(hosts, list):
                    self.scope["hosts"] = [str(h).strip() for h in hosts if str(h).strip()]
                self.scope["h1"] = str(data.get("h1") or "")
        except Exception:
            pass

    def _save_scope(self):
        try:
            with open(SCOPE_PATH, "w", encoding="utf-8") as f:
                json.dump(self.scope, f, indent=2)
        except Exception:
            traceback.print_exc()

    def scope_match(self, url: str) -> bool:
        """True when the URL is inside the configured capture/test scope."""
        if not self.scope.get("enabled", True):
            return True
        hosts = self.scope.get("hosts") or []
        if not hosts:
            return True
        u = urlparse(url)
        host = (u.hostname or "").lower()
        path = u.path or "/"
        for raw in hosts:
            entry = str(raw).strip().lower()
            if not entry:
                continue
            if "://" in entry:
                entry = entry.split("://", 1)[1]
            entry = entry.split("#", 1)[0]
            if "/" in entry:
                eh, ep = entry.split("/", 1)
                ep = "/" + ep
            else:
                eh, ep = entry, ""
            eh = eh.split(":", 1)[0].strip()
            if eh.startswith("*."):
                base = eh[2:]
                if not (host == base or host.endswith("." + base)):
                    continue
            elif not (host == eh or host.endswith("." + eh)):
                continue
            if ep and not (path == ep or path.startswith(ep.rstrip("/") + "/")):
                continue
            return True
        return False

    def tag_h1(self, flow: http.HTTPFlow):
        """Append the HackerOne researcher tag required by the VDP policy."""
        if not self.scope.get("enabled", True):
            return
        handle = (self.scope.get("h1") or "").strip()
        if not handle:
            return
        if handle.lower().startswith("h1:"):
            handle = handle[3:].strip()
        if not handle:
            return
        ua = flow.request.headers.get("user-agent", "")
        if "h1:" in ua.lower():
            return
        flow.request.headers["User-Agent"] = (ua + " " if ua else "") + "h1:" + handle

    def set_scope(self, patch: dict) -> dict:
        with self.lock:
            if "enabled" in patch:
                self.scope["enabled"] = bool(patch["enabled"])
            if isinstance(patch.get("hosts"), list):
                self.scope["hosts"] = [
                    str(h).strip() for h in patch["hosts"] if str(h).strip()
                ]
            if isinstance(patch.get("h1"), str):
                self.scope["h1"] = patch["h1"].strip()
            self._save_scope()
        out = self.scope_info()
        self.bus.publish({"type": "scope", "scope": out})
        return out

    def scope_info(self) -> dict:
        return {
            "enabled": bool(self.scope.get("enabled", True)),
            "hosts": list(self.scope.get("hosts") or []),
            "h1": self.scope.get("h1") or "",
            "skipped": self.skipped,
        }

    # ---- agent / manual mode --------------------------------------------- #
    # The MCP agent and the browser are separate clients with separate modes.
    # Legacy {"mode": ...} files are ignored on purpose: the browser starts in
    # Manual and the agent starts read-only until it explicitly changes mode.
    def _load_mode(self):
        try:
            with open(MODE_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
            modes = data.get("modes") if isinstance(data, dict) else None
            if isinstance(modes, dict):
                for client in ("agent", "web"):
                    if modes.get(client) in ("agent", "manual"):
                        self.modes[client] = modes[client]
        except Exception:
            pass

    def _save_mode(self):
        try:
            with open(MODE_PATH, "w", encoding="utf-8") as f:
                json.dump({"modes": self.modes}, f)
        except Exception:
            traceback.print_exc()

    def mode_for(self, client: str = "web") -> str:
        return self.modes.get(client, self.modes["web"])

    def mode_info(self, client: str = "web") -> dict:
        mode = self.mode_for(client)
        return {
            "client": client,
            "mode": mode,
            "read_only": mode == "agent",
            "label": "Agent" if mode == "agent" else "Manual",
            "blocked": (
                "Replay, block, rule mutation, and traffic deletion are disabled in Agent mode."
                if mode == "agent"
                else ""
            ),
            "modes": dict(self.modes),
        }

    def set_mode(self, mode: str, client: str = "web") -> dict:
        if mode not in ("agent", "manual"):
            return {"ok": False, "message": "mode must be 'agent' or 'manual'"}
        with self.lock:
            self.modes[client] = mode
            self._save_mode()
        if client == "web":
            # Only the browser's own mode is pushed to the browser. An MCP
            # mode change must not switch or lock the web console.
            self.bus.publish({"type": "status", "status": self.status("web")})
            self.bus.publish(
                {"type": "mode", "client": "web", "mode": self.mode_info("web")}
            )
        return {"ok": True, "mode": self.mode_info(client)}

    # ---- per-request analysis ------------------------------------------- #
    def analyze_flow(self, flow_id: str):
        row = self.store.get(flow_id)
        if not row:
            return None
        try:
            result = analyzer.analyze(row)
            self.store.set_analysis(flow_id, result)
        except Exception:
            traceback.print_exc()
            return None
        self.bus.publish(
            {
                "type": "analysis",
                "id": flow_id,
                "risk": result.get("risk"),
                "feature": result.get("feature"),
            }
        )
        return result

    def analyze_all(self) -> dict:
        rows = self.store.all_rows()
        ok = failed = 0
        for row in rows:
            try:
                self.store.set_analysis(row["id"], analyzer.analyze(row))
                ok += 1
            except Exception:
                failed += 1
                traceback.print_exc()
        self.bus.publish({"type": "status", "status": self.status()})
        self.bus.publish({"type": "analyzed", "count": ok, "failed": failed})
        return {"ok": True, "analyzed": ok, "failed": failed, "total": len(rows)}

    def add_rule(self, rule: dict) -> dict:
        self._rule_seq += 1
        rule = {
            "id": f"r{self._rule_seq}",
            "seq": self._rule_seq,
            "type": rule.get("type", "inject_request_header"),
            "pattern": rule.get("pattern") or ".*",
            "method": (rule.get("method") or "").upper(),
            "key": rule.get("key") or "",
            "value": rule.get("value") or "",
            "enabled": True,
        }
        with self.lock:
            self.rules.append(rule)
            self._save_rules()
        return rule

    def delete_rule(self, rule_id: str) -> bool:
        with self.lock:
            before = len(self.rules)
            self.rules = [r for r in self.rules if r["id"] != rule_id]
            self._save_rules()
        return len(self.rules) != before

    def _match(self, rule: dict, flow: http.HTTPFlow) -> bool:
        if not rule.get("enabled", True):
            return False
        if rule.get("method") and flow.request.method.upper() != rule["method"]:
            return False
        pattern = rule.get("pattern") or ".*"
        try:
            return re.search(pattern, flow.request.pretty_url) is not None
        except re.error:
            return pattern in flow.request.pretty_url

    def apply_request_rules(self, flow: http.HTTPFlow):
        for rule in list(self.rules):
            if not self._match(rule, flow):
                continue
            t = rule["type"]
            if t == "block_request":
                flow.response = http.Response.make(
                    403,
                    b"Blocked by MITM Studio rule " + rule["id"].encode(),
                    {"content-type": "text/plain", "x-mitm-studio": "blocked"},
                )
                return
            if t == "inject_request_header" and rule["key"]:
                flow.request.headers[rule["key"]] = rule["value"]
            elif t == "remove_request_header" and rule["key"]:
                flow.request.headers.pop(rule["key"], None)
            elif t == "set_request_body":
                flow.request.set_text(rule["value"])
            elif t == "replace_request_body" and rule["key"]:
                txt = flow.request.get_text(strict=False)
                if txt is not None:
                    try:
                        new = re.sub(rule["key"], rule["value"], txt)
                    except re.error:
                        new = txt.replace(rule["key"], rule["value"])
                    flow.request.set_text(new)

    def apply_response_rules(self, flow: http.HTTPFlow):
        if flow.response is None:
            return
        for rule in list(self.rules):
            if not self._match(rule, flow):
                continue
            t = rule["type"]
            if t == "inject_response_header" and rule["key"]:
                flow.response.headers[rule["key"]] = rule["value"]
            elif t == "remove_response_header" and rule["key"]:
                flow.response.headers.pop(rule["key"], None)
            elif t == "set_response_body":
                flow.response.set_text(rule["value"])
            elif t == "replace_response_body" and rule["key"]:
                txt = flow.response.get_text(strict=False)
                if txt is not None:
                    try:
                        new = re.sub(rule["key"], rule["value"], txt)
                    except re.error:
                        new = txt.replace(rule["key"], rule["value"])
                    flow.response.set_text(new)

    # ---- recording -------------------------------------------------------- #
    def record(self, flow: http.HTTPFlow, error: str | None = None):
        if not self.capture:
            return
        if not self.scope_match(flow.request.pretty_url):
            return
        req, res = flow.request, flow.response
        start = req.timestamp_start or time.time()
        end = None
        if res is not None and res.timestamp_end:
            end = res.timestamp_end
        elif res is not None:
            end = time.time()
        duration = (end - start) if end else None
        content_type = ""
        if res is not None:
            content_type = res.headers.get("content-type", "")
        if flow.error and not error:
            error = flow.error.msg

        row = {
            "id": flow.id,
            "url": req.pretty_url,
            "method": req.method,
            "status_code": res.status_code if res is not None else None,
            "request_headers": json.dumps(_pairs(req.headers)),
            "request_body": _text(req.content),
            "response_headers": json.dumps(_pairs(res.headers)) if res is not None else None,
            "response_body": _text(res.content) if res is not None else None,
            "timestamp": start,
            "size": len(res.content) if (res is not None and res.content) else 0,
            "duration": duration,
            "error": error,
            "content_type": content_type,
        }
        try:
            self.store.upsert(row)
        except Exception:
            traceback.print_exc()
            return
        # Explain the flow as soon as a response/error exists (request-only rows are
        # analysed once the response arrives).
        if res is not None or error:
            try:
                result = analyzer.analyze(row)
                self.store.set_analysis(row["id"], result)
                self.bus.publish(
                    {
                        "type": "analysis",
                        "id": row["id"],
                        "risk": result.get("risk"),
                        "feature": result.get("feature"),
                    }
                )
            except Exception:
                traceback.print_exc()
        self.bus.publish({"type": "flow", "flow": self.summary_from_row(row)})

    @staticmethod
    def summary_from_row(row: dict) -> dict:
        u = urlparse(row.get("url") or "")
        return {
            "id": row.get("id"),
            "url": row.get("url"),
            "method": row.get("method"),
            "host": u.netloc,
            "path": u.path + (("?" + u.query) if u.query else ""),
            "scheme": u.scheme,
            "status": row.get("status_code"),
            "size": row.get("size") or 0,
            "ts": row.get("timestamp"),
            "duration": row.get("duration"),
            "error": row.get("error"),
            "content_type": row.get("content_type"),
        }

    # ---- proxy lifecycle -------------------------------------------------- #
    @staticmethod
    def _port_free(port: int) -> bool:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False
        finally:
            s.close()

    def start_proxy(self, port: int | None = None) -> dict:
        if self.running:
            return {"ok": True, "message": "already running"}
        port = int(port or self.listen_port)
        if not self._port_free(port):
            return {"ok": False, "message": f"port {port} is already in use"}
        self.listen_port = port
        self.start_error = None

        async def runner():
            try:
                opts = options.Options(listen_host="127.0.0.1", listen_port=port)
                upstream = os.environ.get("MITM_STUDIO_UPSTREAM_PROXY", "").strip()
                if upstream:
                    mode = upstream if upstream.startswith("upstream:") else f"upstream:{upstream}"
                    opts.update(mode=[mode])
                master = DumpMaster(opts, with_termlog=False, with_dumper=False)
                master.addons.add(Addon(self))
                self.master = master
                self.running = True
                self.bus.publish({"type": "status", "status": self.status()})
                await master.run()
            except Exception as exc:  # bind failures surface here
                self.start_error = f"{type(exc).__name__}: {exc}"
                self.bus.publish({"type": "toast", "level": "error", "message": self.start_error})
            finally:
                self.running = False
                self.master = None
                self.bus.publish({"type": "status", "status": self.status()})

        self.proxy_task = asyncio.run_coroutine_threadsafe(runner(), self.loop)
        # give the listener a moment so bind errors are reported synchronously
        for _ in range(25):
            if self.running or self.start_error:
                break
            time.sleep(0.04)
        if self.start_error:
            return {"ok": False, "message": self.start_error}
        self.bus.publish({"type": "status", "status": self.status()})
        return {"ok": True, "message": f"Proxy listening on 127.0.0.1:{port}"}

    def stop_proxy(self) -> dict:
        if not self.running or not self.master:
            return {"ok": True, "message": "not running"}
        try:
            asyncio.run_coroutine_threadsafe(self.master.shutdown(), self.loop).result(timeout=10)
        except Exception as exc:
            traceback.print_exc()
            return {"ok": False, "message": f"stop failed: {exc}"}
        deadline = time.time() + 8
        while self.running and time.time() < deadline:
            time.sleep(0.05)
        self.bus.publish({"type": "status", "status": self.status()})
        return {"ok": True, "message": "Proxy stopped"}

    def status(self, client: str = "web") -> dict:
        st = self.store.stats()
        mode = self.mode_for(client)
        return {
            "running": self.running,
            "port": self.listen_port,
            "capture": self.capture,
            "rules": len(self.rules),
            "flows": st["flows"],
            "bytes": st["bytes"],
            "errors": st["errors"],
            "done": st.get("done", 0),
            "blocked": st.get("blocked", 0),
            "analyzed": st.get("analyzed", 0),
            "client": client,
            "mode": mode,
            "read_only": mode == "agent",
            "mode_info": self.mode_info(client),
            "modes": dict(self.modes),
            "ca_ready": os.path.exists(CA_PATH),
            "db": DB_PATH,
            "scope": self.scope_info(),
        }

    # ---- per-request workflow -------------------------------------------- #
    def log_action(self, flow_id: str, label: str, detail: str = "") -> dict:
        meta = self.store.update_meta(
            flow_id, {}, {"ts": time.time(), "label": label, "detail": detail}
        )
        self.bus.publish({"type": "meta", "id": flow_id, "meta": meta})
        return meta

    def update_meta(self, flow_id: str, patch: dict) -> dict:
        prev = self.store.get_meta(flow_id)
        action = None
        new_status = patch.get("status")
        if new_status and new_status in WF_STATUSES and new_status != prev["status"]:
            action = {"ts": time.time(), "label": f"Status → {new_status}", "detail": ""}
        meta = self.store.update_meta(flow_id, patch, action)
        if "steps" in patch and not action:
            all_done = all(meta["steps"].values())
            if all_done and meta["status"] != "done":
                meta = self.store.update_meta(
                    flow_id,
                    {"status": "done"},
                    {"ts": time.time(), "label": "Checklist complete", "detail": "4/4 steps"},
                )
            elif not all_done and meta["status"] == "done":
                meta = self.store.update_meta(
                    flow_id,
                    {"status": "doing"},
                    {"ts": time.time(), "label": "Reopened", "detail": "checklist incomplete"},
                )
        self.bus.publish({"type": "meta", "id": flow_id, "meta": meta})
        return meta

    def block_flow(self, flow_id: str) -> dict:
        row = self.store.get(flow_id)
        if not row:
            return {"ok": False, "message": "flow not found"}
        pattern = "^" + re.escape(row["url"]) + "$"
        existing = next(
            (r for r in self.rules if r["type"] == "block_request" and r["pattern"] == pattern),
            None,
        )
        if existing:
            return {"ok": True, "message": "already blocked", "rule": existing}
        rule = self.add_rule(
            {"type": "block_request", "pattern": pattern, "method": row["method"]}
        )
        self.log_action(flow_id, "Blocked URL", pattern[:120])
        self.bus.publish({"type": "rules", "rules": self.rules})
        return {"ok": True, "message": "Block rule added", "rule": rule}

    # ---- replay ----------------------------------------------------------- #
    def replay(self, flow_id: str, override: dict | None = None) -> dict:
        row = self.store.get(flow_id)
        if not row:
            return {"ok": False, "message": "flow not found"}
        override = override or {}
        method = (override.get("method") or row["method"] or "GET").upper()
        url = override.get("url") or row["url"]
        headers = {k: v for k, v in json.loads(row["request_headers"] or "[]")}
        headers.pop("content-length", None)
        headers.pop("host", None)
        headers.pop("connection", None)
        if override.get("headers"):
            headers.update({str(k): str(v) for k, v in override["headers"].items()})
        body = override.get("body")
        if body is None and row["request_body"]:
            body = row["request_body"].encode()

        try:
            import httpx

            proxy = f"http://127.0.0.1:{self.listen_port}" if self.running else None
            kwargs = {"timeout": 30.0, "verify": False, "follow_redirects": False}
            try:
                client = httpx.Client(proxy=proxy, **kwargs)
            except TypeError:  # older httpx
                client = httpx.Client(proxies=proxy, **kwargs)
            with client:
                r = client.request(method, url, headers=headers, content=body)
            self.log_action(flow_id, "Replay", f"→ {r.status_code}")
            return {"ok": True, "status": r.status_code, "message": f"Replayed → {r.status_code}"}
        except Exception as exc:
            return {"ok": False, "message": f"Replay failed: {type(exc).__name__}: {exc}"}


# --------------------------------------------------------------------------- #
# HTTP server
# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    server_version = "MITMStudio/1.0"
    app: App = None  # type: ignore

    def log_message(self, fmt, *args):
        pass

    # -- helpers --
    def _send(self, code: int, body: bytes, ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj).encode(), "application/json")

    def _body(self) -> dict:
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0:
                return {}
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def _client_kind(self) -> str:
        """Identify the caller: MCP agent or browser console.

        The explicit header is primary. The httpx User-Agent fallback keeps
        MCP clients isolated even if the mitmproxy_mcp package is upgraded
        and loses the header patch.
        """
        value = (self.headers.get("X-MITM-Studio-Client") or "").strip().lower()
        if value in ("agent", "web"):
            return value
        ua = (self.headers.get("User-Agent") or "").strip().lower()
        if ua.startswith("python-httpx/") or "mitmproxy-mcp" in ua:
            return "agent"
        return "web"

    # -- routing --
    def do_GET(self):
        u = urlparse(self.path)
        p = u.path
        if p in ("/", "/index.html"):
            try:
                with open(os.path.join(BASE_DIR, "index.html"), "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            except FileNotFoundError:
                return self._send(500, b"index.html missing", "text/plain")
        if p == "/api/status":
            return self._json(self.app.status(self._client_kind()))
        if p == "/api/flows":
            qs = parse_qs(u.query)
            limit = min(int((qs.get("limit") or ["500"])[0]), 2000)
            return self._json({"flows": self.app.store.list(limit)})
        if p.startswith("/api/flows/"):
            row = self.app.store.get(unquote(p.split("/", 3)[3]))
            if not row:
                return self._json({"error": "not found"}, 404)
            return self._json(self._detail(row))
        if p == "/api/rules":
            return self._json({"rules": self.app.rules})
        if p == "/api/mode":
            return self._json(self.app.mode_info(self._client_kind()))
        if p == "/api/scope":
            return self._json(self.app.scope_info())
        if p == "/api/events":
            return self._sse()
        if p == "/cert":
            try:
                with open(CA_PATH, "rb") as f:
                    body = f.read()
                return self._send(
                    200,
                    body,
                    "application/x-x509-ca-cert",
                    {"Content-Disposition": 'attachment; filename="mitmproxy-ca-cert.cer"'},
                )
            except FileNotFoundError:
                return self._send(404, b"CA not generated yet", "text/plain")
        return self._send(404, b"not found", "text/plain")

    def do_POST(self):
        u = urlparse(self.path)
        p = u.path
        client = self._client_kind()
        data = self._body()
        if self.app.mode_for(client) == "agent":
            gated = (
                p.startswith("/api/replay/")
                or (p.startswith("/api/flows/") and p.endswith("/block"))
                or p == "/api/rules"
            )
            if gated:
                return self._json(
                    {
                        "ok": False,
                        "error": "agent_mode",
                        "message": "Agent mode is read-only: replay, block, and rule mutation are disabled. Switch to Manual mode to allow them.",
                    },
                    403,
                )
        if p == "/api/mode":
            return self._json(
                self.app.set_mode(str(data.get("mode") or ""), client)
            )
        if p == "/api/analyze":
            return self._json(self.app.analyze_all())
        if p.startswith("/api/analyze/"):
            fid = unquote(p.split("/", 3)[3])
            result = self.app.analyze_flow(fid)
            if not result:
                return self._json({"ok": False, "error": "not found"}, 404)
            return self._json({"ok": True, "analysis": result})
        if p == "/api/proxy/start":
            return self._json(self.app.start_proxy(data.get("port")))
        if p == "/api/proxy/stop":
            return self._json(self.app.stop_proxy())
        if p == "/api/capture":
            self.app.capture = bool(data.get("enabled", True))
            self.app.bus.publish({"type": "status", "status": self.app.status()})
            return self._json({"ok": True, "capture": self.app.capture})
        if p == "/api/rules":
            rule = self.app.add_rule(data)
            self.app.bus.publish({"type": "rules", "rules": self.app.rules})
            return self._json({"ok": True, "rule": rule})
        if p == "/api/scope":
            return self._json({"ok": True, "scope": self.app.set_scope(data)})
        if p.startswith("/api/replay/"):
            return self._json(self.app.replay(unquote(p.split("/", 3)[3]), data))
        if p.startswith("/api/meta/"):
            return self._json(self.app.update_meta(unquote(p.split("/", 3)[3]), data))
        if p.startswith("/api/flows/") and p.endswith("/block"):
            fid = unquote(p.split("/")[3])
            return self._json(self.app.block_flow(fid))
        return self._send(404, b"not found", "text/plain")

    def do_DELETE(self):
        u = urlparse(self.path)
        p = u.path
        client = self._client_kind()
        if self.app.mode_for(client) == "agent" and (
            p == "/api/flows" or p.startswith("/api/flows/") or p.startswith("/api/rules/")
        ):
            return self._json(
                {
                    "ok": False,
                    "error": "agent_mode",
                    "message": "Agent mode is read-only: deleting traffic or rules is disabled. Switch to Manual mode to allow it.",
                },
                403,
            )
        if p == "/api/flows":
            self.app.store.clear()
            self.app.bus.publish({"type": "clear"})
            return self._json({"ok": True})
        if p.startswith("/api/flows/"):
            ok = bool(self.app.store.get(unquote(p.split("/", 3)[3])))
            if ok:
                self.app.store.delete(unquote(p.split("/", 3)[3]))
                self.app.bus.publish({"type": "delete", "id": unquote(p.split("/", 3)[3])})
            return self._json({"ok": ok})
        if p.startswith("/api/rules/"):
            ok = self.app.delete_rule(unquote(p.split("/", 3)[3]))
            self.app.bus.publish({"type": "rules", "rules": self.app.rules})
            return self._json({"ok": ok})
        return self._send(404, b"not found", "text/plain")

    # -- payload helpers --
    def _detail(self, row: dict) -> dict:
        def pairs(raw):
            try:
                return json.loads(raw or "[]")
            except Exception:
                return []

        req = pairs(row.get("request_headers"))
        res = pairs(row.get("response_headers"))
        return {
            "id": row["id"],
            "url": row["url"],
            "method": row["method"],
            "status": row.get("status_code"),
            "ts": row.get("timestamp"),
            "duration": row.get("duration"),
            "size": row.get("size"),
            "error": row.get("error"),
            "content_type": row.get("content_type"),
            "request_headers": req,
            "response_headers": res,
            "request_body": row.get("request_body"),
            "response_body": row.get("response_body"),
            "meta": self.app.store.get_meta(row["id"]),
            "analysis": self.app.store.get_analysis(row["id"]),
        }

    def _sse(self):
        q = self.app.bus.subscribe()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        try:
            self.wfile.write(b"retry: 2000\n\n")
            self.wfile.flush()
            while True:
                try:
                    msg = q.get(timeout=12)
                    chunk = b"data: " + json.dumps(msg).encode() + b"\n\n"
                except queue.Empty:
                    chunk = b": ping\n\n"
                self.wfile.write(chunk)
                self.wfile.flush()
        except Exception:
            pass
        finally:
            self.app.bus.unsubscribe(q)


_singleton_handle = None


def acquire_singleton() -> None:
    """Enforce one Studio process so every client shares the same session.

    MITM Studio is a single shared service: the web console, the MCP bridge
    and helper scripts must all talk to the same ports and the same traffic
    DB. A second copy (e.g. --port 8083 --listen 8081) silently splits
    capture/mode/scope across instances, so refuse to start.
    """
    global _singleton_handle
    if os.environ.get("MITM_STUDIO_ALLOW_MULTI") == "1":
        return
    handle = open(LOCK_PATH, "a+")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.seek(0)
        owner = handle.read().strip() or "unknown pid"
        raise SystemExit(
            "MITM Studio is already running "
            f"(pid {owner}, lock {LOCK_PATH}).\n"
            "Use the existing session: http://127.0.0.1:8082 "
            "(proxy 127.0.0.1:8080).\n"
            "To switch the database while keeping the same ports, run: "
            "mitm-studio session <db-path>"
        )
    handle.seek(0)
    handle.truncate()
    handle.write(str(os.getpid()))
    handle.flush()
    _singleton_handle = handle


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8082, help="web UI port")
    ap.add_argument("--listen", type=int, default=8080, help="proxy listen port")
    ap.add_argument("--start", action="store_true", help="start the proxy immediately")
    args = ap.parse_args()

    acquire_singleton()

    app = App(listen_port=args.listen)
    Handler.app = app
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    srv.daemon_threads = True
    print(f"MITM Studio UI  → http://127.0.0.1:{args.port}", flush=True)
    print(f"Proxy endpoint  → 127.0.0.1:{args.listen}", flush=True)
    if args.start:
        print(app.start_proxy(args.listen), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
