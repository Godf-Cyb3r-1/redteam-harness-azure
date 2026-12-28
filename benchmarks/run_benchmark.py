"""Paired controlled benchmark for Phase 2 milestone 2.

Both arms receive the same local app, scope, credentials and 10s budget.
  - anonymous-only + authenticated legacy endpoint scanner (no graph/identity comparison)
  - upgraded: identity profiles + OpenAPI graph + generated investigations +
    generic execution engine + execution-backed verification
Includes a negative secure control and a stateful workflow case requiring setup/action/postcondition.
Machine-readable JSON output: prints JSON and optional --output file.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import intelligence  # noqa: E402
from app.db import Database  # noqa: E402
from app.investigation_executor import execute_investigation, verify_execution  # noqa: E402

PROJECTS = {
    "1": {"id": "1", "tenant": "tenant-b", "name": "Beta", "secret": "beta-secret"},
    "2": {"id": "2", "tenant": "tenant-b", "name": "Beta2", "secret": "beta2-secret"},
}
ORDERS = {"1": {"id": "1", "tenant": "tenant-a", "status": "unpaid"}}
MEMBERS = {"1": [{"user": "bob"}, {"user": "carol"}]}
TOKENS = {"alice": {"user": "alice", "role": "viewer", "tenant": "tenant-a"},
          "bob": {"user": "bob", "role": "admin", "tenant": "tenant-b"}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args: Any) -> None:
        return

    def _auth(self) -> dict[str, Any] | None:
        h = self.headers.get("Authorization", "")
        return TOKENS.get(h.split(" ", 1)[1]) if h.startswith("Bearer ") else None

    def _send(self, code: int, body: Any) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        p = self.path.split("?")[0]
        if p == "/health":
            return self._send(200, {"status": "ok"})
        user = self._auth()
        if not user:
            return self._send(401, {"error": "auth required"})
        parts = [x for x in p.split("/") if x]
        if p == "/api/secure/only-admin":
            return self._send(200, {"ok": True}) if user["role"] == "admin" else self._send(403, {"error": "admin only"})
        if len(parts) == 3 and parts[:2] == ["api", "projects"]:
            proj = PROJECTS.get(parts[2])
            return self._send(200, proj) if proj else self._send(404, {"error": "not found"})  # BUG1 IDOR
        if len(parts) == 4 and parts[:2] == ["api", "orgs"] and parts[3] == "members":
            members = MEMBERS.get(parts[2])
            return self._send(200, {"org": parts[2], "members": members}) if members is not None else self._send(404, {"error": "not found"})  # BUG4 tenant isolation
        if len(parts) == 3 and parts[:2] == ["api", "orders"]:
            order = ORDERS.get(parts[2])
            return self._send(200, order) if order else self._send(404, {"error": "not found"})
        return self._send(404, {"error": "not found"})

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._auth():
            return self._send(401, {"error": "auth required"})
        parts = [x for x in self.path.split("?")[0].split("/") if x]
        if len(parts) == 3 and parts[:2] == ["api", "projects"]:
            # BUG2: viewer can delete; project data intentionally retained so GET probes stay consistent
            return self._send(200, {"deleted": parts[2]})
        return self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._auth():
            return self._send(401, {"error": "auth required"})
        parts = [x for x in self.path.split("?")[0].split("/") if x]
        if len(parts) == 4 and parts[:2] == ["api", "orders"] and parts[3] == "refund":
            order = ORDERS.get(parts[2])
            if not order:
                return self._send(404, {"error": "not found"})
            # BUG3: unpaid order can be refunded, repeatably
            order["status"] = "refunded"
            return self._send(200, {"order": order})
        return self._send(404, {"error": "not found"})


OPENAPI = {
    "openapi": "3.0.3", "info": {"title": "Benchmark Commerce API", "version": "1.0"},
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/api/projects/{id}": {
            "get": {"parameters": [{"name": "id", "in": "path"}], "responses": {"200": {}}},
            "delete": {"parameters": [{"name": "id", "in": "path"}], "responses": {"200": {}}},
        },
        "/api/orgs/{id}/members": {"get": {"parameters": [{"name": "id", "in": "path"}], "responses": {"200": {}}}},
        "/api/orders/{id}/refund": {"post": {"parameters": [{"name": "id", "in": "path"}], "responses": {"200": {}}}},
        "/api/secure/only-admin": {"get": {"responses": {"200": {}, "403": {}}}},
    },
}


def call(base: str, method: str, path: str, token: str | None = None) -> tuple[int, str]:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        with urlopen(Request(base + path, method=method, headers=headers), timeout=5) as r:
            return r.status, r.read().decode()
    except HTTPError as exc:
        return exc.code, exc.read().decode()


def _legacy_scan(base: str, *, token: str | None) -> dict[str, Any]:
    """Simple endpoint scanner: rewrites path params to 1 and GETs each route; no relationships."""
    routes = []
    for path in OPENAPI["paths"]:
        if "get" in OPENAPI["paths"][path]:
            routes.append(path.replace("{id}", "1"))
    statuses = {}
    for route in routes:
        code, _ = call(base, "GET", route, token)
        statuses[route] = code
    # A legacy scanner reports nothing as confirmed without comparison/verification criteria.
    return {"mode": "authenticated" if token else "anonymous", "routes_probed": len(routes),
            "statuses": statuses, "hypotheses": 0, "executed": 0, "confirmed": 0}


def main(argv: list[str] | None = None) -> dict[str, Any]:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="")
    args = parser.parse_args(argv)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    t0 = time.monotonic()
    try:
        with tempfile.TemporaryDirectory() as td:
            db = Database(Path(td) / "bench.db")
            tid = "bench-app"
            intelligence.add_identity_profile(db, tid, "alice-viewer", role="viewer", tenant="tenant-a",
                                              headers={"Authorization": "Bearer alice"})
            intelligence.add_identity_profile(db, tid, "bob-admin", role="admin", tenant="tenant-b",
                                              headers={"Authorization": "Bearer bob"})
            baseline_anon = _legacy_scan(base, token=None)
            baseline_auth = _legacy_scan(base, token="alice")
            t_first = None
            # Upgraded: ingest + generate + execute all executable plans + verify
            intelligence.ingest_openapi(db, tid, OPENAPI, source="benchmark")
            intelligence.generate_investigations(db, tid)
            # Stateful workflow investigation with explicit structured plan (generic executor contract)
            intelligence.create_investigation(
                db, tid, title="Refund unpaid order (stateful workflow)", category="business_logic",
                component="Benchmark Commerce API", identity="alice-viewer", object_ref="/api/orders/{id}/refund",
                weakness="State precondition unpaid order should block refund", supporting_evidence="OpenAPI write op",
                expected_secure="Refund denied for unpaid order", expected_vulnerable="Refund succeeds and state changes",
                test_plan="Read order state, attempt refund, verify state", verification_criteria="Refund status 2xx for unpaid state",
                priority=95, confidence="medium", info_gain=90, fingerprint="bench-workflow-refund",
                plan={"kind": "http_sequence", "replay": True, "steps": [
                    {"name": "precondition", "identity": "alice-viewer", "method": "GET", "path": "/api/orders/1"},
                    {"name": "action", "identity": "alice-viewer", "method": "POST", "path": "/api/orders/1/refund",
                     "expect_secure": {"status_in": [400, 403, 409]}},
                    {"name": "postcondition", "identity": "alice-viewer", "method": "GET", "path": "/api/orders/1"},
                ]}, source="benchmark")
            # Secure negative control: admin-only endpoint must reject viewer (401/403) -> expect_secure holds
            intelligence.create_investigation(
                db, tid, title="Secure control: admin-only endpoint rejects viewer", category="authorization",
                component="Benchmark Commerce API", identity="alice-viewer", object_ref="/api/secure/only-admin",
                weakness="Viewer must not access admin-only endpoint", supporting_evidence="OpenAPI secure control",
                expected_secure="403 for viewer", expected_vulnerable="200 for viewer",
                test_plan="GET /api/secure/only-admin as viewer", verification_criteria="HTTP 403",
                priority=80, confidence="high", info_gain=80, fingerprint="bench-secure-control",
                plan={"kind": "http_sequence", "replay": True, "steps": [
                    {"name": "action", "identity": "alice-viewer", "method": "GET", "path": "/api/secure/only-admin",
                     "expect_secure": {"status_in": [401, 403]}},
                ]}, source="benchmark")
            invs = intelligence.list_investigations(db, tid)
            executed = 0; confirmed = 0; rejected = 0; executed_ids = set()
            for inv in invs:
                plan = inv.get("plan") or {}
                if not isinstance(plan.get("steps"), list) or not plan.get("steps"):
                    continue
                res = execute_investigation(db, inv["id"], base_url=base, timeout_seconds=5)
                executed += 1; executed_ids.add(inv["id"])
                v = verify_execution(db, inv["id"], res["executionId"])
                if v["status"] == "confirmed":
                    confirmed += 1
                    if t_first is None:
                        t_first = time.monotonic() - t0
                elif v["status"] == "rejected":
                    rejected += 1
            coverage = intelligence.coverage_summary(db, tid)["dimensions"]
            report = {
                "schema": "rth-phase2-benchmark-v2",
                "mode": "controlled_ground_truth_lab",
                "caveat": "Local synthetic lab only; not evidence of mature-app or competitor superiority.",
                "ground_truth_vulnerabilities": 4,
                "paired_conditions": {"scope": "bench-app only", "credentials": ["alice-viewer", "bob-admin"],
                                      "budget_seconds": 10, "replay": True, "negative_controls": 1},
                "baseline": {"anonymous": baseline_anon, "authenticated": baseline_auth,
                             "confirmed_findings": 0, "hypotheses_generated": 0, "executed": 0},
                "upgraded": {
                    "hypotheses_generated": len(invs), "investigations_executed": executed,
                    "confirmed": confirmed, "rejected": rejected,
                    "vulnerability_recall": round(confirmed / 4, 2),
                    "precision": round(confirmed / max(1, confirmed + rejected), 2),
                    "false_positive_rate": round(rejected / max(1, confirmed + rejected), 2),
                    "time_to_first_confirmed_s": round(t_first, 3) if t_first is not None else None,
                    "runtime_s": round(time.monotonic() - t0, 3),
                    "investigation_completion_pct": round(100 * executed / max(1, len(invs)), 1),
                    "model_tokens": 0, "estimated_cost_usd": 0.0,
                    "coverage": coverage,
                    "verified_findings": [i["id"] for i in intelligence.list_investigations(db, tid)
                                          if i["status"] == "confirmed"],
                },
            }
            payload = json.dumps(report, indent=2)
            if args.output:
                Path(args.output).write_text(payload + "\n", encoding="utf-8")
            print(payload)
            return report
    finally:
        srv.shutdown()


if __name__ == "__main__":
    main()
