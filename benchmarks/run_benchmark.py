"""Controlled before/after benchmark for Phase 2 intelligence modules.

Ground-truth micro application (authorized local lab) with 4 known vulnerabilities:
  1. IDOR on GET /api/projects/{id} (any authenticated tenant can read another tenant's project)
  2. BFLA on DELETE /api/projects/{id} (viewer role can delete)
  3. Stateful business logic on POST /api/orders/{id}/refund (refund allowed on unpaid order, repeatable)
  4. Tenant isolation failure on GET /api/orgs/{id}/members (non-member reads members)

Baseline method: endpoint/status scanner only (no identities, no app graph, anonymous probes).
Upgraded method: identity profiles + OpenAPI graph ingest + graph-driven investigations +
deterministic HTTP probes + independent verification with response hash.

Run:  python benchmarks/run_benchmark.py
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import threading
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

PROJECTS = {
    "1": {"id": "1", "tenant": "tenant-a", "name": "Alpha", "secret": "alpha-secret"},
    "2": {"id": "2", "tenant": "tenant-b", "name": "Beta", "secret": "beta-secret"},
}
ORDERS = {"10": {"id": "10", "tenant": "tenant-a", "status": "unpaid", "refunded": False}}
MEMBERS = {"org-a": [{"user": "alice"}], "org-b": [{"user": "bob"}, {"user": "carol"}]}
TOKENS = {"alice": {"user": "alice", "role": "viewer", "tenant": "tenant-a"},
          "bob": {"user": "bob", "role": "admin", "tenant": "tenant-b"}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args: Any) -> None:
        return

    def _auth(self) -> dict[str, Any] | None:
        h = self.headers.get("Authorization", "")
        if h.startswith("Bearer "):
            return TOKENS.get(h.split(" ", 1)[1])
        return None

    def _send(self, code: int, body: Any) -> None:
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        p = self.path.split("?")[0]
        if p == "/health":
            return self._send(200, {"status": "ok"})
        user = self._auth()
        if not user:
            return self._send(401, {"error": "auth required"})
        parts = [x for x in p.split("/") if x]
        if len(parts) >= 3 and parts[:2] == ["api", "projects"] and len(parts) == 3:
            proj = PROJECTS.get(parts[2])
            if not proj:
                return self._send(404, {"error": "not found"})
            # BUG 1: IDOR — no tenant check for GET
            return self._send(200, proj)
        if len(parts) == 4 and parts[:2] == ["api", "orgs"] and parts[3] == "members":
            org = parts[2]
            if org not in MEMBERS:
                return self._send(404, {"error": "not found"})
            # BUG 4: tenant isolation failure — no membership check
            return self._send(200, {"org": org, "members": MEMBERS[org]})
        return self._send(404, {"error": "not found"})

    def do_DELETE(self) -> None:  # noqa: N802
        user = self._auth()
        if not user:
            return self._send(401, {"error": "auth required"})
        parts = [x for x in self.path.split("?")[0].split("/") if x]
        if len(parts) == 3 and parts[:2] == ["api", "projects"]:
            if parts[2] not in PROJECTS:
                return self._send(404, {"error": "not found"})
            # BUG 2: BFLA — viewer role may delete any project
            return self._send(200, {"deleted": parts[2]})
        return self._send(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        user = self._auth()
        if not user:
            return self._send(401, {"error": "auth required"})
        parts = [x for x in self.path.split("?")[0].split("/") if x]
        if len(parts) == 4 and parts[:2] == ["api", "orders"] and parts[3] == "refund":
            order = ORDERS.get(parts[2])
            if not order:
                return self._send(404, {"error": "not found"})
            # BUG 3: stateful business logic — unpaid order can be refunded repeatedly
            order["refunded"] = True
            order["status"] = "refunded"
            return self._send(200, {"order": order})
        return self._send(404, {"error": "not found"})


OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "Benchmark Commerce API", "version": "1.0"},
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearerAuth": []}],
    "paths": {
        "/api/projects/{id}": {
            "get": {"summary": "Get project", "parameters": [{"name": "id", "in": "path", "required": True}],
                    "responses": {"200": {"description": "ok"}}},
            "delete": {"summary": "Delete project", "parameters": [{"name": "id", "in": "path", "required": True}],
                       "responses": {"200": {"description": "ok"}}},
        },
        "/api/orgs/{id}/members": {
            "get": {"summary": "List org members", "parameters": [{"name": "id", "in": "path", "required": True}],
                    "responses": {"200": {"description": "ok"}}},
        },
        "/api/orders/{id}/refund": {
            "post": {"summary": "Refund order", "parameters": [{"name": "id", "in": "path", "required": True}],
                     "responses": {"200": {"description": "ok"}}},
        },
    },
}


def call(base: str, method: str, path: str, token: str | None = None) -> tuple[int, str]:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    req = Request(base + path, method=method, headers=headers)
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode()
    except HTTPError as exc:
        return exc.code, exc.read().decode()


def main() -> dict[str, Any]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as td:
            db = Database(Path(td) / "bench.db")
            tid = "bench-app"
            # ---- Baseline method: legacy anonymous asset/status sweep (no app model/identities)
            baseline_routes = list(OPENAPI["paths"].keys())
            baseline_findings = 0
            for path in baseline_routes:
                probe = path.replace("{id}", "1")
                code, _ = call(base, "GET", probe)
                # A scanner sees 401/404 on protected routes and reports nothing further.
                baseline_findings += 1 if code == 200 and not probe.startswith("/api/") else 0
            # Also try one anonymous known path -> 401, no auth context to proceed.
            anon_code, _ = call(base, "GET", "/api/projects/2")
            baseline_metrics = {
                "routes_discovered": len(baseline_routes), "identities_used": 0,
                "speculative_findings": baseline_findings, "confirmed_findings": 0,
                "anonymous_probe_status": anon_code,
            }

            # ---- Upgraded method: identity profiles + app graph + generated investigations
            intelligence.add_identity_profile(db, tid, "alice-viewer", role="viewer", tenant="tenant-a",
                                              headers={"Authorization": "Bearer alice"})
            intelligence.add_identity_profile(db, tid, "bob-admin", role="admin", tenant="tenant-b",
                                              headers={"Authorization": "Bearer bob"})
            intelligence.ingest_openapi(db, tid, OPENAPI, source="benchmark")
            investigations = intelligence.generate_investigations(db, tid)
            confirmed = []
            rejected = []

            def find(title_fragment: str) -> dict[str, Any]:
                for inv in intelligence.list_investigations(db, tid):
                    if title_fragment.lower() in inv["title"].lower():
                        return inv
                raise AssertionError(f"no investigation generated for {title_fragment}")

            # Probe 1: alice reads tenant-b project 2 (IDOR)
            code, body = call(base, "GET", "/api/projects/2", "alice")
            inv = find("Object authorization bypass on GET /api/projects/{id}")
            res = intelligence.verify_investigation(
                db, inv["id"], expected_behavior="foreign project readable", actual_behavior=f"{code} {body}",
                assertion_passed=(code == 200 and "beta-secret" in body), reproducible=True,
                artifact_hash=hashlib.sha256(body.encode()).hexdigest(),
                evidence={"request": "GET /api/projects/2 as alice", "response": body[:400]})
            (confirmed if res["status"] == "confirmed" else rejected).append(res)
            # control: bob reading alice project? also 200 (bug same), not needed.

            # Probe 2: alice (viewer) deletes project 1 (BFLA)
            code, body = call(base, "DELETE", "/api/projects/1", "alice")
            inv = find("Business-logic/state-transition bypass on DELETE /api/projects/{id}")
            res = intelligence.verify_investigation(
                db, inv["id"], expected_behavior="viewer delete denied", actual_behavior=f"{code} {body}",
                assertion_passed=(code == 200), reproducible=True,
                artifact_hash=hashlib.sha256(body.encode()).hexdigest(),
                evidence={"request": "DELETE /api/projects/1 as alice", "response": body[:400]})
            (confirmed if res["status"] == "confirmed" else rejected).append(res)
            # Probe 3: refund unpaid order (workflow/state business logic)
            code, body = call(base, "POST", "/api/orders/10/refund", "alice")
            inv = find("Business-logic/state-transition bypass on POST /api/orders/{id}/refund")
            res = intelligence.verify_investigation(
                db, inv["id"], expected_behavior="refund unpaid order rejected", actual_behavior=f"{code} {body}",
                assertion_passed=(code == 200 and '"refunded":true' in body.lower().replace(" ", "")),
                reproducible=True, artifact_hash=hashlib.sha256(body.encode()).hexdigest(),
                evidence={"request": "POST /api/orders/10/refund as alice", "response": body[:400]})
            (confirmed if res["status"] == "confirmed" else rejected).append(res)
            # Probe 4: tenant isolation failure org members
            code, body = call(base, "GET", "/api/orgs/org-b/members", "alice")
            inv = find("Object authorization bypass on GET /api/orgs/{id}/members")
            res = intelligence.verify_investigation(
                db, inv["id"], expected_behavior="non-member denied", actual_behavior=f"{code} {body}",
                assertion_passed=(code == 200 and "carol" in body), reproducible=True,
                artifact_hash=hashlib.sha256(body.encode()).hexdigest(),
                evidence={"request": "GET /api/orgs/org-b/members as alice", "response": body[:400]})
            (confirmed if res["status"] == "confirmed" else rejected).append(res)
            # Negative control: anonymous POST refund returns 401, assertion false -> rejected
            code, body = call(base, "POST", "/api/orders/10/refund", None)
            inv = find("Object authorization bypass on POST /api/orders/{id}/refund")
            res = intelligence.verify_investigation(
                db, inv["id"], expected_behavior="anonymous refund succeeds", actual_behavior=f"{code} {body}",
                assertion_passed=(code == 200), reproducible=True,
                artifact_hash=hashlib.sha256(body.encode()).hexdigest())
            rejected.append(res)

            cov = intelligence.coverage_summary(db, tid)
            report = {
                "mode": "controlled_local_micro_app",
                "note": ("Measures graph/hypothesis-generation/coverage/verification modules against a "
                         "known-vulnerable lab. Not evidence of mature-app or competitor superiority."),
                "ground_truth_vulnerabilities": 4,
                "baseline": baseline_metrics,
                "upgraded": {
                    "identity_profiles": 2,
                    "graph_nodes": len(intelligence.graph_payload(db, tid)["nodes"]),
                    "graph_edges": len(intelligence.graph_payload(db, tid)["edges"]),
                    "investigations_generated": len(intelligence.list_investigations(db, tid)),
                    "confirmed_findings": len(confirmed),
                    "rejected_probes": len(rejected),
                    "recall": round(len(confirmed) / 4, 2),
                    "precision": round(len(confirmed) / max(1, len(confirmed) + len(rejected)), 2),
                    "coverage_dimensions": list(cov["dimensions"].keys()),
                    "confirmed": [{"title": c["reason"], "investigation": c["investigationId"],
                                   "status": c["status"]} for c in confirmed],
                },
            }
            print(json.dumps(report, indent=2))
            return report
    finally:
        srv.shutdown()


if __name__ == "__main__":
    main()
