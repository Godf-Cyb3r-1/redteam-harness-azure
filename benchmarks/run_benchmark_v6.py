"""Benchmark v6: independent cross-framework evaluation labs.

Runs:
  1. Existing benchmark v5 (kept unchanged, summarized in `legacy_v5`).
  2. Two independent local applications with different architectures/frameworks:
       - Node.js HTTP server with an Express-style router (benchmarks/apps/ledger_node/server.js)
       - FastAPI application with Python AST-analyzed routes (benchmarks/apps/helpdesk_fastapi/app.py)
     Ground truth lives only in this benchmark script. The discovery engine receives only
     source files, documented policies, identity profiles, and observed HTTP/browser events.

Local synthetic/controlled labs only; scores are not evidence of mature-app or competitor superiority.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import browser_intel, discovery, intelligence, relationships, source_intel  # noqa: E402
from app.db import Database  # noqa: E402
from app.investigation_executor import execute_investigation, verify_execution  # noqa: E402

SAMPLE_ID = "2"


# --------------------------------------------------------------------------- app process helpers
def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _http(base: str, method: str, path: str, token: str | None = None,
          body: Any = None, timeout: float = 5.0) -> tuple[int | None, str, str]:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(base.rstrip("/") + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return int(r.status), r.read(8000).decode("utf-8", "replace"), ""
    except urllib.error.HTTPError as exc:
        try:
            return int(exc.code), exc.read(8000).decode("utf-8", "replace"), ""
        except Exception:
            return int(exc.code), "", ""
    except Exception as exc:
        return None, "", f"{type(exc).__name__}: {exc}"


class NodeApp:
    def __init__(self) -> None:
        self.proc: subprocess.Popen[str] | None = None
        self.base = ""

    def start(self) -> str:
        node = shutil.which("node")
        if not node:
            raise RuntimeError("node executable not found")
        env = dict(**__import__("os").environ)
        env["PORT"] = "0"
        self.proc = subprocess.Popen([node, str(ROOT / "benchmarks/apps/ledger_node/server.js")],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        deadline = time.monotonic() + 10
        assert self.proc.stdout is not None
        while time.monotonic() < deadline:
            line = self.proc.stdout.readline()
            if line.startswith("LISTENING"):
                port = int(line.split()[1])
                self.base = f"http://127.0.0.1:{port}"
                return self.base
            if self.proc.poll() is not None:
                break
        err = self.proc.stderr.read() if self.proc.stderr else ""
        raise RuntimeError(f"node app failed to start: {err[:500]}")

    def stop(self) -> None:
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()


class UvicornApp:
    def __init__(self) -> None:
        self.proc: subprocess.Popen[str] | None = None
        self.base = ""

    def start(self) -> str:
        port = _free_port()
        self.base = f"http://127.0.0.1:{port}"
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app:app", "--app-dir",
             str(ROOT / "benchmarks/apps/helpdesk_fastapi"), "--host", "127.0.0.1",
             "--port", str(port), "--log-level", "warning"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                break
            st, _body, _err = _http(self.base, "GET", "/helpdesk/public/status", timeout=0.5)
            if st == 200:
                return self.base
            time.sleep(0.1)
        err = self.proc.stderr.read()[:500] if self.proc.stderr and self.proc.poll() is not None else ""
        raise RuntimeError(f"fastapi app failed to start: {err}")

    def stop(self) -> None:
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()


# --------------------------------------------------------------------------- benchmark specification
POLICY_LEDGER = {
    "roles": {
        "admin": {"inherits": ["editor"], "permissions": ["ledger:admin"]},
        "editor": {"inherits": ["viewer"], "permissions": ["ledger:write"]},
        "viewer": {"permissions": ["ledger:read"]},
    },
    "operations": {
        "GET /v1/accounts/{id}": {"allowedRoles": ["viewer", "editor", "admin"], "tenantScoped": True, "ownership": "tenant"},
        "GET /v1/invoices/{id}": {"allowedRoles": ["viewer", "editor", "admin"]},
        "GET /v1/orders/{id}": {"allowedRoles": ["viewer", "editor", "admin"], "tenantScoped": True},
        "POST /v1/orders/{id}/approve": {"allowedRoles": ["admin"]},
        "GET /v1/secure/audit": {"allowedRoles": ["admin"]},
    },
    "resources": {
        "/v1/accounts/{id}": {"tenantScoped": True, "tenantField": "org", "objectAccessRules": ["tenant_equals_resource"]},
        "/v1/orders/{id}": {"tenantScoped": True, "tenantField": "org"},
    },
}

POLICY_HELPDESK = {
    "roles": {
        "admin": {"inherits": ["agent"], "permissions": ["helpdesk:admin"]},
        "agent": {"inherits": ["viewer"], "permissions": ["helpdesk:escalate"]},
        "viewer": {"permissions": ["helpdesk:read"]},
    },
    "operations": {
        "GET /helpdesk/tickets/{ticket_id}": {"allowedRoles": ["viewer", "agent", "admin"], "tenantScoped": True},
        "POST /helpdesk/tickets/{ticket_id}/escalate": {"allowedRoles": ["agent"]},
        "GET /helpdesk/admin/audit": {"allowedRoles": ["admin"]},
    },
    "resources": {
        "/helpdesk/tickets/{ticket_id}": {"tenantScoped": True, "tenantField": "org"},
    },
}

APPS: dict[str, dict[str, Any]] = {
    "ledger_node": {
        "architecture": "Node.js HTTP server + Express-style mini router, bearer tokens, org-scoped accounts/orders",
        "framework": "node-http/express-style",
        "source_files": [("benchmarks/apps/ledger_node/server.js", "javascript")],
        "policy": POLICY_LEDGER,
        "expected_routes": [
            ("GET", "/v1/health"), ("GET", "/v1/accounts/{id}"), ("GET", "/v1/invoices/{id}"),
            ("GET", "/v1/orders/{id}"), ("POST", "/v1/orders/{id}/approve"), ("GET", "/v1/secure/audit"),
        ],
        "expected_guards": {
            ("GET", "/v1/health"): set(),
            ("GET", "/v1/accounts/{id}"): {"auth"},
            ("GET", "/v1/invoices/{id}"): {"auth", "tenant"},
            ("GET", "/v1/orders/{id}"): {"auth", "tenant"},
            ("POST", "/v1/orders/{id}/approve"): {"auth", "role"},
            ("GET", "/v1/secure/audit"): {"auth", "role"},
        },
        "expected_workflows": [{"operation": "POST /v1/orders/{id}/approve", "from": "draft", "to": "approved"}],
        "ground_truth": {
            "ledger_account_tenant": ("GET", "/v1/accounts/{id}"),
            "ledger_invoice_anon": ("GET", "/v1/invoices/{id}"),
            "ledger_order_role": ("POST", "/v1/orders/{id}/approve"),
        },
        "negative_controls": {("GET", "/v1/secure/audit"), ("GET", "/v1/health")},
        "auth_checks": [
            ("admin inherits editor", lambda m: "editor" in m["roleInheritance"].get("admin", [])),
            ("editor inherits viewer", lambda m: "viewer" in m["roleInheritance"].get("editor", [])),
            ("GET /v1/accounts/{id} tenantScoped documented",
             lambda m: bool((m["operationPolicies"].get("GET /v1/accounts/{id}") or {}).get("tenantScoped"))),
            ("GET /v1/accounts/{id} allowedRoles includes viewer",
             lambda m: "viewer" in ((m["operationPolicies"].get("GET /v1/accounts/{id}") or {}).get("allowedRoles") or [])),
            ("resource /v1/accounts/{id} tenantField org",
             lambda m: (m["resources"].get("/v1/accounts/{id}") or {}).get("tenantField") == "org"),
            ("membership alice viewer acme",
             lambda m: any(x for x in m["memberships"] if x["identity"] == "alice" and x["role"] == "viewer" and x["tenant"] == "acme")),
            ("membership bob admin beta",
             lambda m: any(x for x in m["memberships"] if x["identity"] == "bob" and x["role"] == "admin" and x["tenant"] == "beta")),
            ("source expectation GET /v1/accounts/{id} auth",
             lambda m: any(s["operation"] == "GET /v1/accounts/{id}" and "auth" in s["guards"] for s in m["sourceExpectations"])),
        ],
    },
    "helpdesk_fastapi": {
        "architecture": "FastAPI dependency-injected Python service, bearer tokens, tenant-scoped tickets + admin audit",
        "framework": "fastapi/python-ast",
        "source_files": [("benchmarks/apps/helpdesk_fastapi/app.py", "python")],
        "policy": POLICY_HELPDESK,
        "expected_routes": [
            ("GET", "/helpdesk/public/status"), ("GET", "/helpdesk/tickets/{id}"),
            ("POST", "/helpdesk/tickets/{id}/escalate"), ("GET", "/helpdesk/admin/audit"),
        ],
        "expected_guards": {
            ("GET", "/helpdesk/public/status"): set(),
            ("GET", "/helpdesk/tickets/{id}"): {"auth"},
            ("POST", "/helpdesk/tickets/{id}/escalate"): {"role"},
            ("GET", "/helpdesk/admin/audit"): {"role"},
        },
        "expected_workflows": [{"operation": "POST /helpdesk/tickets/{id}/escalate", "from": "open", "to": "escalated"}],
        "ground_truth": {
            "helpdesk_ticket_tenant": ("GET", "/helpdesk/tickets/{id}"),
            "helpdesk_escalate_role": ("POST", "/helpdesk/tickets/{id}/escalate"),
        },
        "negative_controls": {("GET", "/helpdesk/admin/audit"), ("GET", "/helpdesk/public/status")},
        "auth_checks": [
            ("admin inherits agent", lambda m: "agent" in m["roleInheritance"].get("admin", [])),
            ("agent inherits viewer", lambda m: "viewer" in m["roleInheritance"].get("agent", [])),
            ("GET ticket tenantScoped documented",
             lambda m: bool((m["operationPolicies"].get("GET /helpdesk/tickets/{id}") or {}).get("tenantScoped"))),
            ("escalate allowedRoles includes agent",
             lambda m: "agent" in ((m["operationPolicies"].get("POST /helpdesk/tickets/{id}/escalate") or {}).get("allowedRoles") or [])),
            ("resource ticket tenantField org",
             lambda m: (m["resources"].get("/helpdesk/tickets/{id}") or {}).get("tenantField") == "org"),
            ("membership alice viewer acme",
             lambda m: any(x for x in m["memberships"] if x["identity"] == "alice" and x["role"] == "viewer" and x["tenant"] == "acme")),
            ("membership bob admin beta",
             lambda m: any(x for x in m["memberships"] if x["identity"] == "bob" and x["role"] == "admin" and x["tenant"] == "beta")),
            ("source expectation ticket GET auth",
             lambda m: any(s["operation"] == "GET /helpdesk/tickets/{id}" and "auth" in s["guards"] for s in m["sourceExpectations"])),
        ],
    },
}


# --------------------------------------------------------------------------- observation helpers
def _resolve_for_runtime(template: str, sample_id: str = SAMPLE_ID) -> str:
    p = re.sub(r"\{[^}/]+\}", sample_id, template)
    p = re.sub(r"/:[A-Za-z_][A-Za-z0-9_]*", f"/{sample_id}", p)
    return p


def _seed_common(db: Database, tid: str) -> None:
    intelligence.add_identity_profile(db, tid, "alice", role="viewer", tenant="acme",
                                      headers={"Authorization": "Bearer alice-token"})
    intelligence.add_identity_profile(db, tid, "bob", role="admin", tenant="beta",
                                      headers={"Authorization": "Bearer bob-token"})
    intelligence.upsert_node(db, tid, "object:sample", "object", "sample",
                             {"sampleIds": {"id": SAMPLE_ID}}, source="benchmark-context", confidence="observed")


def _explore_routes(db: Database, tid: str, base: str, analysis: dict[str, Any], profiles: list[dict[str, Any]],
                    evidence_start: int = 1000) -> dict[str, Any]:
    ev = evidence_start
    observed: set[tuple[str, str]] = set()
    recorded = 0
    contexts: list[tuple[str, str | None]] = [("", None)]
    for p in profiles:
        auth = (p.get("headers") or {}).get("Authorization", "")
        token = auth.split(" ", 1)[1] if auth.startswith("Bearer ") else None
        contexts.append((p["name"], token))
    seen_routes: set[tuple[str, str]] = set()
    for fact in analysis["routes"]:
        method = str(fact["method"]).upper()
        route = str(fact["route"])
        if (method, route) in seen_routes:
            continue
        seen_routes.add((method, route))
        runtime_path = _resolve_for_runtime(route)
        for ident_name, token in contexts:
            status, body, _err = _http(base, method, runtime_path, token=token)
            discovery.record_interaction(
                db, tid, method=method, path=runtime_path, status=status, identity=ident_name,
                response_excerpt=body[:4000], evidence_action_id=ev, source="runtime_probe")
            ev += 1
            recorded += 1
            if status is not None:
                observed.add((method, discovery.normalize_path(route)))
    return {"interactionsRecorded": recorded, "observedOperations": sorted(observed), "nextEvidenceId": ev}


def _browser_flow_ledger(db: Database, tid: str, base: str) -> dict[str, Any]:
    obs = browser_intel.BrowserObserver(db, tid, "ledger-order-flow", identity="alice", base_url=base)
    st, body, _ = _http(base, "GET", "/v1/orders/2", token="alice-token")
    obs.emit({"type": "navigation", "url": base + "/orders/2", "state": "draft"})
    obs.emit({"type": "network", "requestId": "ord-1", "method": "GET", "url": base + "/v1/orders/2",
              "status": st, "body": body})
    obs.emit({"type": "storage", "storageType": "localStorage", "key": "sessionToken", "value": "benchmark-secret-token"})
    obs.emit({"type": "ui_action", "action": "approve_click", "selector": "#approve"})
    st2, body2, _ = _http(base, "POST", "/v1/orders/2/approve", token="alice-token", body={})
    obs.emit({"type": "network", "requestId": "ord-2", "method": "POST", "url": base + "/v1/orders/2/approve",
              "status": st2, "body": body2})
    obs.emit({"type": "navigation", "url": base + "/orders/2", "state": "approved"})
    st3, body3, _ = _http(base, "GET", "/v1/orders/2", token="alice-token")
    obs.emit({"type": "network", "requestId": "ord-3", "method": "GET", "url": base + "/v1/orders/2",
              "status": st3, "body": body3})
    return obs.finalize(analyze=False)


def _browser_flow_helpdesk(db: Database, tid: str, base: str) -> dict[str, Any]:
    obs = browser_intel.BrowserObserver(db, tid, "helpdesk-ticket-flow", identity="alice", base_url=base)
    st, body, _ = _http(base, "GET", "/helpdesk/tickets/2", token="alice-token")
    obs.emit({"type": "navigation", "url": base + "/tickets/2", "state": "open"})
    obs.emit({"type": "network", "requestId": "tkt-1", "method": "GET", "url": base + "/helpdesk/tickets/2",
              "status": st, "body": body})
    obs.emit({"type": "ui_action", "action": "escalate_click", "selector": "#escalate"})
    st2, body2, _ = _http(base, "POST", "/helpdesk/tickets/2/escalate", token="alice-token", body={})
    obs.emit({"type": "network", "requestId": "tkt-2", "method": "POST", "url": base + "/helpdesk/tickets/2/escalate",
              "status": st2, "body": body2})
    obs.emit({"type": "navigation", "url": base + "/tickets/2", "state": "escalated"})
    st3, body3, _ = _http(base, "GET", "/helpdesk/tickets/2", token="alice-token")
    obs.emit({"type": "network", "requestId": "tkt-3", "method": "GET", "url": base + "/helpdesk/tickets/2",
              "status": st3, "body": body3})
    return obs.finalize(analyze=False)


def _workflow_transitions(workflows: list[dict[str, Any]]) -> set[tuple[str, str, str]]:
    out: set[tuple[str, str, str]] = set()
    for wf in workflows:
        for op in wf.get("operations") or []:
            if not isinstance(op, dict):
                continue
            label = f"{str(op.get('method') or 'POST').upper()} {discovery.normalize_path(str(op.get('path') or ''))}"
            out.add((label, str(op.get("fromState") or ""), str(op.get("toState") or "")))
    return out


def _run_app(app_key: str, cfg: dict[str, Any], base: str, t0: float,
             ground_truth_by_key: dict[tuple[str, str], str],
             negative_controls: set[tuple[str, str]]) -> dict[str, Any]:
    registry: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as td:
        db = Database(Path(td) / f"{app_key}.db")
        tid = app_key
        _seed_common(db, tid)
        policy_res = relationships.ingest_authorization_policy(db, tid, cfg["policy"])

        files = [{"path": rel, "language": lang, "content": (ROOT / rel).read_text(encoding="utf-8")}
                 for rel, lang in cfg["source_files"]]
        analysis = source_intel.analyze_source_files(db, tid, files)
        detected_routes = sorted({(f["method"], discovery.normalize_path(f["route"])) for f in analysis["routes"]})
        expected_routes = sorted(set(cfg["expected_routes"]))
        route_coverage = len(set(detected_routes) & set(expected_routes)) / max(1, len(expected_routes))
        detected_guards = {(f["method"], discovery.normalize_path(f["route"])): set(f["guards"]) for f in analysis["routes"]}
        guard_matches = sum(1 for k, exp in cfg["expected_guards"].items() if detected_guards.get(k) == exp)
        guard_accuracy = guard_matches / max(1, len(cfg["expected_guards"]))

        if app_key == "ledger_node":
            browser_summary = _browser_flow_ledger(db, tid, base)
        else:
            browser_summary = _browser_flow_helpdesk(db, tid, base)
        profiles = intelligence.list_identity_profiles(db, tid)
        explore = _explore_routes(db, tid, base, analysis, profiles)

        # automatic workflow mining from JSON interactions (browser sequence mining ran in finalize)
        mined_json = discovery.mine_workflows(db, tid)
        # aggregate mined workflow transitions across browser+network and JSON interaction mining
        raw_workflows: list[dict[str, Any]] = list(browser_summary.get("workflows") or [])
        # load workflow nodes persisted by both miners to compute reconstruction accuracy
        graph = intelligence.graph_payload(db, tid)
        persisted_wfs = [((n["properties"] or {}).get("workflow") or {}) for n in graph["nodes"] if n["kind"] == "workflow"]
        transitions = _workflow_transitions(persisted_wfs)
        expected_wf = {(w["operation"], w["from"], w["to"]) for w in cfg["expected_workflows"]}
        wf_matched = len(transitions & expected_wf)
        wf_spurious = len(transitions - expected_wf)

        # source/runtime correlation + authorization model + combined evidence + generation
        corr = source_intel.correlate_source_analysis(db, tid, analysis)
        auth_model = relationships.build_authorization_model(db, tid)
        relationships.advanced_differentials(db, tid)
        intelligence.generate_invariants(db, tid)
        gen = intelligence.generate_investigations(db, tid)
        ctx = discovery.execute_context_tasks(db, tid, max_tasks=20)
        intelligence.generate_investigation_plans(db, tid)
        combined = source_intel.build_combined_investigations(db, tid)

        invs = intelligence.list_investigations(db, tid)
        raw_confirmed = 0
        false_positives = 0
        duplicates = 0
        matched_keys: set[str] = set()
        negative_confirmed: list[str] = []
        results: list[dict[str, Any]] = []
        first_confirmed_t: float | None = None
        executed = 0
        for inv in invs:
            plan = inv.get("plan") or {}
            if not isinstance(plan.get("steps"), list) or not plan.get("steps"):
                continue
            res = execute_investigation(db, inv["id"], base_url=base, timeout_seconds=5)
            executed += 1
            verdict = verify_execution(db, inv["id"], res["executionId"])
            vstatus = verdict["status"]
            entry = {"id": inv["id"], "title": inv["title"], "category": inv["category"],
                     "planSource": inv.get("planSource"), "status": vstatus,
                     "impactModel": (res.get("assertions") or {}).get("impactModel"),
                     "continuation": verdict.get("continuation")}
            if vstatus == "confirmed":
                raw_confirmed += 1
                if first_confirmed_t is None:
                    first_confirmed_t = time.monotonic() - t0
                steps = plan.get("steps") or []
                action_step = next((s for s in steps if s.get("name") == "action"), steps[-1])
                key = (str(action_step.get("method") or "GET").upper(),
                       discovery.normalize_path(str(action_step.get("path") or "/")))
                entry["operation"] = f"{key[0]} {key[1]}"
                if key in negative_controls:
                    negative_confirmed.append(f"{key[0]} {key[1]}")
                    false_positives += 1
                elif key in ground_truth_by_key:
                    gt_key = ground_truth_by_key[key]
                    if gt_key in matched_keys:
                        duplicates += 1
                    else:
                        matched_keys.add(gt_key)
                else:
                    false_positives += 1
            results.append(entry)

        # authorization relationship checks
        auth_matches = 0
        auth_details = []
        for name, fn in cfg["auth_checks"]:
            try:
                ok = bool(fn(auth_model))
            except Exception:
                ok = False
            auth_matches += 1 if ok else 0
            auth_details.append({"check": name, "ok": ok})
        auth_accuracy = auth_matches / max(1, len(cfg["auth_checks"]))

        runtime_ops = {(i["method"], discovery.normalize_path(i["path"])) for i in discovery.list_interactions(db, tid)}
        runtime_coverage = len(runtime_ops & set(expected_routes)) / max(1, len(expected_routes))
        with db.session() as c:
            bevents = [dict(r) for r in c.execute("SELECT event_type,payload_json FROM browser_events WHERE target_id=?", (tid,)).fetchall()]
            tasks = [dict(r) for r in c.execute("SELECT kind,status,need FROM context_tasks WHERE target_id=?", (tid,)).fetchall()]
        raw_leak = any("benchmark-secret-token" in (r["payload_json"] or "") for r in bevents)

        registry.append({
            "app": app_key, "architecture": cfg["architecture"], "framework": cfg["framework"],
            "target": tid,
            "source": {"stats": analysis["stats"], "detectedRoutes": [f"{m} {p}" for m, p in detected_routes],
                       "expectedRoutes": [f"{m} {p}" for m, p in expected_routes],
                       "routeCoverage": round(route_coverage, 4),
                       "guardAccuracy": round(guard_accuracy, 4),
                       "guardDetails": {f"{m} {p}": sorted(g) for (m, p), g in detected_guards.items()}},
            "runtime": {"observedOperations": [f"{m} {p}" for m, p in sorted(runtime_ops)],
                        "expectedOperations": [f"{m} {p}" for m, p in expected_routes],
                        "coverage": round(runtime_coverage, 4),
                        "interactionsRecorded": explore["interactionsRecorded"] + browser_summary.get("interactions", 0)},
            "browser": {"events": len(bevents), "interactions": browser_summary.get("interactions", 0),
                        "workflowsMined": browser_summary.get("workflowsMined", 0),
                        "rawStorageSecretPersisted": raw_leak},
            "workflows": {"browserMined": browser_summary.get("workflowsMined", 0),
                          "jsonMined": mined_json.get("workflowsMined", 0),
                          "transitions": sorted(f"{a}:{b}->{c}" for a, b, c in transitions),
                          "expected": [f"{w['operation']}:{w['from']}->{w['to']}" for w in cfg["expected_workflows"]],
                          "matched": wf_matched, "expectedCount": len(expected_wf), "spuriousTransitions": wf_spurious,
                          "accuracy": round(wf_matched / max(1, len(expected_wf)), 4)},
            "authorization": {"accuracy": round(auth_accuracy, 4), "checks": auth_details,
                              "provenance": auth_model["provenance"],
                              "unknownPolicies": len(auth_model["unknownPolicies"]),
                              "contextTasksCreated": auth_model["contextTasksCreated"]},
            "pipeline": {"policy": policy_res, "sourceCorrelation": {
                "sourceRoutes": corr["sourceRoutes"], "runtimeOps": corr["runtimeOps"],
                "matchedRoutes": corr["matchedRoutes"], "discrepancies": len(corr["correlation"]["discrepancies"]),
                "inventoryGaps": len(corr["inventoryGaps"])},
                "generatedInvestigations": len(gen), "contextTasks": {
                    "total": len(tasks), "resolved": sum(1 for t in tasks if t["status"] == "resolved"),
                    "unavailable": sum(1 for t in tasks if t["status"] == "unavailable"),
                    "queued": sum(1 for t in tasks if t["status"] == "queued")},
                "combined": {"count": combined["count"], "enriched": combined["enriched"],
                             "created": combined["created"], "evidenceSourcesUnion": combined.get("evidenceSourcesUnion")}},
            "execution": {"totalInvestigations": len(invs), "executed": executed,
                          "rawConfirmed": raw_confirmed, "uniqueTrueConfirmed": len(matched_keys),
                          "matchedGroundTruth": sorted(matched_keys),
                          "duplicatesCollapsed": duplicates, "falsePositives": false_positives,
                          "negativeControlsConfirmed": negative_confirmed,
                          "timeToFirstConfirmedS": round(first_confirmed_t, 3) if first_confirmed_t is not None else None,
                          "results": results},
            "contextTasks": tasks,
        })
        return registry[-1]


def main(argv=None) -> dict[str, Any]:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", default="")
    ap.add_argument("--skip-legacy", action="store_true")
    args = ap.parse_args(argv)
    t0 = time.monotonic()

    legacy: dict[str, Any] = {}
    if not args.skip_legacy:
        from benchmarks import run_benchmark as v5
        with contextlib.redirect_stdout(io.StringIO()):
            v5_report = v5.main(["--output", ""])
        u = v5_report["upgraded"]
        legacy = {"schema": v5_report["schema"], "hypotheses_generated": u["hypotheses_generated"],
                  "auto_confirmed": u["auto_confirmed"], "auto_rejected": u["auto_rejected"],
                  "manual_rejected": u["manual_rejected"], "vulnerability_recall": u["vulnerability_recall"],
                  "mined_workflows": v5_report.get("mined_workflows"),
                  "context_tasks": {k: v5_report["context_tasks"].get(k) for k in ("tasksExecuted", "resolved", "unavailable")},
                  "caveat": v5_report.get("caveat")}

    ground_truth_by_key: dict[tuple[str, str], str] = {}
    negative_controls: set[tuple[str, str]] = set()
    for app_key, cfg in APPS.items():
        for gt_key, op in cfg["ground_truth"].items():
            ground_truth_by_key[op] = gt_key
        negative_controls |= set(cfg["negative_controls"])
    gt_total = sum(len(cfg["ground_truth"]) for cfg in APPS.values())

    apps_out: dict[str, Any] = {}
    node_app = NodeApp()
    fd_app = UvicornApp()
    try:
        node_base = node_app.start()
        apps_out["ledger_node"] = _run_app("ledger_node", APPS["ledger_node"], node_base, t0,
                                           ground_truth_by_key, negative_controls)
        fd_base = fd_app.start()
        apps_out["helpdesk_fastapi"] = _run_app("helpdesk_fastapi", APPS["helpdesk_fastapi"], fd_base, t0,
                                                ground_truth_by_key, negative_controls)
    finally:
        node_app.stop()
        fd_app.stop()

    entries = list(apps_out.values())
    detected_routes_total = sum(len(e["source"]["expectedRoutes"]) for e in entries)
    routes_hit = sum(len(set(e["source"]["detectedRoutes"]) & set(e["source"]["expectedRoutes"])) for e in entries)
    guard_ok = sum(round(e["source"]["guardAccuracy"] * len(e["source"]["expectedRoutes"])) for e in entries)
    # precise guard accuracy from details
    guard_total = 0
    guard_matched = 0
    for app_key, e in apps_out.items():
        cfg = APPS[app_key]
        guard_total += len(cfg["expected_guards"])
        for op, exp in cfg["expected_guards"].items():
            key = f"{op[0]} {op[1]}"
            guard_matched += 1 if set(e["source"]["guardDetails"].get(key) or []) == exp else 0
    runtime_total = sum(len(e["runtime"]["expectedOperations"]) for e in entries)
    runtime_hit = sum(len(set(e["runtime"]["observedOperations"]) & set(e["runtime"]["expectedOperations"])) for e in entries)
    wf_matched = sum(e["workflows"]["matched"] for e in entries)
    wf_expected = sum(e["workflows"]["expectedCount"] for e in entries)
    wf_spurious = sum(e["workflows"]["spuriousTransitions"] for e in entries)
    auth_matched = sum(round(e["authorization"]["accuracy"] * len(APPS[k]["auth_checks"])) for k, e in apps_out.items())
    auth_total = sum(len(APPS[k]["auth_checks"]) for k in apps_out)
    raw_confirmed = sum(e["execution"]["rawConfirmed"] for e in entries)
    unique_confirmed = sum(e["execution"]["uniqueTrueConfirmed"] for e in entries)
    duplicates = sum(e["execution"]["duplicatesCollapsed"] for e in entries)
    false_positives = sum(e["execution"]["falsePositives"] for e in entries)
    first_times = [e["execution"]["timeToFirstConfirmedS"] for e in entries if e["execution"]["timeToFirstConfirmedS"] is not None]
    resolved_tasks = sum(e["pipeline"]["contextTasks"]["resolved"] for e in entries)
    total_tasks = sum(e["pipeline"]["contextTasks"]["total"] for e in entries)
    unavailable_tasks = sum(e["pipeline"]["contextTasks"]["unavailable"] for e in entries)

    report = {
        "schema": "rth-phase2-benchmark-v6",
        "mode": "controlled_cross_framework_local_labs",
        "caveat": "Local synthetic/controlled Node+FastAPI labs only; no real mature-application or competitor "
                  "evidence. No LLM tokens were used by the deterministic discovery pipeline; cost is local runtime only.",
        "legacy_v5": legacy,
        "apps": apps_out,
        "metrics": {
            "source_analysis_coverage": round(routes_hit / max(1, detected_routes_total), 4),
            "source_routes_detected": routes_hit, "source_routes_expected": detected_routes_total,
            "source_guard_detection_accuracy": round(guard_matched / max(1, guard_total), 4),
            "source_guards_exact_matches": guard_matched, "source_guards_expected": guard_total,
            "runtime_observation_coverage": round(runtime_hit / max(1, runtime_total), 4),
            "runtime_operations_observed": runtime_hit, "runtime_operations_expected": runtime_total,
            "workflow_reconstruction_accuracy": round(wf_matched / max(1, wf_expected), 4),
            "workflow_transitions_matched": wf_matched, "workflow_transitions_expected": wf_expected,
            "workflow_spurious_transitions": wf_spurious,
            "authorization_relationship_accuracy": round(auth_matched / max(1, auth_total), 4),
            "authorization_checks_matched": auth_matched, "authorization_checks_expected": auth_total,
            "context_tasks_total": total_tasks, "context_tasks_resolved": resolved_tasks,
            "context_tasks_unavailable": unavailable_tasks,
            "context_task_resolution_rate": round(resolved_tasks / max(1, total_tasks), 4),
            "ground_truth_findings": gt_total,
            "confirmed_investigations_raw": raw_confirmed,
            "unique_confirmed_findings": unique_confirmed,
            "duplicate_confirmations_collapsed": duplicates,
            "false_positives": false_positives,
            "false_positive_rate": round(false_positives / max(1, false_positives + unique_confirmed), 4),
            "raw_false_positive_rate": round(false_positives / max(1, raw_confirmed), 4),
            "vulnerability_recall": round(unique_confirmed / max(1, gt_total), 4),
            "precision": round(unique_confirmed / max(1, unique_confirmed + false_positives), 4),
            "time_to_first_confirmed_s": round(min(first_times), 3) if first_times else None,
            "runtime_s": round(time.monotonic() - t0, 3),
            "model_tokens": 0,
            "estimated_cost_usd": 0.0,
            "cost_per_confirmed_finding_usd": 0.0,
            "cost_note": "local deterministic execution, no paid API/LLM tokens; infrastructure cost excluded",
        },
    }
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    main()
