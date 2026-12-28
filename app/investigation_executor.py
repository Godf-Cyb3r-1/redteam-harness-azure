"""Generic bounded investigation executor for structured plans.

Plan format (stored in investigations.plan_json):
{
  "steps": [
    {"name":"action", "identity":"alice-viewer", "method":"GET", "path":"/api/projects/1",
     "headers":{}, "body":null,
     "expect_secure": {"status_in":[401,403,404]}}
  ],
  "cleanup": [ ...same step shape... ],
  "replay": true,
  "timeoutSeconds": 10,
  "maxSteps": 20
}
A step with expect_secure defines the secure behavior. If that expectation fails the
executed behavior is a security violation candidate; verification only confirms after
integrity-checked execution + successful replay.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from . import intelligence
from .db import Database, now_iso


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _profile_headers(profiles: list[dict[str, Any]], name: str | None) -> tuple[dict[str, str], str | None]:
    if not name:
        return {}, None
    for p in profiles:
        if p.get("name") == name:
            headers = {str(k): str(v) for k, v in (p.get("headers") or {}).items()}
            cookies = p.get("cookies") or {}
            if cookies and "Cookie" not in headers and "cookie" not in headers:
                headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
            return headers, name
    return {}, name


_SENSITIVE_RESPONSE_KEY_RE = re.compile(
    r"(secret|password|passwd|token|api[_-]?key|email|ssn|credit[_-]?card|card[_-]?number|iban|"
    r"salary|medical|cost|margin|private|access[_-]?key|session)",
    re.I,
)


def _json_path_get(obj: Any, path: str) -> tuple[bool, Any]:
    """Resolve a dotted JSON path with optional [index] segments."""
    if not path:
        return True, obj
    cur = obj
    for part in str(path).split("."):
        if part == "":
            continue
        # handle key[index] or standalone [index]
        m = re.match(r"^([^\[]*)(?:\[(\d+)\])?$", part)
        if not m:
            return False, None
        key, idx = m.group(1), m.group(2)
        if key:
            if isinstance(cur, dict) and key in cur:
                cur = cur[key]
            elif isinstance(cur, list):
                try:
                    cur = cur[int(key)]
                except Exception:
                    return False, None
            else:
                return False, None
        if idx is not None:
            if isinstance(cur, list):
                try:
                    cur = cur[int(idx)]
                except Exception:
                    return False, None
            else:
                return False, None
    return True, cur


def _parse_json_body(body: Any) -> Any:
    if isinstance(body, (dict, list)):
        return body
    try:
        return json.loads(str(body or ""))
    except Exception:
        return None


def _has_sensitive_response_field(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if _SENSITIVE_RESPONSE_KEY_RE.search(str(k)) and v not in (None, "", [], {}):
                return True
            if isinstance(v, (dict, list)) and _has_sensitive_response_field(v):
                return True
    elif isinstance(obj, list):
        return any(_has_sensitive_response_field(x) for x in obj[:30])
    return False


def _http_step(base_url: str, step: dict[str, Any], profiles: list[dict[str, Any]],
               timeout: float) -> dict[str, Any]:
    method = str(step.get("method") or "GET").upper()
    path = str(step.get("path") or "/")
    if "://" in path:
        raise ValueError("absolute URLs are not allowed in investigation steps; use path only")
    url = base_url.rstrip("/") + "/" + path.lstrip("/")
    headers, ident = _profile_headers(profiles, step.get("identity"))
    for k, v in (step.get("headers") or {}).items():
        headers[str(k)] = str(v)
    body = step.get("body")
    data = None
    if body is not None:
        data = json.dumps(body).encode() if not isinstance(body, str) else body.encode()
        if not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/json"
    req = Request(url, data=data, headers=headers, method=method)
    started = time.monotonic()
    status = None
    text = ""
    error = ""
    try:
        with urlopen(req, timeout=timeout) as resp:
            status = int(resp.status)
            text = resp.read(4000).decode("utf-8", "replace")
    except HTTPError as exc:
        status = int(exc.code)
        try:
            text = exc.read(4000).decode("utf-8", "replace")
        except Exception:
            text = ""
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"[:300]
    elapsed_ms = int((time.monotonic() - started) * 1000)
    result = {
        "name": str(step.get("name") or f"step-{method}-{path}"),
        "identity": ident, "request": {"method": method, "path": path, "headers": sorted(headers.keys()),
                                       "body": body},
        "response": {"status": status, "body": text, "sha256": _sha(text), "length": len(text)},
        "elapsedMs": elapsed_ms, "error": error,
    }
    return result


def _eval_expect(expect: dict[str, Any], resp: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    status = resp["response"]["status"]
    body = resp["response"]["body"]
    if status is None:
        return False, ["request failed before receiving a response"]
    ok = True
    if "status_in" in expect and status not in [int(x) for x in expect["status_in"]]:
        ok = False; reasons.append(f"status {status} not in expected secure statuses {expect['status_in']}")
    if "status_not_in" in expect and status in [int(x) for x in expect["status_not_in"]]:
        ok = False; reasons.append(f"status {status} matched forbidden secure status {expect['status_not_in']}")
    if "body_contains" in expect and str(expect["body_contains"]) not in body:
        ok = False; reasons.append(f"response body missing required token {expect['body_contains']!r}")
    if "body_not_contains" in expect and str(expect["body_not_contains"]) in body:
        ok = False; reasons.append(f"response body contains forbidden token {expect['body_not_contains']!r}")
    if "json_equals" in expect and isinstance(expect["json_equals"], dict):
        try:
            parsed = json.loads(body)
        except Exception:
            parsed = None
        if not isinstance(parsed, dict) or any(parsed.get(k) != v for k, v in expect["json_equals"].items()):
            ok = False; reasons.append(f"JSON fields did not equal {expect['json_equals']}")
    parsed_obj = None
    parsed_ready = False
    def _parsed() -> Any:
        nonlocal parsed_obj, parsed_ready
        if not parsed_ready:
            parsed_obj = _parse_json_body(body)
            parsed_ready = True
        return parsed_obj
    if any(k in expect for k in ("json_path_exists", "json_path_absent", "json_path_equals", "json_path_not_equals")):
        obj = _parsed()
        paths_exists = expect.get("json_path_exists")
        if paths_exists is not None:
            paths = paths_exists if isinstance(paths_exists, list) else [paths_exists]
            for p in paths:
                found, val = _json_path_get(obj, str(p))
                if not found or val is None:
                    ok = False
                    reasons.append(f"JSON path {p!r} missing or null")
        paths_absent = expect.get("json_path_absent")
        if paths_absent is not None:
            paths = paths_absent if isinstance(paths_absent, list) else [paths_absent]
            for p in paths:
                found, val = _json_path_get(obj, str(p))
                if found and val not in (None, "", [], {}):
                    ok = False
                    reasons.append(f"JSON path {p!r} unexpectedly present with value")
        if isinstance(expect.get("json_path_equals"), dict):
            for p, wanted in expect["json_path_equals"].items():
                found, val = _json_path_get(obj, str(p))
                if not found or val != wanted:
                    ok = False
                    reasons.append(f"JSON path {p!r} did not equal expected value")
        if isinstance(expect.get("json_path_not_equals"), dict):
            for p, unwanted in expect["json_path_not_equals"].items():
                found, val = _json_path_get(obj, str(p))
                if found and val == unwanted:
                    ok = False
                    reasons.append(f"JSON path {p!r} matched forbidden value")
    return ok, reasons


def _iter_json_fields(obj: Any, path: str = "") -> list[tuple[str, str, Any]]:
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}" if path else k
            if isinstance(v, (str, int, float, bool)):
                out.append((k, p, v))
            else:
                out.extend(_iter_json_fields(v, p))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(_iter_json_fields(v, f"{path}[{i}]"))
    return out


def _evaluate_impact(plan: dict[str, Any], first: dict[str, Any], failed_assertions: list[dict[str, Any]]) -> dict[str, Any]:
    impact = plan.get("impact") if isinstance(plan.get("impact"), dict) and plan.get("impact") else {
        "type": "unauthorized_access", "require2xx": True}
    steps = {s["name"]: s for s in first.get("steps") or []}
    typ = str(impact.get("type") or "unauthorized_access")
    step_name = str(impact.get("stepName") or (failed_assertions[0]["step"] if failed_assertions else "action"))
    target = steps.get(step_name) or (first.get("steps") or [{}])[0]
    status = target.get("response", {}).get("status")
    body = str(target.get("response", {}).get("body") or "")
    evidence: dict[str, Any] = {"type": typ, "step": target.get("name"), "status": status}
    demonstrated = False
    if typ == "unauthorized_data_exposure":
        markers = [str(m) for m in (impact.get("markers") or []) if str(m)]
        if markers:
            found = [m for m in markers if m in body]
            demonstrated = bool(found)
            evidence["markersFound"] = found
        elif impact.get("strict"):
            found_ev = []
            parsed = _parse_json_body(body)
            for p in impact.get("evidenceJsonPaths") or []:
                okp, val = _json_path_get(parsed, str(p))
                if okp and val not in (None, "", [], {}):
                    found_ev.append(p)
            evidence["evidenceJsonPathsFound"] = found_ev
            evidence["sensitiveResponseField"] = _has_sensitive_response_field(parsed)
            demonstrated = bool(found_ev or evidence["sensitiveResponseField"])
        else:
            demonstrated = bool(isinstance(status, int) and 200 <= status < 300 and body.strip())
            evidence["fallback"] = "2xx non-empty body"
    elif typ == "invalid_workflow_transition":
        pre = steps.get(str(impact.get("preconditionStep") or "precondition")) or {}
        post = steps.get(str(impact.get("postconditionStep") or "postcondition")) or {}
        pre_body = str(pre.get("response", {}).get("body") or "").strip()
        post_body = str(post.get("response", {}).get("body") or "").strip()
        state_field = str(impact.get("stateField") or "")
        changed = False
        if state_field:
            pre_obj = _parse_json_body(pre_body)
            post_obj = _parse_json_body(post_body)
            pre_ok, pre_val = _json_path_get(pre_obj, state_field)
            post_ok, post_val = _json_path_get(post_obj, state_field)
            if pre_ok and post_ok and pre_val is not None and post_val is not None:
                changed = bool(str(pre_val) != str(post_val))
                evidence.update({"stateField": state_field, "preState": pre_val, "postState": post_val})
            else:
                evidence["stateFieldMissing"] = True
        else:
            changed = bool(pre_body and post_body and pre_body != post_body)
        demonstrated = bool(changed and failed_assertions)
        evidence.update({"precondition": pre_body[:300], "postcondition": post_body[:300], "stateChanged": changed})
    elif typ in ("tenant_boundary_violation", "ownership_boundary_violation"):
        caller = str(impact.get("callerTenant") or impact.get("callerOwner") or "")
        fields = set(str(f) for f in (impact.get("fields") or ["tenant", "tenantId", "tenant_id", "organizationId", "owner", "ownerId"]))
        vals = []
        try:
            parsed = json.loads(body)
            vals = [v for k, _p, v in _iter_json_fields(parsed) if k in fields]
        except Exception:
            vals = []
        evidence["observedBoundaryValues"] = vals[:5]
        demonstrated = bool(caller and any(str(v) != caller for v in vals))
    else:  # unauthorized_access (2xx fallback + optional boundary evidence)
        caller = str(impact.get("callerTenant") or "")
        fields = set(str(f) for f in (impact.get("fields") or []))
        if caller and fields:
            try:
                parsed = json.loads(body)
                vals = [v for k, _p, v in _iter_json_fields(parsed) if k in fields]
                if any(str(v) != caller for v in vals):
                    demonstrated = True
                    evidence["boundaryValues"] = vals[:5]
            except Exception:
                pass
        if not demonstrated and impact.get("strict"):
            parsed = _parse_json_body(body)
            found_ev = []
            for p in impact.get("evidenceJsonPaths") or []:
                okp, val = _json_path_get(parsed, str(p))
                if okp and val not in (None, "", [], {}):
                    found_ev.append(p)
            markers = [str(m) for m in (impact.get("markers") or []) if str(m)]
            found_markers = [m for m in markers if m in body]
            sensitive = _has_sensitive_response_field(parsed)
            demonstrated = bool(found_ev or found_markers or sensitive)
            evidence.update({"evidenceJsonPathsFound": found_ev, "markersFound": found_markers,
                             "sensitiveResponseField": sensitive, "strict": True})
        elif not demonstrated and impact.get("require2xx", True):
            demonstrated = bool(isinstance(status, int) and 200 <= status < 300 and body.strip())
    evidence["demonstrated"] = bool(demonstrated)
    return evidence


def _step_for_pass(step: dict[str, Any], pass_name: str) -> dict[str, Any]:
    if pass_name != "replay":
        return step
    replay = step.get("replay")
    if not isinstance(replay, dict):
        return step
    merged = {k: v for k, v in step.items() if k != "replay"}
    for key in ("identity", "method", "path", "headers", "body"):
        if key in replay and replay.get(key) is not None:
            merged[key] = replay[key]
    return merged


def _run_plan_once(base_url: str, plan: dict[str, Any], profiles: list[dict[str, Any]],
                   timeout: float, *, pass_name: str = "initial") -> dict[str, Any]:
    steps = plan.get("steps") if isinstance(plan.get("steps"), list) else []
    cleanup = plan.get("cleanup") if isinstance(plan.get("cleanup"), list) else []
    results: list[dict[str, Any]] = []
    assertions: list[dict[str, Any]] = []
    for step in steps[:int(plan.get("maxSteps") or 20)]:
        if not isinstance(step, dict):
            continue
        step_run = _step_for_pass(step, pass_name)
        res = _http_step(base_url, step_run, profiles, timeout)
        results.append(res)
        expect = step_run.get("expect_secure") if isinstance(step_run.get("expect_secure"), dict) else None
        if expect:
            ok, reasons = _eval_expect(expect, res)
            assertions.append({"step": res["name"], "expect": expect, "secureHolds": ok,
                               "reasons": reasons, "observedStatus": res["response"]["status"]})
    cleanup_results: list[dict[str, Any]] = []
    for step in cleanup[:10]:
        if isinstance(step, dict):
            cleanup_results.append(_http_step(base_url, _step_for_pass(step, pass_name), profiles, timeout))
    return {"steps": results, "cleanup": cleanup_results, "assertions": assertions}


def execute_investigation(db: Database, investigation_id: str, *, base_url: str,
                          timeout_seconds: float = 10.0) -> dict[str, Any]:
    """Execute an investigation's structured plan twice (plus cleanup) and persist evidence."""
    intelligence.ensure_schema(db)
    with db.session() as c:
        inv = c.execute("SELECT * FROM investigations WHERE id=?", (investigation_id,)).fetchone()
    if inv is None:
        raise ValueError(f"Investigation '{investigation_id}' not found")
    plan = intelligence._jload(inv["plan_json"], {})
    if not isinstance(plan, dict) or not isinstance(plan.get("steps"), list) or not plan.get("steps"):
        raise ValueError("Investigation has no structured execution plan.")
    parsed = urlsplit(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Invalid base_url")
    profiles = intelligence.list_identity_profiles(db, inv["target_id"])
    with db.session() as c:
        c.execute("UPDATE investigations SET status='executing', updated_at=? WHERE id=?", (now_iso(), investigation_id))
    timeout = float(plan.get("timeoutSeconds") or timeout_seconds)
    timeout = max(1.0, min(timeout, 60.0))
    first = _run_plan_once(base_url, plan, profiles, timeout, pass_name="initial")
    replay_enabled = bool(plan.get("replay", True))
    second = (_run_plan_once(base_url, plan, profiles, timeout, pass_name="replay")
              if replay_enabled else {"steps": [], "cleanup": [], "assertions": []})
    # Integrity manifest covers all request/response artifacts.
    manifest = []
    for pass_name, run in (("initial", first), ("replay", second)):
        for item in run["steps"] + run["cleanup"]:
            manifest.append({
                "pass": pass_name, "name": item["name"],
                "request": item["request"],
                "responseStatus": item["response"]["status"],
                "responseSha256": item["response"]["sha256"],
                "length": item["response"]["length"],
                "error": item["error"],
            })
    integrity = _sha(_canonical({"plan": plan, "manifest": manifest}))
    # Security violation observed iff a secure expectation failed.
    substantive = [a for a in first["assertions"]]
    observed_secure_holds = bool(substantive) and all(a["secureHolds"] for a in substantive)
    vulnerability_observed = bool(substantive) and any(not a["secureHolds"] for a in substantive)
    if replay_enabled and second["assertions"]:
        replay_ok = [a["secureHolds"] for a in second["assertions"]] == [a["secureHolds"] for a in substantive]
    else:
        replay_ok = False
    failed_assertions = [a for a in substantive if not a["secureHolds"]]
    impact_model = _evaluate_impact(plan, first, failed_assertions) if vulnerability_observed else {
        "type": "none", "demonstrated": False}
    impact_verified = bool(vulnerability_observed and impact_model.get("demonstrated"))
    second_substantive = [a for a in second["assertions"]]
    second_failed = [a for a in second_substantive if not a["secureHolds"]]
    if replay_enabled and second_substantive and replay_ok and second_failed:
        replay_impact_model = _evaluate_impact(plan, second, second_failed)
    else:
        replay_impact_model = {"type": "none", "demonstrated": False}
    replay_impact_verified = bool(replay_impact_model.get("demonstrated"))
    assertions_summary = {
        "evaluated": len(substantive), "secureHolds": observed_secure_holds,
        "vulnerabilityObserved": vulnerability_observed, "impactVerified": impact_verified,
        "impactModel": impact_model,
        "replayEnabled": replay_enabled, "replayConsistent": replay_ok,
        "replayImpactVerified": replay_impact_verified,
        "replayImpactModel": replay_impact_model,
        "failed": failed_assertions,
    }
    # Untrusted intel references are recorded for traceability only and never alter verification criteria.
    try:
        from .intel_providers import integration as _intel_integration
        intel_ctx = _intel_integration.intel_execution_context(db, investigation_id)
        if intel_ctx:
            assertions_summary["intelContext"] = intel_ctx
    except Exception:
        pass
    executed_at = now_iso()
    with db.session() as c:
        cur = c.execute(
            """INSERT INTO execution_runs(target_id,investigation_id,base_url,plan_json,steps_json,
               assertions_json,replay_json,artifact_manifest_json,integrity_hash,status,error,executed_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (inv["target_id"], investigation_id, base_url, _canonical(plan), _canonical(first["steps"]),
             _canonical(assertions_summary), _canonical(second), _canonical(manifest), integrity,
             "completed" if substantive else "error",
             "" if substantive else "plan had no expect_secure assertions", executed_at),
        )
        exec_id = int(cur.lastrowid)
        history = intelligence._jload(inv["history_json"], [])
        history.append({"at": executed_at, "event": "execution", "executionId": exec_id,
                        "integrityHash": integrity})
        c.execute("UPDATE investigations SET status=?, history_json=?, updated_at=? WHERE id=?",
                  ("verification_required", _canonical(history[-100:]), executed_at, investigation_id))
    return {"executionId": exec_id, "investigationId": investigation_id, "integrityHash": integrity,
            "steps": first["steps"], "cleanup": first["cleanup"], "assertions": assertions_summary,
            "manifest": manifest}


def verify_execution(db: Database, investigation_id: str, execution_id: int) -> dict[str, Any]:
    """Independent deterministic verification from a persisted execution only."""
    intelligence.ensure_schema(db)
    with db.session() as c:
        inv = c.execute("SELECT * FROM investigations WHERE id=?", (investigation_id,)).fetchone()
        ex = c.execute("SELECT * FROM execution_runs WHERE id=? AND investigation_id=?", (execution_id, investigation_id)).fetchone()
    if inv is None:
        raise ValueError(f"Investigation '{investigation_id}' not found")
    if ex is None:
        raise ValueError("Execution evidence not found for this investigation.")
    plan = intelligence._jload(ex["plan_json"], {})
    manifest = intelligence._jload(ex["artifact_manifest_json"], [])
    expected_integrity = _sha(_canonical({"plan": plan, "manifest": manifest}))
    integrity_ok = expected_integrity == ex["integrity_hash"]
    assertions = intelligence._jload(ex["assertions_json"], {})
    replay_ok = bool(assertions.get("replayConsistent"))
    replay_impact_ok = bool(assertions.get("replayImpactVerified"))
    replay_enabled = bool(assertions.get("replayEnabled"))
    vulnerable = bool(assertions.get("vulnerabilityObserved"))
    impact_ok = bool(assertions.get("impactVerified"))
    executed_ok = ex["status"] == "completed" and bool(assertions.get("evaluated"))
    artifacts_ok = bool(manifest) and all(m.get("responseSha256") for m in manifest)
    strict_replay_impact = bool(plan.get("multiCondition") or plan.get("replayPolicy") == "fresh-object")
    replay_reproduced = replay_ok and (replay_impact_ok if (replay_enabled and strict_replay_impact) else True)
    if not executed_ok or not integrity_ok:
        status, reason = "inconclusive", "Execution incomplete or artifact integrity check failed."
    elif vulnerable and not impact_ok:
        status, reason = "inconclusive", "Secure expectation failed without demonstrated successful state/data impact (response mismatch alone is not confirmed)."
    elif vulnerable and impact_ok and replay_reproduced and artifacts_ok:
        status, reason = "confirmed", "Secure expectation failed with demonstrated impact on initial and replay executions with integrity-checked artifacts."
    elif vulnerable and impact_ok and artifacts_ok:
        status, reason = "probable", "Secure expectation failed with demonstrated impact initially but replay did not reproduce consistently."
    elif not vulnerable:
        status, reason = "rejected", "Secure expectations held; hypothesized vulnerability not observed."
    else:
        status, reason = "inconclusive", "Evidence insufficient for classification."
    ts = now_iso()
    with db.session() as c:
        c.execute(
            """INSERT INTO verification_records(target_id,investigation_id,expected_behavior,actual_behavior,
               assertion_passed,reproducible,artifact_hash,status,reason,evidence_json,created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (ex["target_id"], investigation_id, str(inv["expected_secure"] or "")[:1500],
             str(inv["expected_vulnerable"] or "")[:1500],
             1 if vulnerable else 0, 1 if replay_ok else 0, ex["integrity_hash"], status, reason,
             _canonical({"executionId": execution_id, "assertions": assertions, "integrityHash": ex["integrity_hash"]}),
             ts),
        )
        history = intelligence._jload(inv["history_json"], [])
        history.append({"at": ts, "event": f"verification:{status}", "executionId": execution_id,
                        "reason": reason})
        inv_status = {"confirmed": "verified", "probable": "verification_required",
                      "rejected": "rejected", "inconclusive": "inconclusive"}.get(status, "inconclusive")
        c.execute("UPDATE investigations SET status=?, verification_status=?, history_json=?, updated_at=? WHERE id=?",
                  (inv_status, status, _canonical(history[-100:]), ts, investigation_id))
    continuation = intelligence.continue_investigation(db, investigation_id, verification_status=status,
                                                       execution_id=execution_id)
    intelligence.refresh_coverage(db, ex["target_id"])
    return {"investigationId": investigation_id, "executionId": execution_id, "status": status,
            "investigationStatus": inv_status,
            "reason": reason, "integrityHash": ex["integrity_hash"], "replayConsistent": replay_ok,
            "continuation": continuation, "verifiedAt": ts}
