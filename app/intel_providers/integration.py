"""Bridge normalized external intelligence into the existing graph/relationships/discovery/
planning/execution pipeline.

External intelligence only generates traceable hypotheses. It never creates findings and
never supplies executable payloads to the planner or executor.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any

from . import normalizer, sync
from .normalizer import sanitize_untrusted_text, slugify
from .schemas import utc_now


def _intel():
    from .. import intelligence
    return intelligence


def _graph_query():
    from .. import graph_query
    return graph_query


_STOP = {
    "api", "v1", "v2", "v3", "rest", "graphql", "http", "https", "get", "post", "put", "patch",
    "delete", "id", "by", "to", "from", "the", "a", "an", "of", "for", "on", "in", "with", "and",
    "or", "item", "items", "list", "detail", "details", "resource", "resources",
    "ui", "ui-api", "web", "browser",
}


def _stem(tok: str) -> str:
    t = str(tok or "").lower().strip("_-")
    if len(t) > 4 and t.endswith("ies"):
        return t[:-3] + "y"
    if len(t) > 4 and t.endswith(("sses", "xes", "zes", "ches", "shes")):
        return t[:-2]
    if len(t) > 3 and t.endswith("s") and not t.endswith("ss"):
        return t[:-1]
    return t


def _tokens(text: str, *, keep_stop: bool = False) -> list[str]:
    raw = re.findall(r"[a-zA-Z][a-zA-Z0-9_-]{1,40}", str(text or "").lower())
    out: list[str] = []
    for w in raw:
        w = w.strip("_-")
        if not w:
            continue
        if not keep_stop and (w in _STOP or _stem(w) in _STOP):
            continue
        st = _stem(w)
        if st not in out:
            out.append(st)
    return out[:24]


def _parse_json(raw: Any, default: Any) -> Any:
    try:
        v = json.loads(raw) if isinstance(raw, str) else raw
        return v if isinstance(v, type(default)) else default
    except Exception:
        return default


def _auth_model_for(db: Any, target_id: str) -> dict[str, Any]:
    from .. import relationships
    try:
        return relationships.build_authorization_model(db, target_id)
    except Exception:
        return {"operationPolicies": {}, "resources": {}, "memberships": []}


# --------------------------------------------------------------------------- target feature extraction
def extract_target_features(db: Any, target_id: str) -> dict[str, Any]:
    """Classify target operations/workflows/technologies/protections into feature records."""
    intelligence = _intel()
    intelligence.ensure_schema(db)
    graph = intelligence.graph_payload(db, target_id)
    nodes = {n["key"]: n for n in graph["nodes"]}
    profiles = intelligence.list_identity_profiles(db, target_id)
    object_contexts: list[dict[str, Any]] = []
    for n in graph["nodes"]:
        if n["kind"] != "object":
            continue
        props = n.get("properties") or {}
        sample = props.get("sampleIds") if isinstance(props.get("sampleIds"), dict) else {}
        sid = None
        for k in ("id", "invoice_id", "order_id", "project_id", "ticket_id"):
            if sample.get(k) is not None:
                sid = str(sample[k]); break
        if sid is None and sample:
            sid = str(next(iter(sample.values())))
        if sid is None:
            continue
        object_contexts.append({
            "name": str(n.get("name") or ""),
            "sampleId": sid,
            "tenant": str(props.get("tenant") or props.get("org") or props.get("observedTenant") or ""),
            "owner": str(props.get("owner") or props.get("observedOwner") or ""),
            "source": n.get("source") or "",
        })
    # operations
    comp_for_op: dict[str, str] = {}
    for e in graph["edges"]:
        if e["relation"] == "exposes_operation" and e["to"] in nodes:
            comp_for_op[e["to"]] = str(nodes.get(e["from"], {}).get("name") or "")
    features: list[dict[str, Any]] = []
    for n in graph["nodes"]:
        if n["kind"] != "operation":
            continue
        props = n.get("properties") or {}
        method = str(props.get("method") or "").upper()
        path = str(props.get("path") or "")
        if not method or not path:
            continue
        from .. import discovery
        norm = discovery.normalize_path(path)
        seg_tokens: list[str] = []
        for seg in norm.split("/"):
            if not seg or seg.startswith("{"):
                continue
            seg_tokens.extend(_tokens(seg))
        # body/query parameters add feature context without becoming route identity
        param_tokens: list[str] = []
        for p in props.get("parameters") or []:
            if isinstance(p, dict) and p.get("name"):
                pname = str(p["name"])
                if not re.search(r"(^id$|_id$|Id$)", pname):
                    param_tokens.extend(_tokens(pname))
        for bf in props.get("bodyFields") or []:
            if not re.search(r"(^id$|_id$|Id$)", str(bf)):
                param_tokens.extend(_tokens(str(bf)))
        workflow_name = str(props.get("workflow") or "")
        wf_tokens = _tokens(workflow_name) if workflow_name else []
        phrase_tokens = list(dict.fromkeys(wf_tokens + seg_tokens))
        # match object context by resource token in path, else fall back to generic sample object
        obj_ctx = None
        path_tok_set = set(seg_tokens)
        matching_ctx = [ctx for ctx in object_contexts
                        if ctx.get("sampleId") and (set(_tokens(ctx["name"])) & path_tok_set)]
        if matching_ctx:
            # Prefer observed object contexts that carry tenant/owner context over bare path nodes.
            with_boundary = [c for c in matching_ctx if c.get("tenant") or c.get("owner")]
            obj_ctx = (with_boundary or matching_ctx)[0]
        if obj_ctx is None and object_contexts:
            with_boundary = [c for c in object_contexts if c.get("tenant") or c.get("owner")]
            obj_ctx = (with_boundary or object_contexts)[0]
        sample_id = obj_ctx["sampleId"] if obj_ctx and "{" in norm else None
        has_object = "{" in norm
        features.append({
            "kind": "operation", "featureKey": f"{method} {norm}",
            "label": " ".join(phrase_tokens) or f"{method.lower()} {norm}",
            "phrase": " ".join(phrase_tokens), "keywords": list(dict.fromkeys(phrase_tokens + param_tokens)),
            "phrase_stem_tokens": _tokens(" ".join(phrase_tokens)),
            "stem_tokens": _tokens(" ".join(phrase_tokens + param_tokens)),
            "operationKey": n["key"], "method": method, "path": norm, "sourcePath": str(props.get("sourceRoute") or path),
            "hasObjectParam": has_object, "objectContext": obj_ctx, "sampleId": sample_id,
            "securityRequired": bool(props.get("securityRequired")),
            "allowedRoles": [str(r).lower() for r in (props.get("allowedRoles") or [])],
            "tenantScoped": bool(props.get("tenantScoped")),
            "ownershipRequirement": str(props.get("ownershipRequirement") or ""),
            "workflowName": workflow_name, "fromState": str(props.get("fromState") or ""),
            "toState": str(props.get("toState") or ""), "hasWorkflowModel": bool(workflow_name or props.get("fromState")),
            "component": comp_for_op.get(n["key"], ""),
            "operationType": "workflow" if method.lower() in ("post", "put", "patch", "delete") else "read",
            "identities": [{"name": p["name"], "role": str(p.get("role") or "").lower(),
                            "tenant": str(p.get("tenant") or "")} for p in profiles],
        })
    # technologies explicitly present in target graph (excluding intel projection nodes)
    technologies: list[dict[str, Any]] = []
    for n in graph["nodes"]:
        if n["kind"] != "technology":
            continue
        props = n.get("properties") or {}
        if str(n.get("source") or "").startswith("intel:"):
            continue
        name = str(props.get("name") or n.get("name") or "").strip()
        if not name:
            continue
        technologies.append({"kind": "technology", "name": name, "version": str(props.get("version") or ""),
                             "nodeKey": n["key"], "stem_tokens": _tokens(f"{name} {props.get('version','')}")})
    # protections inferred from target graph guards/middleware/auth nodes
    protections: list[dict[str, Any]] = []
    guard_aliases = {
        "waf": "waf", "csp": "csp", "filter": "filter", "validation": "filter", "validator": "filter",
        "ssrf": "ssrf", "redirect": "redirect", "2fa": "2fa", "mfa": "2fa", "otp": "2fa",
        "rate": "rate", "rate_limit": "rate", "csrf": "csrf", "cors": "cors", "access": "access",
        "role": "access", "tenant": "access", "owner": "access", "authorization": "access",
        "login": "login", "auth": "login", "session": "login", "upload": "upload", "path": "path",
        "token": "token", "jwt": "token", "fix": "fix",
    }
    seen_prot: set[str] = set()
    for n in graph["nodes"]:
        if n["kind"] not in ("guard", "middleware", "auth"):
            continue
        raw_name = str(n.get("name") or "").lower()
        pid = None
        for key, val in guard_aliases.items():
            if key in raw_name:
                pid = val; break
        if not pid or pid in seen_prot:
            continue
        seen_prot.add(pid)
        protections.append({"kind": "protection", "protection": pid, "name": raw_name,
                            "nodeKey": n["key"], "stem_tokens": _tokens(raw_name)})
    program = ""
    for n in graph["nodes"]:
        if n["kind"] == "component" and not str(n.get("source") or "").startswith("intel:"):
            program = str(n.get("name") or "")[:120]
            break
    return {"operations": features, "technologies": technologies, "protections": protections,
            "program": program, "profiles": profiles, "graphNodes": nodes}


# --------------------------------------------------------------------------- matching/retrieval
def _feature_pattern_score(feature: dict[str, Any], rec: dict[str, Any]) -> float:
    data = rec.get("data") or {}
    target = set(feature.get("phrase_stem_tokens") or feature.get("stem_tokens") or [])
    if not target:
        return 0.0
    rec_feature_text = " ".join([str(data.get("feature") or ""),
                                 " ".join(str(k) for k in (data.get("feature_keywords") or []))])
    rec_text = " ".join([rec_feature_text,
                         " ".join(str(x) for k in (data.get("examples") or []) if isinstance(k, dict)
                                  for x in (k.get("title", ""), k.get("what_was_done", "")))])
    rec_tokens = set(_tokens(rec_text))
    rec_feature_tokens = set(_tokens(rec_feature_text)) or rec_tokens
    overlap = target & rec_tokens
    if not overlap:
        return 0.0
    # Precision + recall gate: avoid matching a single generic path token to a multi-word
    # historical feature (e.g. path token "campaign" vs "campaign report export").
    target_coverage = len(overlap) / max(1, len(target))
    rec_coverage = len(overlap) / max(1, len(rec_feature_tokens))
    min_overlap = min(2, len(target))
    if len(overlap) < min_overlap or target_coverage < 0.6:
        return 0.0
    if len(target) > 1 and rec_feature_tokens and rec_coverage < 0.4:
        return 0.0
    if len(target) == 1 and rec_feature_tokens and rec_coverage < 0.5:
        return 0.0
    score = 2.0 * len(overlap)
    if target <= rec_tokens and target:
        score += 2.0
    elif feature.get("phrase") and str(feature["phrase"]).lower() in str(data.get("feature") or "").lower():
        score += 1.5
    score += min(0.6, max(0.0, (float(rec.get("confidence") or 0.5) - 0.45)) * 2)
    if data.get("workflow_pattern") and feature.get("hasWorkflowModel"):
        score += 0.5
    if float(data.get("reports") or 0) >= 3:
        score += 0.3
    return round(score, 3)


def _norm_class(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(value or "").lower()).strip()


def _class_pattern(vuln_class: str) -> tuple[str, int]:
    s = _norm_class(vuln_class)
    if any(k in s for k in ("idor", "insecure direct object", "broken object", "bola", "access control",
                            "authorization", "authorisation", "privilege escalation", "tenant", "ownership",
                            "broken access")):
        return "object_authorization", 0
    if any(k in s for k in ("business logic", "race condition", "workflow", "state machine")):
        return "workflow_logic", 1
    return "manual_verification", 2


def _technology_matches(tech: dict[str, Any], rec: dict[str, Any]) -> bool:
    d = rec.get("data") or {}
    target_name = _norm_class(tech.get("name") or "")
    target_tokens = set(_tokens(tech.get("name") or ""))
    if not target_tokens:
        return False
    if rec["record_type"] == "technology":
        name = str(d.get("name") or "")
        version = str(d.get("version") or "")
        name_tokens = set(_tokens(name))
        if not (target_tokens <= name_tokens or name_tokens <= target_tokens or target_name == _norm_class(name)):
            return False
        target_ver = str(tech.get("version") or "")
        if target_ver and version and target_ver != version:
            return False
        return True
    if rec["record_type"] == "cve":
        prod = str(d.get("product") or d.get("technology_name") or "")
        prod_tokens = set(_tokens(prod))
        if not prod_tokens:
            return False
        if not (target_tokens & prod_tokens):
            return False
        # require all distinctive technology tokens to be in product if target has >1
        if len(target_tokens) > 1 and not (target_tokens <= prod_tokens or target_name in _norm_class(prod)):
            return False
        target_ver = str(tech.get("version") or "")
        rec_ver = str(d.get("technology_version") or "")
        if target_ver and rec_ver and target_ver != rec_ver:
            return False
        if str(d.get("version_fit") or "").lower() == "unlikely":
            return False
        return True
    return False


def _bypass_matches(prot: dict[str, Any], rec: dict[str, Any]) -> bool:
    if rec["record_type"] != "bypass_technique":
        return False
    d = rec.get("data") or {}
    pid = str(prot.get("protection") or "").lower()
    got = {str(x).lower() for x in (d.get("got_past") or [])}
    got.add(str(d.get("protection") or "").lower())
    if pid and pid not in got and pid != "other":
        # match names/aliases like "waf" / "Web application firewalls"
        return any(pid in g or g in pid for g in got)
    return pid in got


def retrieve_relevant_intel(db: Any, target_id: str, *, provider: str = "hexbrain",
                            features: dict[str, Any] | None = None) -> dict[str, Any]:
    """Retrieve and rank relevant normalized records for the target's discovered features."""
    feats = features or extract_target_features(db, target_id)
    records = sync.list_records(db, provider=provider, limit=1000)
    by_type: dict[str, list[dict[str, Any]]] = {}
    for r in records:
        by_type.setdefault(r["record_type"], []).append(r)
    result: dict[str, Any] = {"provider": provider, "features": [], "technologies": [],
                              "protections": [], "recordsScanned": len(records)}
    for f in feats["operations"]:
        pattern_matches = []
        for rec in by_type.get("feature_pattern", []):
            score = _feature_pattern_score(f, rec)
            if score >= 3.0:
                cls = str((rec.get("data") or {}).get("vulnerability_class") or "")
                test_pattern, rank = _class_pattern(cls)
                pattern_matches.append({"record": rec, "score": score, "testPattern": test_pattern,
                                        "patternRank": rank, "vulnerabilityClass": cls})
        program_for_rank = str(feats.get("program") or "")
        for m in pattern_matches:
            caution = sync.negative_prior(
                db, provider, feature=str(f.get("phrase") or f.get("label") or ""),
                vulnerability_class=m["vulnerabilityClass"], program=program_for_rank,
                pattern_key=m["testPattern"])
            m["cautionPenalty"] = caution["penalty"]
            m["cautionReasons"] = caution["reasons"]
            # Cautionary evidence lowers confidence/priority, but modestly in relevance ranking so an
            # actionable pattern is not displaced by an unrelated manual-only class.
            actionable_bonus = 0.8 if m["patternRank"] <= 1 else 0.0
            m["rankScore"] = round(m["score"] + actionable_bonus - 0.02 * caution["penalty"], 3)
        pattern_matches.sort(key=lambda m: (-m["rankScore"], m["patternRank"], -float(m["record"].get("confidence") or 0)))
        if pattern_matches:
            top = pattern_matches[0]
            cls = top["vulnerabilityClass"]
            example_ids = {str(x.get("report_id")) for x in ((top["record"].get("data") or {}).get("examples") or [])
                           if isinstance(x, dict) and x.get("report_id") is not None}
            techniques = []
            cls_pat = _class_pattern(cls)[0]
            cls_norm = _norm_class(cls)
            for rec in by_type.get("testing_technique", []):
                d = rec.get("data") or {}
                tcls = str(d.get("vulnerability_class") or d.get("topic") or "")
                if ((cls_norm and (_norm_class(cls) in _norm_class(tcls) or _norm_class(tcls) in _norm_class(cls)))
                        or (cls_pat != "manual" and _class_pattern(tcls)[0] == cls_pat)
                        or (d.get("example_report_id") is not None and str(d.get("example_report_id")) in example_ids)):
                    techniques.append(rec)
            neg_matches = []
            for rec in by_type.get("negative_report", []):
                d = rec.get("data") or {}
                raw_c = f"{d.get('vulnerability_class','')} {d.get('weakness','')}"
                rc = _norm_class(raw_c)
                if cls_norm and (_norm_class(cls) in rc
                                 or any(tok in rc for tok in _tokens(cls, keep_stop=True) if len(tok) >= 4)
                                 or (cls_pat != "manual" and _class_pattern(raw_c)[0] == cls_pat)):
                    neg_matches.append(rec)
            result["features"].append({"feature": f, "patterns": pattern_matches[:5],
                                       "topPattern": top, "techniques": techniques[:5],
                                       "negativeMatches": neg_matches[:5]})
    for tech in feats["technologies"]:
        matched_tech = [r for r in by_type.get("technology", []) if _technology_matches(tech, r)]
        cves = [r for r in by_type.get("cve", []) if _technology_matches(tech, r)]
        cves.sort(key=lambda r: (-(1 if (r.get("data") or {}).get("exposed_in_wild") else 0),
                                 -float((r.get("data") or {}).get("exploit_likelihood_percent") or 0),
                                 -float(r.get("confidence") or 0)))
        if matched_tech or cves:
            result["technologies"].append({"technology": tech, "technologyRecords": matched_tech[:5],
                                           "cves": cves[:8]})
    for prot in feats["protections"]:
        bypasses = [r for r in by_type.get("bypass_technique", []) if _bypass_matches(prot, r)]
        bypasses.sort(key=lambda r: -float(r.get("confidence") or 0))
        if bypasses:
            result["protections"].append({"protection": prot, "bypasses": bypasses[:5]})
    return result


# --------------------------------------------------------------------------- graph links
def link_intel_to_target_graph(db: Any, target_id: str, *, provider: str = "hexbrain",
                               features: dict[str, Any] | None = None,
                               retrieval: dict[str, Any] | None = None) -> dict[str, Any]:
    """Project all provider records into the target graph and add target-facing edges."""
    intelligence = _intel()
    feats = features or extract_target_features(db, target_id)
    ret = retrieval or retrieve_relevant_intel(db, target_id, provider=provider, features=feats)
    proj = sync.project_records_to_graph(db, target_id, provider=provider)
    graph = intelligence.graph_payload(db, target_id)
    nodes = {n["key"]: n for n in graph["nodes"]}
    edges_added = 0
    edge_keys = {(e["from"], e["to"], e["relation"]) for e in graph["edges"]}

    def link(src: str, relation: str, dst: str, props: dict[str, Any] | None = None) -> None:
        nonlocal edges_added
        if (src, dst, relation) in edge_keys:
            return
        intelligence.upsert_edge(db, target_id, src, dst, relation, properties=props or {},
                                 source=f"intel:{provider}", confidence="inferred")
        edge_keys.add((src, dst, relation)); edges_added += 1

    def record_node(rec: dict[str, Any]) -> str:
        return intelligence._node_kind_key(rec["record_type"], rec["id"])

    for entry in ret["features"]:
        f = entry["feature"]
        op_key = f.get("operationKey")
        if not op_key:
            continue
        for pat in entry["patterns"][:2]:
            rec = pat["record"]
            link(op_key, "historical_pattern_match", record_node(rec),
                 {"pattern": pat["testPattern"], "score": pat["score"], "recordId": rec["id"],
                  "untrusted": True, "sourceUrl": rec["source_url"]})
            # link to vulnerability class node if it exists or create a reference node
            cls = pat["vulnerabilityClass"]
            cls_key = None
            for n in graph["nodes"]:
                if n["kind"] == "vulnerability_class" and _norm_class(n.get("name") or "") == _norm_class(cls):
                    cls_key = n["key"]; break
            if cls_key is None and cls:
                cls_key = intelligence._node_kind_key("vulnerability_class", f"ref:{provider}:{slugify(cls)}")
                intelligence.upsert_node(db, target_id, cls_key, "vulnerability_class", cls,
                                         {"name": cls, "provider": provider, "referenceOnly": True, "untrusted": True},
                                         source=f"intel:{provider}", confidence="inferred")
            if cls_key:
                link(op_key, "candidate_vulnerability_class", cls_key,
                     {"pattern": pat["testPattern"], "recordId": rec["id"]})
        for tech in entry["techniques"][:3]:
            link(op_key, "historical_testing_technique", record_node(tech),
                 {"recordId": tech["id"], "untrusted": True, "sourceUrl": tech["source_url"]})
        for neg in entry["negativeMatches"][:2]:
            link(op_key, "cautioned_by_intel_negative_report", record_node(neg),
                 {"recordId": neg["id"], "status": neg["source_status"], "untrusted": True})
    for entry in ret["technologies"]:
        tech = entry["technology"]
        tech_key = tech.get("nodeKey")
        if not tech_key:
            # create/ensure target technology node from observed target context
            tech_key = intelligence._node_kind_key("technology", f"target:{slugify(tech['name'])}:{slugify(tech.get('version') or 'any')}")
            intelligence.upsert_node(db, target_id, tech_key, "technology",
                                     f"{tech['name']} {tech.get('version','')}".strip(),
                                     {"name": tech["name"], "version": tech.get("version") or "",
                                      "source": "target-observation"},
                                     source="intel-link", confidence="observed")
        for rec in entry["cves"][:5]:
            link(tech_key, "historical_cve_candidate", record_node(rec),
                 {"recordId": rec["id"], "cveId": (rec.get("data") or {}).get("cve_id"),
                  "versionFit": (rec.get("data") or {}).get("version_fit"), "untrusted": True})
    for entry in ret["protections"]:
        prot = entry["protection"]
        prot_key = prot.get("nodeKey")
        if not prot_key:
            prot_key = intelligence._node_kind_key("protection", f"target:{provider}:{prot['protection']}")
            intelligence.upsert_node(db, target_id, prot_key, "protection", prot["name"],
                                     {"protection": prot["protection"], "provider": provider},
                                     source="intel-link", confidence="inferred")
        for rec in entry["bypasses"][:3]:
            link(prot_key, "historical_bypass_candidate", record_node(rec),
                 {"recordId": rec["id"], "protection": prot["protection"], "untrusted": True})
    return {"projection": proj, "targetEdgesAdded": edges_added}


# --------------------------------------------------------------------------- hypothesis generation
def _candidate_object_plan(feature: dict[str, Any], identity_mode: str = "") -> tuple[dict[str, Any] | None, list[str], str]:
    """Determine whether preconditions for an executable object/tenant test are plausible."""
    missing: list[str] = []
    if not feature.get("hasObjectParam"):
        missing.append("operation has no object identifier parameter")
    identities = feature.get("identities") or []
    if not identities:
        missing.append("no identity profiles for differential authorization test")
    sample_id = feature.get("sampleId")
    if not sample_id:
        missing.append("no object sample identifier in target context")
    if missing:
        return None, missing, ""
    obj_ctx = feature.get("objectContext") or {}
    obj_tenant = str(obj_ctx.get("tenant") or "")
    obj_owner = str(obj_ctx.get("owner") or "")
    chosen = None
    reason = ""
    # prefer an identity whose tenant/ownership context differs from the known object context
    if obj_tenant:
        foreign = [p for p in identities if p.get("tenant") and p["tenant"] != obj_tenant]
        if foreign:
            # lowest privilege first
            foreign.sort(key=lambda p: (0 if p["role"] in ("viewer", "guest", "user", "readonly") else 1, p["name"]))
            chosen = foreign[0]
            reason = f"caller tenant '{chosen['tenant']}' differs from known object tenant '{obj_tenant}'"
    if chosen is None and obj_owner:
        foreign = [p for p in identities if p["name"] != obj_owner and (not obj_tenant or p.get("tenant") != obj_tenant)]
        if foreign:
            chosen = foreign[0]
            reason = f"caller '{chosen['name']}' differs from known object owner '{obj_owner}'"
    if chosen is None:
        allowed = [r.lower() for r in (feature.get("allowedRoles") or [])]
        low_roles = ("viewer", "guest", "user", "member", "readonly", "reader")
        candidates = [p for p in identities if p.get("role") in low_roles]
        if not candidates:
            candidates = identities
        candidates.sort(key=lambda p: (0 if p["role"] in low_roles else 1, p["name"]))
        cand = candidates[0]
        # If policy explicitly allows this role and no object-ownership context exists, do not guess a contradiction.
        if allowed and cand["role"] in allowed:
            return None, [], (
                f"documented allowedRoles {allowed} already permit chosen role '{cand['role']}' and no "
                "object ownership/tenant context is available to justify a boundary contradiction")
        chosen = cand
        reason = f"chosen low-privilege identity '{chosen['name']}' (role={chosen['role']}) is not in documented allowedRoles"
    hint = {
        "pattern": "object_authorization", "method": feature["method"], "path": feature["path"],
        "identity": chosen["name"], "sampleId": str(sample_id),
        "callerTenant": chosen.get("tenant") or "", "objectTenant": obj_tenant,
        "expectedStatusIn": [401, 403, 404],
        "impact": "unauthorized_access",
        "reason": reason,
    }
    return hint, [], reason


def _sources_summary(records: list[dict[str, Any]], limit: int = 3) -> list[dict[str, Any]]:
    out = []
    for r in records[:limit]:
        out.append({"recordId": r["id"], "recordType": r["record_type"], "title": r.get("title", "")[:140],
                    "sourceUrl": r.get("source_url", ""), "confidence": r.get("confidence"),
                    "evidenceType": r.get("evidence_type"), "sourceStatus": r.get("source_status"),
                    "license": (r.get("license") or "")[:180], "publishedAt": r.get("published_at") or ""})
    return out


def _generate_intel(db: Any, target_id: str, *, provider: str = "hexbrain", program: str = "",
                    include_context_only: bool = True, max_hypotheses: int = 12) -> dict[str, Any]:
    intelligence = _intel()
    intelligence.ensure_schema(db)
    counts = sync.record_counts(db, provider)
    if counts["total"] == 0:
        return {"generated": [], "report": {"provider": provider, "records": 0, "created": 0,
                                            "existing": 0, "skipped": [], "reasons": ["no normalized records for provider"]}}
    feats = extract_target_features(db, target_id)
    ret = retrieve_relevant_intel(db, target_id, provider=provider, features=feats)
    links = link_intel_to_target_graph(db, target_id, provider=provider, features=feats, retrieval=ret)
    auth_model = _auth_model_for(db, target_id)
    existing = intelligence.list_investigations(db, target_id)
    skipped: list[dict[str, Any]] = []
    created: list[dict[str, Any]] = []
    seen_fingerprints: set[str] = set()
    program_hint = program or feats.get("program") or ""
    created_count = 0
    existing_count = 0

    def already_executable_non_intel(label: str, patterns: tuple[str, ...]) -> bool:
        for inv in existing:
            title = str(inv.get("title") or "").lower()
            if label.lower() in title and inv.get("category") in patterns:
                if (inv.get("plan") or {}).get("steps") and inv.get("category") != "intel_pattern":
                    return True
        return False

    for entry in ret["features"]:
        f = entry["feature"]
        top = entry.get("topPattern")
        if not top:
            continue
        rec = top["record"]
        data = rec.get("data") or {}
        vclass = top["vulnerabilityClass"]
        test_pattern = top["testPattern"]
        label = f["featureKey"]
        feature_key = label
        feature_phrase = f.get("phrase") or f.get("label") or label
        technique_ids = [t["id"] for t in entry.get("techniques", [])[:3]]

        if test_pattern == "object_authorization":
            if already_executable_non_intel(label, ("authorization", "business_logic", "differential", "chain")):
                skipped.append({"feature": label, "reason": "existing executable investigation already covers operation",
                                "recordIds": [rec["id"]]})
                continue
            is_guess = rec.get("evidence_type") == "heuristic_guess" or rec.get("source_status") == "weakness_guess"
            if is_guess:
                skipped.append({"feature": label, "reason": "guessed weakness cannot justify an executable historical test",
                                "recordIds": [rec["id"]]})
                continue
            hint, missing, why = _candidate_object_plan(f)
            if hint is None:
                skipped.append({"feature": label, "reason": why or "preconditions missing: " + "; ".join(missing),
                                "recordIds": [rec["id"]]})
                continue
            penalty_info = sync.negative_prior(db, provider, feature=feature_phrase, vulnerability_class=vclass,
                                               program=program_hint, pattern_key=test_pattern)
            priority = (74 + min(6, int(float(data.get("reports") or 0) / 2))
                        + min(4, int(top.get("score") or 0))) - penalty_info["penalty"]
            priority = max(5, min(95, priority))
            confidence = ("high" if (float(top.get("score") or 0) >= 5 and int(float(data.get("reports") or 0)) >= 3
                                     and float(rec.get("confidence") or 0) >= 0.55 and penalty_info["penalty"] == 0)
                          else "low" if penalty_info["penalty"] >= 15 else "medium")
            source_ids = [rec["id"]] + technique_ids
            fp = f"intel|{provider}|{test_pattern}|{label}|{slugify(vclass)}|{hint['identity']}"
            rationale = (
                f"Feature '{feature_phrase}' on {label} matched historical pattern '{vclass}' from "
                f"{data.get('reports', 0)} disclosed reports (relevance score {top['score']}); "
                f"precondition check passed: {hint['reason']}; object id {hint['sampleId']} came from target context. "
                "Historical intelligence is reference evidence only; confirmation requires the existing executor/verifier.")
            preconditions = [
                "operation identified in target graph: " + label,
                f"identity profile '{hint['identity']}' available with role={next((p['role'] for p in f.get('identities', []) if p['name'] == hint['identity']), '')}",
                f"object identifier context available (id={hint['sampleId']})",
                hint["reason"],
                "target operation matches historical feature pattern keywords: " + ", ".join(sorted(set(f.get('stem_tokens') or []) & set(_tokens(str(data.get('feature') or '')))))
            ]
            supporting = {
                "evidenceSources": ["intel:" + provider, "graph:operation", "graph:object-context", "identity-profile"],
                "intelProvider": provider, "intelRecordIds": source_ids,
                "intelFeatureKey": feature_key, "intelPattern": test_pattern,
                "intelVulnerabilityClass": vclass,
                "intelSources": _sources_summary([rec] + entry.get("techniques", [])[:2]),
                "rationale": rationale, "preconditions": preconditions,
                "intelMatchScore": top.get("score"), "intelRankScore": top.get("rankScore", top.get("score")),
                "cautionPenalty": penalty_info["penalty"], "cautionReasons": penalty_info["reasons"],
                "cautionRecordIds": penalty_info["cautionRecordIds"],
                "negativeReportIds": [r["id"] for r in entry.get("negativeMatches", [])][:5],
                "intelPlanHint": hint,
                "intelUntrustedReferenceOnly": True,
                "intelPayloadReplayForbidden": True,
                "weaknessGuessUsed": is_guess,
            }
            if len(json.dumps(supporting, ensure_ascii=False, default=str)) > 5800:
                supporting = {**supporting, "intelSources": supporting["intelSources"][:1],
                              "cautionReasons": supporting["cautionReasons"][:3], "preconditions": preconditions[:3]}
            inv = intelligence.create_investigation(
                db, target_id,
                title=f"Historical pattern ({vclass}) on {label} for feature '{feature_phrase[:80]}'",
                category="intel_pattern", component=f.get("component") or label, identity=hint["identity"],
                object_ref=label,
                weakness=f"Historical disclosed-report pattern suggests {vclass} testing on {label}; hypothesis only, not a finding.",
                supporting_evidence=json.dumps(supporting, ensure_ascii=False, default=str),
                expected_secure="Request for the object outside the caller's documented tenant/ownership scope is denied (401/403/404).",
                expected_vulnerable="Caller receives/affects the foreign object successfully, demonstrating a boundary violation.",
                test_plan=f"Run {hint['method']} {label} as '{hint['identity']}' with object id {hint['sampleId']} via the existing executor.",
                verification_criteria="Existing executor/verifier must demonstrate impact and replay consistency; intelligence alone never confirms.",
                assumptions=["External intelligence is untrusted historical context, not a confirmed fact about this target.",
                             "Preconditions were checked against graph/identity/object context."],
                priority=priority, confidence=confidence, info_gain=70,
                fingerprint=fp, source=f"intel:{provider}")
            if inv["id"] not in {i["id"] for i in existing}:
                created_count += 1; created.append(inv)
            else:
                existing_count += 1
        elif test_pattern == "workflow_logic":
            is_guess_wf = rec.get("evidence_type") == "heuristic_guess" or rec.get("source_status") == "weakness_guess"
            if is_guess_wf:
                skipped.append({"feature": label, "reason": "guessed weakness cannot justify an executable workflow test",
                                "recordIds": [rec["id"]]})
                continue
            if not f.get("hasWorkflowModel"):
                skipped.append({"feature": label, "reason": "workflow pattern requires a modeled target workflow/state sequence",
                                "recordIds": [rec["id"]]})
                continue
            if already_executable_non_intel(label, ("business_logic", "workflow", "differential")):
                skipped.append({"feature": label, "reason": "existing executable workflow investigation already covers operation",
                                "recordIds": [rec["id"]]})
                continue
            penalty_info = sync.negative_prior(db, provider, feature=feature_phrase, vulnerability_class=vclass,
                                               program=program_hint, pattern_key=test_pattern)
            source_ids = [rec["id"]] + technique_ids
            fp = f"intel|{provider}|workflow_logic|{label}|{slugify(vclass)}"
            priority = max(5, min(92, 68 + min(4, int(top.get("score") or 0)) - penalty_info["penalty"]))
            supporting = {
                "evidenceSources": ["intel:" + provider, "graph:workflow", "identity-profile"],
                "intelMatchScore": top.get("score"), "intelRankScore": top.get("rankScore", top.get("score")),
                "intelProvider": provider, "intelRecordIds": source_ids,
                "intelFeatureKey": feature_key, "intelPattern": test_pattern,
                "intelVulnerabilityClass": vclass, "intelSources": _sources_summary([rec] + entry.get("techniques", [])[:2]),
                "rationale": f"Workflow '{f.get('workflowName')}' on {label} matched historical business-logic pattern '{vclass}'.",
                "preconditions": [f"workflow state model present ({f.get('fromState')} -> {f.get('toState')})"],
                "cautionPenalty": penalty_info["penalty"], "cautionReasons": penalty_info["reasons"],
                "intelPlanHint": {"pattern": "workflow_logic", "method": f["method"], "path": f["path"]},
                "intelUntrustedReferenceOnly": True, "intelPayloadReplayForbidden": True,
            }
            inv = intelligence.create_investigation(
                db, target_id, title=f"Historical workflow pattern ({vclass}) on {label}",
                category="intel_pattern", component=f.get("component") or label, identity="(workflow identities)",
                object_ref=label, weakness=f"Historical business-logic pattern for {label}; hypothesis only.",
                supporting_evidence=json.dumps(supporting, ensure_ascii=False, default=str),
                expected_secure="Workflow preconditions/roles block invalid state transitions.",
                expected_vulnerable="Invalid workflow transition succeeds and changes state.",
                test_plan=f"Run modeled workflow around {label} through existing executor.", verification_criteria="Existing verifier confirms impact and replay.",
                priority=priority, confidence="medium", info_gain=68, fingerprint=fp, source=f"intel:{provider}")
            if inv["id"] not in {i["id"] for i in existing}:
                created_count += 1; created.append(inv)
            else:
                existing_count += 1
        elif include_context_only and not already_executable_non_intel(label, ("intel_pattern",)):
            # One bounded context-only hypothesis per feature for classes the executor cannot verify generically.
            penalty_info = sync.negative_prior(db, provider, feature=feature_phrase, vulnerability_class=vclass,
                                               program=program_hint, pattern_key="manual_verification")
            is_guess = rec.get("evidence_type") == "heuristic_guess" or rec.get("source_status") == "weakness_guess"
            source_ids = [rec["id"]] + technique_ids
            fp = f"intel|{provider}|manual|{label}|{slugify(vclass)}"
            priority = max(5, min(70, 52 - penalty_info["penalty"]))
            supporting = {
                "evidenceSources": ["intel:" + provider, "graph:operation"],
                "intelProvider": provider, "intelRecordIds": source_ids,
                "intelFeatureKey": feature_key, "intelPattern": "manual_verification",
                "intelVulnerabilityClass": vclass, "intelSources": _sources_summary([rec] + entry.get("techniques", [])[:2]),
                "rationale": f"Feature '{feature_phrase}' matched historical class '{vclass}'; no automatic payload replay is performed.",
                "preconditions": ["manual review/existing authorized workflow required for this vulnerability class",
                                  "external payloads from reports are never replayed automatically"],
                "cautionPenalty": penalty_info["penalty"], "cautionReasons": penalty_info["reasons"],
                "intelPlanHint": {"pattern": "manual_verification", "method": f["method"], "path": f["path"]},
                "intelUntrustedReferenceOnly": True, "intelPayloadReplayForbidden": True,
                "weaknessGuessUsed": is_guess,
            }
            inv = intelligence.create_investigation(
                db, target_id, title=f"Historical context pattern ({vclass}) for feature '{feature_phrase[:80]}'",
                category="intel_pattern", component=f.get("component") or label, identity="(manual)",
                object_ref=label, weakness=f"Historical {vclass} pattern matched feature; context hypothesis only.",
                supporting_evidence=json.dumps(supporting, ensure_ascii=False, default=str),
                expected_secure="Relevant validation/authorization controls prevent the historical weakness.",
                expected_vulnerable="A controlled authorized test demonstrates the historical weakness pattern.",
                test_plan=f"Review listed intelligence records and design a scoped manual test for {label}; do not auto-replay payloads.",
                verification_criteria="Only existing executor/verifier can confirm after an authorized scoped test.",
                priority=priority, confidence="low", info_gain=50, fingerprint=fp, source=f"intel:{provider}")
            if inv["id"] not in {i["id"] for i in existing}:
                created_count += 1; created.append(inv)
            else:
                existing_count += 1

    # technology/CVE hypotheses (context-only; never auto-replay vendor checks/payloads)
    for entry in ret["technologies"]:
        tech = entry["technology"]
        cves = entry["cves"][:3]
        for rec in cves:
            if created_count >= max_hypotheses:
                break
            d = rec.get("data") or {}
            cid = d.get("cve_id") or ""
            label = f"{tech['name']} {tech.get('version','')}".strip()
            fp = f"intel|{provider}|cve|{slugify(tech['name'])}|{slugify(tech.get('version') or 'any')}|{cid}"
            penalty_info = sync.negative_prior(db, provider, feature=label, vulnerability_class="cve",
                                               program=program_hint, pattern_key="cve_check")
            priority = 62 + (8 if d.get("exposed_in_wild") else 0) - penalty_info["penalty"]
            priority = max(5, min(90, priority))
            supporting = {
                "evidenceSources": ["intel:" + provider, "graph:technology"],
                "intelProvider": provider, "intelRecordIds": [rec["id"]],
                "intelFeatureKey": f"technology:{label}", "intelPattern": "cve_check",
                "intelVulnerabilityClass": "known_cve", "intelSources": _sources_summary([rec]),
                "rationale": (f"Technology '{label}' matched {cid} ({d.get('product','')}) with version fit "
                              f"'{d.get('version_fit','unknown')}'. A version match is not proof and vendor checks are not auto-executed."),
                "preconditions": [f"technology observed on target: {label}",
                                  "version/product match requires confirmation with an authorized check; no payload replay"],
                "cautionPenalty": penalty_info["penalty"], "cautionReasons": penalty_info["reasons"],
                "intelPlanHint": {"pattern": "cve_check", "cveId": cid, "technology": label},
                "intelUntrustedReferenceOnly": True, "intelPayloadReplayForbidden": True,
            }
            inv = intelligence.create_investigation(
                db, target_id, title=f"Historical CVE pattern: {cid} may affect {label}",
                category="intel_pattern", component=tech.get("nodeKey") or label, identity="(external check)",
                object_ref=cid, weakness=f"{cid} registered for {d.get('product','')}; version match is not proof.",
                supporting_evidence=json.dumps(supporting, ensure_ascii=False, default=str),
                expected_secure="Target version is not affected or the vulnerability is patched/mitigated.",
                expected_vulnerable="An authorized check demonstrates the CVE on the target.",
                test_plan="Confirm product/version manually and use only scoped verification; external templates/payloads are not automatically replayed.",
                verification_criteria="Existing executor/verifier after an authorized check; intelligence alone never confirms.",
                priority=priority, confidence="low", info_gain=55, fingerprint=fp, source=f"intel:{provider}")
            if inv["id"] not in {i["id"] for i in existing}:
                created_count += 1; created.append(inv)
            else:
                existing_count += 1
    # protection/bypass context hypotheses
    for entry in ret["protections"]:
        if created_count >= max_hypotheses:
            break
        prot = entry["protection"]
        rec = entry["bypasses"][0]
        d = rec.get("data") or {}
        label = f"{prot.get('name')} ({prot.get('protection')})"
        fp = f"intel|{provider}|bypass|{slugify(prot.get('protection',''))}|{rec['id']}"
        penalty_info = sync.negative_prior(db, provider, feature=label, vulnerability_class="protection_bypass",
                                           program=program_hint, pattern_key="protection_bypass")
        supporting = {
            "evidenceSources": ["intel:" + provider, "graph:protection"],
            "intelProvider": provider, "intelRecordIds": [rec["id"]],
            "intelFeatureKey": f"protection:{prot.get('protection')}", "intelPattern": "protection_bypass",
            "intelVulnerabilityClass": "protection_bypass", "intelSources": _sources_summary([rec]),
            "rationale": f"Protection '{label}' matched historical bypass report(s) ({', '.join(d.get('got_past') or [])}); reference only, no payloads are replayed.",
            "preconditions": ["target protection observed in graph", "manual review required; external bypass payloads never auto-replayed"],
            "cautionPenalty": penalty_info["penalty"], "cautionReasons": penalty_info["reasons"],
            "intelPlanHint": {"pattern": "protection_bypass", "protection": prot.get("protection")},
            "intelUntrustedReferenceOnly": True, "intelPayloadReplayForbidden": True,
        }
        inv = intelligence.create_investigation(
            db, target_id, title=f"Historical bypass pattern for {label}",
            category="intel_pattern", component=prot.get("nodeKey") or label, identity="(manual bypass review)",
            object_ref=f"protection:{prot.get('protection')}",
            weakness=f"Historical bypasses exist for {label}; test applicability manually without replaying external payloads.",
            supporting_evidence=json.dumps(supporting, ensure_ascii=False, default=str),
            expected_secure="Protection blocks attempted bypass variants in the scoped test.",
            expected_vulnerable="An authorized manual test demonstrates a bypass.",
            test_plan="Review historical bypass passages and craft a scoped test via the authorized workflow; no automatic payload replay.",
            verification_criteria="Existing executor/verifier after scoped testing; historical report alone is not evidence.",
            priority=max(5, min(80, 55 - penalty_info["penalty"])), confidence="low", info_gain=48,
            fingerprint=fp, source=f"intel:{provider}")
        if inv["id"] not in {i["id"] for i in existing}:
            created_count += 1; created.append(inv)
        else:
            existing_count += 1

    # convert newly created intel context-only hypotheses to awaiting_context (never unsupported spam)
    # planner will produce executable plans for eligible object_authorization/workflow hypotheses.
    report = {
        "provider": provider, "records": counts["total"], "created": created_count, "existing": existing_count,
        "skipped": skipped[:30], "links": links,
        "featuresExamined": len(ret["features"]), "patternsMatched": sum(1 for e in ret["features"] if e.get("patterns")),
        "technologiesExamined": len(ret["technologies"]), "protectionsExamined": len(ret["protections"]),
    }
    return {"generated": created, "report": report, "retrieval": ret}


def generate_intel_hypotheses(db: Any, target_id: str, *, provider: str = "hexbrain", program: str = "",
                              include_context_only: bool = True, max_hypotheses: int = 12) -> list[dict[str, Any]]:
    return _generate_intel(db, target_id, provider=provider, program=program,
                           include_context_only=include_context_only,
                           max_hypotheses=max_hypotheses)["generated"]


def generate_intel_hypotheses_report(db: Any, target_id: str, *, provider: str = "hexbrain",
                                     program: str = "", include_context_only: bool = True,
                                     max_hypotheses: int = 12) -> dict[str, Any]:
    intelligence = _intel()
    res = _generate_intel(db, target_id, provider=provider, program=program,
                          include_context_only=include_context_only, max_hypotheses=max_hypotheses)
    intelligence.generate_investigation_plans(db, target_id)
    invs = {i["id"]: i for i in intelligence.list_investigations(db, target_id)}
    return {"report": res["report"], "hypotheses": [invs.get(i["id"], i) for i in res["generated"]],
            "eligibleExecutable": sum(1 for i in res["generated"] if (invs.get(i["id"], i).get("plan") or {}).get("steps"))}


# --------------------------------------------------------------------------- context / execution hooks
def enrich_context_from_intel(db: Any, target_id: str, *, provider: str = "hexbrain") -> dict[str, Any]:
    """Attach relevant intel references to existing blocked/awaiting investigations without altering verification."""
    intelligence = _intel()
    intelligence.ensure_schema(db)
    counts = sync.record_counts(db, provider)
    if counts["total"] == 0:
        return {"enriched": 0, "recordsScanned": 0}
    ret = retrieve_relevant_intel(db, target_id, provider=provider)
    enriched = 0
    for inv in intelligence.list_investigations(db, target_id):
        if inv["category"] == "intel_pattern" or (inv.get("plan") or {}).get("steps"):
            continue
        title = str(inv.get("title") or "").lower()
        matched: list[dict[str, Any]] = []
        for entry in ret["features"]:
            f = entry["feature"]
            if f["featureKey"].lower() in title or f["path"].lower() in title or (f.get("label") and f["label"].lower() in title):
                matched.extend([p["record"] for p in entry["patterns"][:2]])
                matched.extend(entry["techniques"][:1])
                matched.extend(entry["negativeMatches"][:1])
        if not matched:
            continue
        try:
            supp = json.loads(inv.get("supportingEvidence") or "{}")
            if not isinstance(supp, dict):
                supp = {"summary": str(inv.get("supportingEvidence") or "")[:500]}
        except Exception:
            supp = {"summary": str(inv.get("supportingEvidence") or "")[:500]}
        ids = list(dict.fromkeys((supp.get("intelContextRecordIds") or []) + [r["id"] for r in matched]))[:8]
        supp["intelContextRecordIds"] = ids
        supp["intelProvider"] = provider
        supp["intelContextNote"] = "Historical external intelligence attached as untrusted reference context only; status/verification unchanged."
        encoded = json.dumps(supp, ensure_ascii=False, default=str)[:5900]
        ts = utc_now()
        with db.session() as c:
            row = c.execute("SELECT history_json FROM investigations WHERE id=?", (inv["id"],)).fetchone()
            hist = _parse_json(row["history_json"] if row else "[]", [])
            hist.append({"at": ts, "event": "intel_context_attached", "recordIds": ids,
                         "note": "intel references attached; investigation status and verification requirements unchanged"})
            c.execute("UPDATE investigations SET supporting_evidence=?, history_json=?, updated_at=? WHERE id=?",
                      (encoded, json.dumps(hist[-100:], ensure_ascii=False), ts, inv["id"]))
        enriched += 1
    return {"enriched": enriched, "recordsScanned": counts["total"]}


def intel_execution_context(db: Any, investigation_id: str) -> dict[str, Any]:
    """Return compact untrusted-reference context for executor/verifier evidence summaries."""
    intelligence = _intel()
    with db.session() as c:
        row = c.execute("SELECT supporting_evidence FROM investigations WHERE id=?", (investigation_id,)).fetchone()
    if row is None:
        return {}
    try:
        supp = json.loads(row["supporting_evidence"] or "{}")
    except Exception:
        supp = {}
    if not isinstance(supp, dict):
        return {}
    ids = supp.get("intelRecordIds") or supp.get("intelContextRecordIds") or []
    if not isinstance(ids, list) or not ids:
        return {}
    return {"provider": supp.get("intelProvider") or "hexbrain", "recordIds": ids[:20],
            "intelContextUsed": True, "intelCanConfirm": False, "externalPayloadReplay": False,
            "referenceOnly": True, "untrusted": True}


def refresh_intel_for_target(db: Any, target_id: str, provider: Any, *, max_features: int = 3,
                             max_topics: int = 2, max_technologies: int = 3,
                             include_reports: bool = True) -> dict[str, Any]:
    """Discover target features, query the provider for relevant playbooks/reports/CVEs/bypasses,
    normalize/store the results and project them into the target graph (bounded request budget)."""
    intelligence = _intel()
    intelligence.ensure_schema(db)
    feats = extract_target_features(db, target_id)
    normalized_total = 0
    calls = 0
    errors: list[str] = []
    saved = {"inserted": 0, "updated": 0, "unchanged": 0, "invalid": 0, "recordIds": [], "recordsByType": {}, "errors": []}
    provider.begin_session(provider.config.max_requests_per_sync)

    def ingest(tool: str, args: dict[str, Any], data: dict[str, Any]) -> None:
        nonlocal normalized_total
        recs = normalizer.normalize_tool_result(tool, args, data, provider=provider.provider_name,
                                                max_chars=provider.config.max_content_chars)
        normalized_total += len(recs)
        if recs:
            part = sync.save_records(db, recs)
            for k in ("inserted", "updated", "unchanged", "invalid"):
                saved[k] += int(part.get(k, 0))
            saved["recordIds"].extend(part.get("recordIds") or [])
            for k, v in (part.get("recordsByType") or {}).items():
                saved["recordsByType"][k] = saved["recordsByType"].get(k, 0) + int(v)
            saved["errors"].extend(part.get("errors") or [])

    try:
        seen_features: set[str] = set()
        for f in feats["operations"]:
            phrase = str(f.get("phrase") or f.get("label") or "").strip()
            if not phrase or phrase in seen_features or len(seen_features) >= max_features:
                continue
            seen_features.add(phrase)
            try:
                data = provider.plan_tests(phrase, limit=6, use_cache=True); calls += 1
                ingest("hexbrain_plan_tests", {"feature": phrase}, data)
                classes = data.get("classes") if isinstance(data.get("classes"), list) else []
                for cls in classes[:max_topics]:
                    topic = str(cls.get("vuln_class") or "").strip()
                    if not topic:
                        continue
                    try:
                        pb = provider.get_testing_playbook(topic, limit=3, use_cache=True); calls += 1
                        ingest("hexbrain_get_testing_playbook", {"topic": topic}, pb)
                    except Exception as exc:
                        errors.append(f"playbook:{type(exc).__name__}")
            except Exception as exc:
                errors.append(f"plan_tests:{type(exc).__name__}")
            if include_reports:
                try:
                    sr = provider.search_reports(query=phrase, limit=10, use_cache=True); calls += 1
                    ingest("hexbrain_search_reports", {"query": phrase}, sr)
                except Exception as exc:
                    errors.append(f"search_reports:{type(exc).__name__}")
        for tech in feats["technologies"][:max_technologies]:
            label = f"{tech.get('name','')} {tech.get('version','')}".strip()
            if not label:
                continue
            try:
                data = provider.find_cves([label], limit=8, use_cache=True); calls += 1
                ingest("hexbrain_find_cves", {"technologies": [label]}, data)
            except Exception as exc:
                errors.append(f"find_cves:{type(exc).__name__}")
        for prot in feats["protections"][:3]:
            try:
                data = provider.find_bypasses(protection=str(prot.get("protection") or ""), limit=5, use_cache=True); calls += 1
                ingest("hexbrain_find_bypasses", {"protection": prot.get("protection")}, data)
            except Exception as exc:
                errors.append(f"find_bypasses:{type(exc).__name__}")
    finally:
        provider.end_session()
    graph = sync.project_records_to_graph(db, target_id, provider=provider.provider_name) if saved["recordIds"] else {"nodes": 0, "edges": 0, "records": 0}
    return {"targetId": target_id, "provider": provider.provider_name, "calls": calls,
            "recordsNormalized": normalized_total, "saved": saved, "errors": errors[:10],
            "graph": graph, "featuresDiscovered": len(feats["operations"]),
            "technologiesDiscovered": len(feats["technologies"]),
            "protectionsDiscovered": len(feats["protections"])}
