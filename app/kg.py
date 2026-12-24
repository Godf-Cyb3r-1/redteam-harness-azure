"""Multi-board knowledge graph for the RedTeam Harness.

Every target keeps its own graph data, split into named boards:

* ``attack-surface`` — engine-discovered target/host/endpoint/technology/cookie/path/control
  nodes plus recorded findings and any surface entities agents record.
* ``findings`` — derived view focused on recorded findings and the controls/endpoints linked
  to them.
* ``knowledge`` — what the agents learned and obtained: agent-recorded entities and links,
  agent insight nodes derived from the agent roster/summaries, and recorded findings.
* any custom board an agent records through the ``knowledge``/``links`` actions (for example
  ``api``, ``cloud`` or ``active-directory``).

Graphs store structured facts only; raw cookie values and response bodies are never stored.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from .config import AUTHORIZATION_BASIS, TargetConfig
from .db import Database, _unjson, now_iso, stable_node_id

GRAPH_KINDS = (
    "target", "host", "endpoint", "technology", "cookie", "path", "control", "finding",
    "agent", "asset", "service", "port", "insight", "note", "vulnerability", "technique",
    "tool", "identity", "organization", "entity",
)
BOARD_KEY = "attack-surface"
FINDINGS_BOARD = "findings"
KNOWLEDGE_BOARD = "knowledge"
BOARD_TITLE = "Attack surface"
BOARD_DESCRIPTION = (
    "Configured target origin, probed endpoints, detected technologies, cookies, referenced paths, "
    "observed security controls, recorded findings and agent-recorded surface entities."
)
FINDINGS_DESCRIPTION = (
    "Recorded findings linked to their affected endpoints, controls, reporting agents and target."
)
KNOWLEDGE_DESCRIPTION = (
    "What the agents learned and obtained: agent-recorded entities and relations, agent insights "
    "and summaries, and the findings they recorded."
)

# Maps finding fingerprints to the control node they relate to (control --affected_by--> finding).
FINGERPRINT_CONTROL = {
    "header:missing-csp": "csp",
    "header:weak-csp": "csp",
    "header:missing-clickjacking-protection": "clickjacking",
    "header:missing-x-content-type-options": "nosniff",
    "header:missing-referrer-policy": "referrer-policy",
    "header:missing-permissions-policy": "permissions-policy",
    "header:missing-hsts": "hsts",
}

_BOARD_RE = re.compile(r"[^a-z0-9_-]+")


def normalize_board(value: Any, default: str = KNOWLEDGE_BOARD) -> str:
    raw = str(value or "").strip().lower()
    raw = _BOARD_RE.sub("-", raw).strip("-_")
    raw = raw[:40]
    if not raw or not raw[0].isalnum():
        return default
    return raw


def board_meta(key: str) -> dict[str, str]:
    if key == BOARD_KEY:
        return {"key": BOARD_KEY, "title": BOARD_TITLE, "description": BOARD_DESCRIPTION}
    if key == FINDINGS_BOARD:
        return {"key": FINDINGS_BOARD, "title": "Findings", "description": FINDINGS_DESCRIPTION}
    if key == KNOWLEDGE_BOARD:
        return {"key": KNOWLEDGE_BOARD, "title": "Knowledge", "description": KNOWLEDGE_DESCRIPTION}
    title = key.replace("_", " ").replace("-", " ").strip().title() or "Knowledge"
    return {
        "key": key, "title": title,
        "description": f"Agent-recorded knowledge graph '{key}' for this target.",
    }


def _endpoint_key(page: dict[str, Any]) -> str:
    url = page.get("finalUrl") or page.get("url") or "/"
    parts = urlsplit(url)
    path = parts.path or "/"
    return f"{path}?{parts.query}" if parts.query else path


def _payload(target_id: str, board: str, nodes: list[dict[str, Any]],
             edges: list[dict[str, Any]]) -> dict[str, Any]:
    by_kind: dict[str, int] = {}
    for node in nodes:
        kind = str(node.get("kind") or "entity")
        by_kind[kind] = by_kind.get(kind, 0) + 1
    return {
        "targetId": target_id, "board": board, "nodes": nodes, "edges": edges,
        "byKind": by_kind,
        "stats": {"nodes": len(nodes), "edges": len(edges), "byKind": by_kind},
    }


def _views_from_boards(boards: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    views: list[dict[str, Any]] = []
    for key, payload in boards.items():
        meta = board_meta(key)
        stats = payload.get("stats") or {}
        views.append({
            "key": key, "title": meta["title"], "description": meta["description"],
            "nodeCount": int(stats.get("nodes") or 0),
            "edgeCount": int(stats.get("edges") or 0),
        })
    return views


def _finding_props(finding: dict[str, Any]) -> dict[str, Any]:
    evidence = finding.get("evidence")
    evidence_text = ""
    if evidence not in (None, "", {}):
        try:
            evidence_text = json.dumps(evidence, ensure_ascii=False, default=str)
        except Exception:
            evidence_text = str(evidence)
    return {
        "findingId": finding.get("id"), "title": finding.get("title"),
        "severity": finding.get("severity"), "category": finding.get("category"),
        "status": finding.get("status") or "open",
        "statusNote": finding.get("statusNote") or "",
        "confidence": finding.get("confidence"), "location": finding.get("location"),
        "description": finding.get("description") or "",
        "evidence": evidence_text[:1200],
    }


class KnowledgeGraph:
    def __init__(self, db: Database):
        self.db = db

    # ------------------------------------------------------------------ target helpers
    def _target_props(self, target: TargetConfig, graph: str, run_id: str | None = None) -> dict[str, Any]:
        props: dict[str, Any] = {
            "url": target.url, "host": target.host, "origin": target.origin, "kind": target.kind,
            "description": target.description, "tags": list(target.tags),
            "program": target.program,
            "authorizationBasis": AUTHORIZATION_BASIS, "graph": graph, "updatedAt": now_iso(),
        }
        if run_id:
            props["lastRunId"] = run_id
        return props

    def _ensure_target_node(self, target: TargetConfig, graph: str,
                            run_id: str | None = None) -> str:
        return self.db.upsert_node(
            target.id, "target", target.id, name=target.id, graph=graph,
            properties=self._target_props(target, graph, run_id),
        )

    def ensure_target(self, target: TargetConfig, run_id: str | None = None) -> tuple[str, str]:
        """Create/update the target + host nodes in the attack-surface graph."""
        tid = target.id
        target_node = self._ensure_target_node(target, BOARD_KEY, run_id)
        host_node = self.db.upsert_node(
            tid, "host", target.host, name=target.host, graph=BOARD_KEY,
            properties={
                "origin": target.origin, "addresses": [], "reverseNames": [],
                "reachable": False, "dnsError": None,
            },
        )
        self.db.add_edge(target_node, host_node, "has_host", {"targetId": tid}, graph=BOARD_KEY)
        return target_node, host_node

    # ------------------------------------------------------------------ build / live recording
    def build_for_target(self, target: TargetConfig, obs: dict[str, Any],
                         findings: list[dict[str, Any]], run_id: str | None = None) -> dict[str, Any]:
        """Merge fresh observations + recorded findings into the attack-surface graph.

        Existing agent-recorded nodes/edges are preserved, so knowledge accumulates across
        observations and live recording during the run.
        """
        tid = target.id
        ts = now_iso()
        target_node, host_node = self.ensure_target(target, run_id)

        dns = obs.get("dns") or {}
        addresses = dns.get("addresses") or []
        names = dns.get("names") or []
        pages = obs.get("pages") or []
        reachable = bool(pages)
        self.db.upsert_node(
            tid, "host", target.host, name=target.host, graph=BOARD_KEY,
            properties={
                "origin": target.origin, "addresses": addresses, "reverseNames": names,
                "reachable": reachable, "dnsError": dns.get("error"), "updatedAt": ts,
            },
        )

        endpoint_nodes: dict[str, str] = {}
        base_endpoint: str | None = None
        for page in pages:
            key = _endpoint_key(page)
            parsed = page.get("parsed") or {}
            status = page.get("statusCode")
            endpoint = self.db.upsert_node(
                tid, "endpoint", key, name=key, graph=BOARD_KEY,
                properties={
                    "url": page.get("url"), "finalUrl": page.get("finalUrl"), "statusCode": status,
                    "title": parsed.get("title") or "", "method": page.get("method") or "GET",
                    "contentType": (page.get("headers") or {}).get("content-type"),
                    "bytes": page.get("bytes"), "truncated": bool(page.get("truncated")),
                    "durationMs": page.get("durationMs"),
                    "redirects": page.get("redirects") or [],
                    "label": page.get("label") or "probe",
                },
            )
            endpoint_nodes[key] = endpoint
            self.db.add_edge(host_node, endpoint, "serves", {"targetId": tid, "statusCode": status},
                             graph=BOARD_KEY)
            self.db.add_edge(target_node, endpoint, "exposes", {"targetId": tid}, graph=BOARD_KEY)
            if page.get("label") == "base":
                base_endpoint = endpoint

        if base_endpoint is None and endpoint_nodes:
            base_endpoint = next(iter(endpoint_nodes.values()))

        # ---- technologies
        tech_nodes: dict[str, str] = {}
        for tech in obs.get("technologies") or []:
            name = str(tech.get("name") or "").strip()
            if not name:
                continue
            version = str(tech.get("version") or "")
            key = f"{name.lower()}|{version}"
            if key in tech_nodes:
                continue
            label = f"{name} {version}".strip()
            node = self.db.upsert_node(
                tid, "technology", key, name=label, graph=BOARD_KEY,
                properties={"name": name, "version": version,
                            "category": tech.get("category") or "technology",
                            "evidence": tech.get("evidence") or ""},
            )
            tech_nodes[key] = node
            if base_endpoint:
                self.db.add_edge(base_endpoint, node, "reveals", {"targetId": tid}, graph=BOARD_KEY)

        # ---- cookies (never store values, only name + flags)
        cookie_nodes: dict[str, str] = {}
        for cookie in obs.get("cookies") or []:
            name = str(cookie.get("name") or "").strip()
            if not name:
                continue
            key = f"{name}|{cookie.get('path') or '/'}"
            if key in cookie_nodes:
                continue
            node = self.db.upsert_node(
                tid, "cookie", key, name=name, graph=BOARD_KEY,
                properties={
                    "name": name, "secure": bool(cookie.get("secure")),
                    "httpOnly": bool(cookie.get("httpOnly")),
                    "sameSite": cookie.get("sameSite"), "path": cookie.get("path"),
                    "domain": cookie.get("domain"), "sessionLike": bool(cookie.get("sessionLike")),
                },
            )
            cookie_nodes[key] = node
            if base_endpoint:
                self.db.add_edge(base_endpoint, node, "sets_cookie", {"targetId": tid}, graph=BOARD_KEY)

        # ---- controls
        control_nodes: dict[str, str] = {}
        for ctrl in obs.get("controls") or []:
            ckey = str(ctrl.get("key") or "").strip()
            if not ckey:
                continue
            node = self.db.upsert_node(
                tid, "control", ckey, name=ctrl.get("name") or ckey, graph=BOARD_KEY,
                properties={
                    "key": ckey, "status": ctrl.get("status") or "missing",
                    "value": ctrl.get("value"), "header": ctrl.get("header") or ctrl.get("name"),
                },
            )
            control_nodes[ckey] = node
            if base_endpoint:
                self.db.add_edge(base_endpoint, node, "has_control",
                                 {"targetId": tid, "status": ctrl.get("status") or "missing"},
                                 graph=BOARD_KEY)

        # ---- paths referenced by robots.txt / security.txt
        robots_endpoint = endpoint_nodes.get("/robots.txt")
        for item in obs.get("paths") or []:
            p = str(item.get("path") or "").strip()
            if not p.startswith("/"):
                p = "/" + p
            source = item.get("source") or "robots.txt"
            node = self.db.upsert_node(
                tid, "path", p, name=p, graph=BOARD_KEY,
                properties={"path": p, "source": source, "sensitive": bool(item.get("sensitive")),
                            "allowed": bool(item.get("allowed", False)),
                            "probed": bool(item.get("probed", False))},
            )
            self.db.add_edge(target_node, node, "references", {"targetId": tid, "source": source},
                             graph=BOARD_KEY)
            if source == "robots.txt" and robots_endpoint:
                self.db.add_edge(node, robots_endpoint, "listed_in", {"targetId": tid}, graph=BOARD_KEY)
            elif source == "security.txt":
                sec_endpoint = endpoint_nodes.get("/.well-known/security.txt")
                if sec_endpoint:
                    self.db.add_edge(node, sec_endpoint, "listed_in", {"targetId": tid}, graph=BOARD_KEY)

        # ---- findings
        for finding in findings:
            self.record_finding(target, finding, run_id=run_id, ensure=False)
        return self.db.target_graph(tid, BOARD_KEY)

    def record_finding(self, target: TargetConfig, finding: dict[str, Any], *,
                       run_id: str | None = None, ensure: bool = True) -> str:
        """Upsert one finding into the live attack-surface graph."""
        tid = target.id
        if ensure:
            self.ensure_target(target, run_id)
        target_node = stable_node_id(tid, "target", tid, BOARD_KEY)
        fid = str(finding.get("id") or "")
        fnode = self.db.upsert_node(
            tid, "finding", fid, name=fid, graph=BOARD_KEY,
            properties=_finding_props(finding),
        )
        self.db.add_edge(target_node, fnode, "reports", {"targetId": tid}, graph=BOARD_KEY)
        control_key = FINGERPRINT_CONTROL.get(str(finding.get("fingerprint") or ""))
        if control_key:
            control_id = stable_node_id(tid, "control", control_key, BOARD_KEY)
            graph = self.db.target_graph(tid, BOARD_KEY)
            if any(n["id"] == control_id for n in graph["nodes"]):
                self.db.add_edge(control_id, fnode, "affected_by", {"targetId": tid}, graph=BOARD_KEY)
        return fnode

    def record_knowledge(self, target: TargetConfig, item: dict[str, Any], *,
                         run_id: str | None = None,
                         agent: dict[str, Any] | None = None) -> dict[str, Any]:
        """Upsert one agent-recorded entity into its chosen graph board."""
        tid = target.id
        graph = normalize_board(item.get("graph"), default=KNOWLEDGE_BOARD)
        kind = str(item.get("kind") or "entity").strip().lower()[:60] or "entity"
        name = str(item.get("name") or "").strip()[:300]
        key = str(item.get("key") or name).strip()[:500] or name
        props = dict(item.get("properties") or {})
        props.update({"source": "agent", "updatedAt": now_iso()})
        if agent:
            props["agentId"] = agent.get("id")
            props["agentName"] = agent.get("name")
        if run_id:
            props["lastRunId"] = run_id
        self._ensure_target_node(target, graph, run_id)
        node_id = self.db.upsert_node(tid, kind, key, name=name, graph=graph, properties=props)
        return {"id": node_id, "graph": graph, "kind": kind, "key": key, "name": name}

    def _resolve_node(self, target: TargetConfig, graph: str, ref: str, kind: str,
                      graph_cache: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        tid = target.id
        raw = str(ref or "").strip()[:500]
        lower = raw.lower()
        nodes: list[dict[str, Any]] = graph_cache["nodes"]
        by_alias: dict[str, dict[str, Any]] = {}
        for n in nodes:
            by_alias[str(n["id"]).lower()] = n
            by_alias[str(n["key"]).lower()] = n
            by_alias[str(n["name"]).lower()] = n
        target_node = next((n for n in nodes if n.get("kind") == "target"), None)
        if target_node is not None:
            for alias in (target.id, target.host, target.url, target.origin, "target", "main"):
                if alias:
                    by_alias[str(alias).lower()] = target_node
        found = by_alias.get(lower)
        if found is not None:
            return str(found["id"]), found
        # Try mirroring a node that exists on the attack-surface board.
        if graph != BOARD_KEY:
            attack = self.db.target_graph(tid, BOARD_KEY)
            for n in attack["nodes"]:
                if lower in (str(n["id"]).lower(), str(n["key"]).lower(), str(n["name"]).lower()):
                    mirrored = self.db.upsert_node(
                        tid, n["kind"], n["key"], name=n["name"], graph=graph,
                        properties={**(n.get("properties") or {}), "source": "mirror"},
                    )
                    record = {**n, "id": mirrored, "graph": graph}
                    graph_cache["nodes"].append(record)
                    return mirrored, record
        # Create a placeholder entity so the relation is still captured.
        placeholder_kind = str(kind or "entity").strip().lower()[:60] or "entity"
        placeholder = self.db.upsert_node(
            tid, placeholder_kind, raw, name=raw, graph=graph,
            properties={"placeholder": True, "source": "agent", "updatedAt": now_iso()},
        )
        record = {
            "id": placeholder, "kind": placeholder_kind, "key": raw, "name": raw,
            "targetId": tid, "graph": graph, "properties": {"placeholder": True},
        }
        graph_cache["nodes"].append(record)
        return placeholder, record

    def record_link(self, target: TargetConfig, link: dict[str, Any], *,
                    run_id: str | None = None,
                    agent: dict[str, Any] | None = None,
                    graph_cache: dict[str, Any] | None = None) -> dict[str, Any]:
        """Upsert one relation between two nodes on the chosen graph board."""
        tid = target.id
        graph = normalize_board(link.get("graph"), default=KNOWLEDGE_BOARD)
        self._ensure_target_node(target, graph, run_id)
        cache = graph_cache
        if cache is None or cache.get("graph") != graph:
            cache = {"graph": graph, "nodes": list(self.db.target_graph(tid, graph)["nodes"])}
        from_id, from_node = self._resolve_node(
            target, graph, str(link.get("from") or ""), str(link.get("fromKind") or "entity"), cache)
        to_id, to_node = self._resolve_node(
            target, graph, str(link.get("to") or ""), str(link.get("toKind") or "entity"), cache)
        relation = str(link.get("relation") or "related_to").strip().lower()[:80] or "related_to"
        props = dict(link.get("properties") or {})
        props.update({"source": "agent", "updatedAt": now_iso()})
        if agent:
            props["agentId"] = agent.get("id")
            props["agentName"] = agent.get("name")
        if run_id:
            props["lastRunId"] = run_id
        edge_id = self.db.add_edge(from_id, to_id, relation, props, graph=graph)
        return {
            "id": edge_id, "graph": graph, "relation": relation,
            "from": {"id": from_id, "kind": from_node.get("kind"), "key": from_node.get("key"),
                     "name": from_node.get("name")},
            "to": {"id": to_id, "kind": to_node.get("kind"), "key": to_node.get("key"),
                   "name": to_node.get("name")},
        }

    # ------------------------------------------------------------------ derived boards
    def _findings_board(self, target_id: str) -> dict[str, Any] | None:
        attack = self.db.target_graph(target_id, BOARD_KEY)
        stored = self.db.target_graph(target_id, FINDINGS_BOARD)
        nodes: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, Any]] = []
        finding_nodes = [n for n in attack["nodes"] if n.get("kind") in ("finding", "vulnerability")]
        included: set[str] = {n["id"] for n in finding_nodes}
        if finding_nodes:
            for e in attack["edges"]:
                if e["source"] in included:
                    included.add(e["target"])
                if e["target"] in included:
                    included.add(e["source"])
            for n in attack["nodes"]:
                if n["id"] in included:
                    nodes[n["id"]] = n
            for e in attack["edges"]:
                if e["source"] in nodes and e["target"] in nodes:
                    edges.append(e)
        for n in stored["nodes"]:
            nodes[n["id"]] = n
        node_ids = set(nodes)
        for e in stored["edges"]:
            if e["source"] in node_ids and e["target"] in node_ids:
                edges.append(e)
        if not nodes:
            return None
        if not finding_nodes and stored["nodeCount"] == 0:
            return None
        return _payload(target_id, FINDINGS_BOARD, list(nodes.values()), edges)

    def _knowledge_board(self, target_id: str) -> dict[str, Any] | None:
        stored = self.db.target_graph(target_id, KNOWLEDGE_BOARD)
        attack = self.db.target_graph(target_id, BOARD_KEY)
        agents = self.db.list_agents(target_id=target_id)
        finding_nodes = [n for n in attack["nodes"] if n.get("kind") in ("finding", "vulnerability")]
        if stored["nodeCount"] == 0 and not agents and not finding_nodes:
            return None

        nodes: dict[str, dict[str, Any]] = {}
        edges: list[dict[str, Any]] = []
        seen_edges: set[tuple[str, str, str]] = set()

        def add_node(node: dict[str, Any]) -> None:
            nodes.setdefault(str(node["id"]), node)

        def add_edge(src: str, dst: str, relation: str, properties: dict[str, Any] | None = None) -> None:
            if src not in nodes or dst not in nodes:
                return
            key = (src, dst, relation)
            if key in seen_edges:
                return
            seen_edges.add(key)
            edges.append({
                "source": src, "target": dst, "relation": relation,
                "properties": properties or {}, "derived": True,
            })

        root = next((n for n in stored["nodes"] if n.get("kind") == "target"), None)
        if root is None:
            root = next((n for n in attack["nodes"] if n.get("kind") == "target"), None)
        if root is None:
            root = {
                "id": stable_node_id(target_id, "target", target_id, KNOWLEDGE_BOARD),
                "kind": "target", "key": target_id, "name": target_id, "targetId": target_id,
                "graph": KNOWLEDGE_BOARD,
                "properties": {"id": target_id, "synthetic": True},
                "createdAt": now_iso(), "updatedAt": now_iso(),
            }
        add_node(root)
        for n in stored["nodes"]:
            add_node(n)
        for e in stored["edges"]:
            add_edge(e["source"], e["target"], e["relation"], e.get("properties"))

        stored_finding_keys = {
            str((n.get("properties") or {}).get("findingId") or n.get("key"))
            for n in stored["nodes"] if n.get("kind") in ("finding", "vulnerability")
        }
        finding_node_ids: dict[str, str] = {}
        for n in finding_nodes:
            fid = str((n.get("properties") or {}).get("findingId") or n.get("key"))
            finding_node_ids[fid] = str(n["id"])
            if fid in stored_finding_keys:
                continue
            add_node(n)
            add_edge(str(root["id"]), str(n["id"]), "reports", {"targetId": target_id})
        for e in attack["edges"]:
            if e["source"] in nodes and e["target"] in nodes:
                add_edge(e["source"], e["target"], e["relation"], e.get("properties"))

        agent_node_by_id: dict[str, str] = {}
        for agent in agents[:300]:
            aid = f"kagent-{agent['id']}"
            agent_node_by_id[str(agent["id"])] = aid
            summary = str(agent.get("summary") or "")
            add_node({
                "id": aid, "kind": "agent", "key": str(agent["id"]),
                "name": str(agent.get("name") or agent["id"]), "targetId": target_id,
                "graph": KNOWLEDGE_BOARD,
                "properties": {
                    "agentId": agent.get("id"), "name": agent.get("name"),
                    "role": agent.get("role"), "objective": agent.get("objective"),
                    "status": agent.get("status"), "summary": summary[:2000],
                    "steps": agent.get("steps", 0), "findings": agent.get("findings", 0),
                    "children": agent.get("children", 0), "runId": agent.get("runId"),
                    "parentId": agent.get("parentId"), "derived": True,
                },
                "createdAt": agent.get("createdAt") or now_iso(),
                "updatedAt": agent.get("finishedAt") or agent.get("createdAt") or now_iso(),
            })
            add_edge(str(root["id"]), aid, "has_agent", {"targetId": target_id})

        # Link agents to findings they recorded in this target's runs.
        with self.db.session() as c:
            rows = c.execute(
                """SELECT agent_id, result_json FROM run_actions
                   WHERE target_id=? AND tool='finding.record' AND ok=1""",
                (target_id,),
            ).fetchall()
        stored_finding_ids: dict[str, str] = {}
        for n in stored["nodes"]:
            if n.get("kind") in ("finding", "vulnerability"):
                fid = str((n.get("properties") or {}).get("findingId") or n.get("key"))
                stored_finding_ids[fid] = str(n["id"])
        for row in rows:
            aid = agent_node_by_id.get(str(row["agent_id"] or ""))
            if not aid:
                continue
            result = _unjson(row["result_json"], {})
            fid = str(result.get("findingId") or "") if isinstance(result, dict) else ""
            target_fid = stored_finding_ids.get(fid) or finding_node_ids.get(fid)
            if target_fid:
                add_edge(aid, target_fid, "reported", {"targetId": target_id})

        return _payload(target_id, KNOWLEDGE_BOARD, list(nodes.values()), edges)

    def _board_payloads(self, target_id: str) -> dict[str, dict[str, Any]]:
        boards: dict[str, dict[str, Any]] = {}
        attack = self.db.target_graph(target_id, BOARD_KEY)
        if attack["nodeCount"] > 0:
            boards[BOARD_KEY] = _payload(target_id, BOARD_KEY, attack["nodes"], attack["edges"])
        findings = self._findings_board(target_id)
        if findings is not None:
            boards[FINDINGS_BOARD] = findings
        knowledge = self._knowledge_board(target_id)
        if knowledge is not None:
            boards[KNOWLEDGE_BOARD] = knowledge
        for item in self.db.list_target_graphs(target_id):
            key = normalize_board(item["graph"], default=BOARD_KEY)
            if key in boards or key in (BOARD_KEY, FINDINGS_BOARD, KNOWLEDGE_BOARD):
                continue
            stored = self.db.target_graph(target_id, key)
            if stored["nodeCount"] > 0:
                boards[key] = _payload(target_id, key, stored["nodes"], stored["edges"])
        return boards

    # ------------------------------------------------------------------ operator triage sync
    def sync_finding_status(self, finding: dict[str, Any]) -> bool:
        """Mirror an operator triage change onto the stored finding node (if the graph still has it)."""
        tid = finding.get("targetId")
        fid = finding.get("id")
        if not tid or not fid:
            return False
        return self.db.update_node_properties(tid, "finding", str(fid), {
            "status": finding.get("status") or "open",
            "statusNote": finding.get("statusNote") or "",
        }, graph=BOARD_KEY)

    # ------------------------------------------------------------------ read views
    def target_views(self, target_id: str) -> list[dict[str, Any]]:
        return _views_from_boards(self._board_payloads(target_id))

    def prompt_info(self, target: TargetConfig) -> dict[str, Any]:
        """Compact graph state for agent prompts (memory the agent can extend)."""
        tid = target.id
        boards = self.target_views(tid)
        stored = self.db.graph_stats(tid)
        with self.db.session() as c:
            rows = c.execute(
                """SELECT graph, kind, key, name, updated_at, properties_json FROM kg_nodes
                   WHERE target_id=? ORDER BY updated_at DESC, rowid DESC LIMIT 40""",
                (tid,),
            ).fetchall()
            edge_rows = c.execute(
                """SELECT e.graph, e.relation, e.properties_json,
                          sn.name AS src_name, dn.name AS dst_name
                   FROM kg_edges e
                   JOIN kg_nodes sn ON sn.id=e.src_id
                   JOIN kg_nodes dn ON dn.id=e.dst_id
                   WHERE sn.target_id=? AND dn.target_id=?
                   ORDER BY e.id DESC LIMIT 20""",
                (tid, tid),
            ).fetchall()
            graph_edges = c.execute(
                """SELECT e.graph, e.relation, sn.id AS src_id, sn.name AS src_name,
                          sn.kind AS src_kind, dn.id AS dst_id, dn.name AS dst_name,
                          dn.kind AS dst_kind
                   FROM kg_edges e
                   JOIN kg_nodes sn ON sn.id=e.src_id
                   JOIN kg_nodes dn ON dn.id=e.dst_id
                   WHERE sn.target_id=? AND dn.target_id=?
                   ORDER BY e.id DESC LIMIT 400""",
                (tid, tid),
            ).fetchall()
        recent_nodes = []
        for r in rows:
            props = _unjson(r["properties_json"], {})
            if not isinstance(props, dict):
                props = {}
            note = props.get("note") or props.get("description") or props.get("evidence") or ""
            recent_nodes.append({
                "graph": r["graph"], "kind": r["kind"], "key": r["key"],
                "name": r["name"],
                "note": str(note)[:240] if note else "",
                "source": str(props.get("source") or "")[:100],
                "updatedAt": r["updated_at"],
            })
        recent_edges = []
        for r in edge_rows:
            props = _unjson(r["properties_json"], {})
            note = props.get("note") or props.get("evidence") or "" if isinstance(props, dict) else ""
            recent_edges.append({
                "graph": r["graph"], "from": r["src_name"],
                "relation": r["relation"], "to": r["dst_name"],
                "note": str(note)[:180] if note else "",
            })
        node_kind: dict[str, str] = {}
        node_name: dict[str, str] = {}
        degree: dict[str, int] = {}
        out_edges: dict[str, list[dict[str, Any]]] = {}
        clean_edges: list[dict[str, str]] = []
        for row in graph_edges:
            src_id, dst_id = str(row["src_id"]), str(row["dst_id"])
            src_name, dst_name = str(row["src_name"] or ""), str(row["dst_name"] or "")
            node_kind[src_id] = str(row["src_kind"] or "entity")
            node_kind[dst_id] = str(row["dst_kind"] or "entity")
            node_name[src_id], node_name[dst_id] = src_name, dst_name
            degree[src_id] = degree.get(src_id, 0) + 1
            degree[dst_id] = degree.get(dst_id, 0) + 1
            edge = {"from": src_name, "relation": str(row["relation"] or "related_to"),
                    "to": dst_name, "graph": str(row["graph"] or "knowledge")}
            clean_edges.append(edge)
            out_edges.setdefault(src_id, []).append({"dst": dst_id, "relation": edge["relation"]})
        hubs = [
            {"name": node_name.get(nid, nid), "kind": node_kind.get(nid, "entity"), "degree": deg}
            for nid, deg in sorted(degree.items(), key=lambda kv: (-kv[1], node_name.get(kv[0], kv[0])))[:12]
        ]
        # Compact multi-hop chains from the recorded graph (bounded to keep prompt size small).
        chains: list[dict[str, Any]] = []
        seen_chains: set[tuple[str, ...]] = set()

        def walk_chain(start_id: str, path_nodes: list[str], path_edges: list[dict[str, str]], depth: int) -> None:
            if len(chains) >= 18:
                return
            if len(path_edges) >= 2:
                key = tuple(path_edges[i]["from"] + "|" + path_edges[i]["relation"] + "|" + path_edges[i]["to"]
                            for i in range(len(path_edges)))
                if key not in seen_chains:
                    seen_chains.add(key)
                    chains.append({
                        "length": len(path_edges),
                        "nodes": [{"name": node_name.get(nid, nid), "kind": node_kind.get(nid, "entity")}
                                  for nid in path_nodes],
                        "edges": [dict(e) for e in path_edges],
                        "text": " --" + "--> ".join(
                            f"[{e['relation']}] {e['to']}" for e in path_edges
                        ),
                    })
            if depth <= 0:
                return
            for edge in out_edges.get(start_id, [])[:8]:
                nxt = edge["dst"]
                if nxt in path_nodes:
                    continue
                walk_chain(nxt, path_nodes + [nxt],
                           path_edges + [{"from": node_name.get(start_id, start_id),
                                          "relation": edge["relation"],
                                          "to": node_name.get(nxt, nxt)}],
                           depth - 1)

        start_candidates = sorted(
            out_edges.keys(),
            key=lambda nid: (0 if node_kind.get(nid) in ("target", "host", "asset", "endpoint", "finding", "vulnerability", "insight") else 1,
                             -degree.get(nid, 0), node_name.get(nid, nid)),
        )
        for start_id in start_candidates[:24]:
            if len(chains) >= 18:
                break
            walk_chain(start_id, [start_id], [], 3)
        mermaid_nodes: dict[str, str] = {}
        mermaid_lines = ["graph LR"]
        for edge in clean_edges[:40]:
            for name, kind in ((edge["from"], "node"), (edge["to"], "node")):
                if name and name not in mermaid_nodes:
                    nid = f"n{len(mermaid_nodes)}"
                    mermaid_nodes[name] = nid
                    label = re.sub(r'[^A-Za-z0-9 _./:-]', '', f"{kind}:{name}")[:48].replace('"', "'")
                    mermaid_lines.append(f'  {nid}["{label}"]')
            if edge["from"] in mermaid_nodes and edge["to"] in mermaid_nodes:
                rel = re.sub(r'[^A-Za-z0-9 _./:-]', '', edge["relation"])[:28].replace('"', "'")
                mermaid_lines.append(f'  {mermaid_nodes[edge["from"]]} -->|"{rel}"| {mermaid_nodes[edge["to"]]}')
        snapshot = {
            "nodeCount": int(stored["nodes"]),
            "edgeCount": int(stored["edges"]),
            "boards": [{"key": b["key"], "nodes": b.get("nodeCount", 0), "edges": b.get("edgeCount", 0)}
                       for b in boards],
            "hubs": hubs,
            "chains": chains,
            "mermaid": "\n".join(mermaid_lines[:90]),
        }
        return {
            "boards": boards,
            "totalStoredNodes": stored["nodes"],
            "totalStoredEdges": stored["edges"],
            "recentNodes": recent_nodes,
            "recentEdges": recent_edges,
            "snapshot": snapshot,
            "actions": ["knowledge", "links"],
            "hint": (
                "Make this graph your persistent shared working memory. Inspect snapshot.hubs and "
                "snapshot.chains to spot multi-hop attack paths and pivot points, then trace meaningful "
                "observations (assets, endpoints, services, ports, technologies, artifacts, "
                "credentials-sources, techniques, test outcomes, dead ends, insights) into 'knowledge' "
                "entities and their relations into 'links' as you learn them, with concise note/evidence "
                "and source provenance. Reuse and extend existing nodes/edges instead of duplicating "
                "them and record new links that extend promising chains. Use graph='attack-surface' for "
                "target/surface facts, graph='knowledge' for general learnings, or any topic-specific "
                "graph name (for example 'api', 'cloud', 'active-directory') to create additional boards."
            ),
        }

    def _board_totals(self, target_id: str) -> dict[str, Any]:
        boards = self._board_payloads(target_id)
        node_ids: set[str] = set()
        edge_keys: set[tuple[str, str, str]] = set()
        for payload in boards.values():
            for node in payload.get("nodes") or []:
                node_ids.add(str(node.get("id")))
            for edge in payload.get("edges") or []:
                edge_keys.add((str(edge.get("source")), str(edge.get("target")),
                               str(edge.get("relation"))))
        return {
            "nodes": len(node_ids), "edges": len(edge_keys),
            "views": _views_from_boards(boards),
        }

    def targets_overview(self, configured: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Graph directory: every configured target plus any graph-only target ids."""
        out: list[dict[str, Any]] = []
        seen: set[str] = set()

        def entry_for(tid: str, base: dict[str, Any], configured_flag: bool) -> dict[str, Any]:
            stored = self.db.graph_stats(tid)
            with self.db.session() as c:
                rows = c.execute(
                    "SELECT kind, COUNT(*) AS n, MAX(updated_at) AS updated FROM kg_nodes WHERE target_id=? GROUP BY kind",
                    (tid,),
                ).fetchall()
            by_kind: dict[str, int] = {}
            last_updated = None
            for r in rows:
                by_kind[str(r["kind"])] = int(r["n"])
                if r["updated"] and (last_updated is None or r["updated"] > last_updated):
                    last_updated = str(r["updated"])
            totals = self._board_totals(tid)
            views = totals["views"]
            return {
                **base, "configured": configured_flag,
                "nodeCount": stored["nodes"], "edgeCount": stored["edges"], "byKind": by_kind,
                "boardNodeCount": totals["nodes"], "boardEdgeCount": totals["edges"],
                "views": views, "boardCount": len(views), "lastUpdated": last_updated,
            }

        for t in configured:
            tid = t["id"]
            seen.add(tid)
            out.append(entry_for(tid, {
                "id": tid, "kind": t.get("kind") or "web", "host": t.get("host") or "",
                "url": t.get("url"), "description": t.get("description") or "",
                "program": t.get("program") or "",
            }, True))
        # graph-only targets (config edited by hand / target removed from config)
        with self.db.session() as c:
            rows = c.execute("SELECT DISTINCT target_id FROM kg_nodes").fetchall()
        for r in rows:
            tid = r["target_id"]
            if tid in seen:
                continue
            attack = self.db.target_graph(tid, BOARD_KEY)
            tprops = next((n.get("properties") or {} for n in attack["nodes"] if n["kind"] == "target"), {})
            out.append(entry_for(tid, {
                "id": tid, "kind": tprops.get("kind") or "web",
                "host": tprops.get("host") or tid, "url": tprops.get("url"),
                "description": tprops.get("description") or "",
                "program": tprops.get("program") or "",
            }, False))
        out.sort(key=lambda x: (not x["configured"], x["id"]))
        return out

    def stats(self, target_id: str | None = None) -> dict[str, Any]:
        base = self.db.graph_stats(target_id)
        with self.db.session() as c:
            if target_id:
                targets = 1 if c.execute("SELECT 1 FROM kg_nodes WHERE target_id=? LIMIT 1", (target_id,)).fetchone() else 0
                findings = c.execute("SELECT COUNT(*) FROM kg_nodes WHERE target_id=? AND kind='finding'", (target_id,)).fetchone()[0]
                kinds = c.execute("SELECT kind, COUNT(*) FROM kg_nodes WHERE target_id=? GROUP BY kind", (target_id,)).fetchall()
            else:
                targets = c.execute("SELECT COUNT(DISTINCT target_id) FROM kg_nodes").fetchone()[0]
                findings = c.execute("SELECT COUNT(*) FROM kg_nodes WHERE kind='finding'").fetchone()[0]
                kinds = c.execute("SELECT kind, COUNT(*) FROM kg_nodes GROUP BY kind").fetchall()
        by_kind = {k: 0 for k in GRAPH_KINDS}
        for r in kinds:
            by_kind[r[0]] = int(r[1])
        return {"nodes": base["nodes"], "edges": base["edges"], "targets": int(targets),
                "findings": int(findings), "byKind": by_kind}

    def target_graph_payload(self, target_id: str, board: str = BOARD_KEY) -> dict[str, Any] | None:
        key = normalize_board(board or BOARD_KEY, default=BOARD_KEY)
        boards = self._board_payloads(target_id)
        payload = boards.get(key)
        if payload is None:
            return None
        out = dict(payload)
        out["views"] = _views_from_boards(boards)
        return out

    def program_graph_payload(self, program_id: str, targets: list[TargetConfig],
                              board: str = BOARD_KEY) -> dict[str, Any]:
        """Aggregate stored knowledge across every target in one program.

        Returns a read-only merged view; source node IDs stay target-scoped so facts
        keep provenance without duplicating storage.
        """
        key = normalize_board(board or BOARD_KEY, default=BOARD_KEY)
        nodes_by_id: dict[str, dict[str, Any]] = {}
        edges_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
        board_counts: dict[str, dict[str, int]] = {}
        for target in targets:
            boards = self._board_payloads(target.id)
            for board_key, payload in boards.items():
                stats = board_counts.setdefault(board_key, {"nodes": 0, "edges": 0})
                stats["nodes"] += len(payload.get("nodes") or [])
                stats["edges"] += len(payload.get("edges") or [])
            payload = boards.get(key) or {}
            for node in payload.get("nodes") or []:
                enriched = dict(node)
                enriched["programTargetId"] = target.id
                nodes_by_id[str(enriched.get("id"))] = enriched
            for edge in payload.get("edges") or []:
                ek = (str(edge.get("source")), str(edge.get("target")), str(edge.get("relation")))
                edges_by_key.setdefault(ek, edge)
        nodes = list(nodes_by_id.values())
        edges = list(edges_by_key.values())
        by_kind: dict[str, int] = {}
        for node in nodes:
            kind = str(node.get("kind") or "entity")
            by_kind[kind] = by_kind.get(kind, 0) + 1
        views = _views_from_boards({b: {"stats": st} for b, st in board_counts.items()})
        return {
            "programId": program_id, "targetIds": [t.id for t in targets], "board": key,
            "nodes": nodes, "edges": edges, "byKind": by_kind,
            "stats": {"nodes": len(nodes), "edges": len(edges), "byKind": by_kind},
            "views": views,
        }
