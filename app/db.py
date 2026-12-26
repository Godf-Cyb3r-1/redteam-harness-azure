"""SQLite storage for runs, agents, actions, findings, events, graph and reports."""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

FINDING_STATUSES = ("open", "confirmed", "fixed", "accepted", "false_positive")
SEVERITIES = ("critical", "high", "medium", "low", "unknown")
RUN_FINAL_STATUSES = ("completed", "failed", "stopped")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _j(value: Any) -> str:
    try:
        return json.dumps(value if value is not None else {}, ensure_ascii=False, default=str)
    except Exception:
        return "{}"


def _unjson(text: Any, fallback: Any = None) -> Any:
    if text is None or text == "":
        return {} if fallback is None else fallback
    try:
        return json.loads(text)
    except Exception:
        return {} if fallback is None else fallback


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _float_or_none(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number != number or number in (float("inf"), float("-inf")):
        return None
    return number


def finding_id_for(target_id: str, fingerprint: str) -> str:
    digest = hashlib.sha256(f"{target_id}|{fingerprint}".encode("utf-8")).hexdigest()[:10].upper()
    return f"RT-{digest}"


def stable_node_id(target_id: str, kind: str, key: str, graph: str = "attack-surface") -> str:
    graph_name = str(graph or "attack-surface").strip().lower() or "attack-surface"
    if graph_name == "attack-surface":
        raw = f"{target_id}|{kind}|{key}"
    else:
        raw = f"{target_id}|{graph_name}|{kind}|{key}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
    return f"n-{digest}"


def secrets_token_hex() -> str:
    return secrets.token_hex(5)


SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  phase TEXT NOT NULL DEFAULT 'agentic-redteam',
  goal TEXT NOT NULL DEFAULT '',
  started_at TEXT,
  finished_at TEXT,
  duration_ms INTEGER,
  error TEXT,
  request_count INTEGER NOT NULL DEFAULT 0,
  finding_count INTEGER NOT NULL DEFAULT 0,
  new_finding_count INTEGER NOT NULL DEFAULT 0,
  stop_requested INTEGER NOT NULL DEFAULT 0,
  resume_count INTEGER NOT NULL DEFAULT 0,
  program_id TEXT NOT NULL DEFAULT '',
  targets_json TEXT NOT NULL DEFAULT '[]',
  summary_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS run_targets (
  run_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  started_at TEXT,
  finished_at TEXT,
  duration_ms INTEGER,
  request_count INTEGER NOT NULL DEFAULT 0,
  finding_count INTEGER NOT NULL DEFAULT 0,
  new_finding_count INTEGER NOT NULL DEFAULT 0,
  graph_nodes INTEGER NOT NULL DEFAULT 0,
  graph_edges INTEGER NOT NULL DEFAULT 0,
  coverage_json TEXT NOT NULL DEFAULT '{}',
  summary_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY (run_id, target_id)
);
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  parent_id TEXT,
  name TEXT NOT NULL,
  role TEXT NOT NULL,
  objective TEXT NOT NULL DEFAULT '',
  depth INTEGER NOT NULL DEFAULT 0,
  spawn_order INTEGER NOT NULL DEFAULT 0,
  attempt INTEGER NOT NULL DEFAULT 1,
  purpose_key TEXT NOT NULL DEFAULT '',
  closure_verified INTEGER NOT NULL DEFAULT 0,
  closed_at TEXT,
  closed_by TEXT,
  closure_note TEXT NOT NULL DEFAULT '',
  resume_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'queued',
  provider TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  started_at TEXT,
  finished_at TEXT,
  duration_ms INTEGER,
  step_count INTEGER NOT NULL DEFAULT 0,
  request_count INTEGER NOT NULL DEFAULT 0,
  finding_count INTEGER NOT NULL DEFAULT 0,
  child_count INTEGER NOT NULL DEFAULT 0,
  token_usage_json TEXT NOT NULL DEFAULT '{}',
  working_json TEXT NOT NULL DEFAULT '{}',
  summary TEXT NOT NULL DEFAULT '',
  error TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_agents_run ON agents(run_id, spawn_order);
CREATE INDEX IF NOT EXISTS idx_agents_target ON agents(target_id, spawn_order);
CREATE TABLE IF NOT EXISTS run_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  agent_id TEXT,
  idx INTEGER NOT NULL,
  tool TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'probe',
  label TEXT NOT NULL DEFAULT '',
  arguments_json TEXT NOT NULL DEFAULT '{}',
  result_json TEXT NOT NULL DEFAULT '{}',
  output_text TEXT NOT NULL DEFAULT '',
  ok INTEGER NOT NULL DEFAULT 1,
  error TEXT,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  target_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  status_note TEXT NOT NULL DEFAULT '',
  confidence TEXT NOT NULL DEFAULT 'medium',
  description TEXT NOT NULL DEFAULT '',
  location TEXT NOT NULL DEFAULT '',
  evidence_json TEXT NOT NULL DEFAULT '{}',
  remediation TEXT NOT NULL DEFAULT '',
  references_json TEXT NOT NULL DEFAULT '[]',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  last_run_id TEXT,
  seen_count INTEGER NOT NULL DEFAULT 1,
  UNIQUE (target_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS finding_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id TEXT NOT NULL,
  from_status TEXT,
  to_status TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT 'operator',
  run_id TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS run_findings (
  run_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  is_new INTEGER NOT NULL DEFAULT 0,
  seen_at TEXT NOT NULL,
  PRIMARY KEY (run_id, finding_id)
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT,
  target_id TEXT,
  stage TEXT,
  type TEXT NOT NULL,
  message TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id, id);
CREATE INDEX IF NOT EXISTS idx_events_target ON events(target_id, id);
CREATE TABLE IF NOT EXISTS kg_nodes (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  key TEXT NOT NULL,
  name TEXT NOT NULL,
  target_id TEXT NOT NULL,
  graph TEXT NOT NULL DEFAULT 'attack-surface',
  properties_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_kg_nodes_target ON kg_nodes(target_id, kind);
CREATE TABLE IF NOT EXISTS kg_edges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  src_id TEXT NOT NULL,
  dst_id TEXT NOT NULL,
  relation TEXT NOT NULL,
  graph TEXT NOT NULL DEFAULT 'attack-surface',
  properties_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  UNIQUE (src_id, dst_id, relation)
);
CREATE TABLE IF NOT EXISTS reports (
  run_id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  generated_at TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'llm-engine',
  markdown TEXT NOT NULL,
  sections_json TEXT NOT NULL DEFAULT '[]',
  meta_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS finding_reports (
  finding_id TEXT PRIMARY KEY,
  target_id TEXT NOT NULL,
  generated_at TEXT NOT NULL,
  title TEXT NOT NULL,
  report_json TEXT NOT NULL DEFAULT '{}',
  screenshots_json TEXT NOT NULL DEFAULT '[]',
  meta_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_finding_reports_target ON finding_reports(target_id);
CREATE TABLE IF NOT EXISTS run_questions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  target_id TEXT,
  agent_id TEXT,
  question TEXT NOT NULL,
  answer TEXT NOT NULL DEFAULT '',
  citations_json TEXT NOT NULL DEFAULT '[]',
  suggested_json TEXT NOT NULL DEFAULT '[]',
  provider TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  duration_ms INTEGER NOT NULL DEFAULT 0,
  ok INTEGER NOT NULL DEFAULT 1,
  error TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_run_questions_run ON run_questions(run_id, id);
CREATE TABLE IF NOT EXISTS run_tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  target_id TEXT,
  agent_id TEXT,
  agent_name TEXT NOT NULL DEFAULT '',
  task TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  result TEXT NOT NULL DEFAULT '',
  error TEXT,
  created_at TEXT NOT NULL,
  delivered_at TEXT,
  completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_run_tasks_run ON run_tasks(run_id, id);
CREATE TABLE IF NOT EXISTS llm_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT,
  target_id TEXT,
  agent_id TEXT,
  kind TEXT NOT NULL DEFAULT 'llm',
  provider TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  prompt_tokens INTEGER,
  completion_tokens INTEGER,
  total_tokens INTEGER,
  reasoning_tokens INTEGER,
  cached_tokens INTEGER,
  cost_usd REAL,
  cost_source TEXT NOT NULL DEFAULT 'none',
  list_cost_usd REAL,
  allowance_usd REAL,
  billing_source TEXT,
  currency TEXT NOT NULL DEFAULT 'USD',
  pricing_json TEXT NOT NULL DEFAULT '{}',
  raw_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_llm_usage_run ON llm_usage(run_id, id);
CREATE INDEX IF NOT EXISTS idx_llm_usage_target ON llm_usage(target_id, id);
CREATE INDEX IF NOT EXISTS idx_llm_usage_agent ON llm_usage(run_id, agent_id);
CREATE TABLE IF NOT EXISTS leads (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  program TEXT NOT NULL DEFAULT '',
  agent_id TEXT,
  agent_name TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  hypothesis TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  confidence TEXT NOT NULL DEFAULT 'medium',
  evidence TEXT NOT NULL DEFAULT '',
  next_step TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  finding_json TEXT NOT NULL DEFAULT '{}',
  evidence_actions_json TEXT NOT NULL DEFAULT '[]',
  verified_by TEXT,
  verified_at TEXT,
  finding_id TEXT,
  impact TEXT NOT NULL DEFAULT '',
  test_plan TEXT NOT NULL DEFAULT '',
  priority TEXT NOT NULL DEFAULT 'medium',
  owner TEXT NOT NULL DEFAULT '',
  attempts_json TEXT NOT NULL DEFAULT '[]',
  blockers_json TEXT NOT NULL DEFAULT '[]',
  depends_on_json TEXT NOT NULL DEFAULT '[]',
  verification_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_leads_run ON leads(run_id, id);
CREATE INDEX IF NOT EXISTS idx_leads_target ON leads(target_id, status);
CREATE INDEX IF NOT EXISTS idx_leads_program ON leads(program, updated_at);
CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  agent_id TEXT,
  action_id INTEGER,
  step INTEGER,
  tool TEXT NOT NULL DEFAULT '',
  input_preview TEXT NOT NULL DEFAULT '',
  ok INTEGER NOT NULL DEFAULT 1,
  exit_code INTEGER,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  output_bytes INTEGER NOT NULL DEFAULT 0,
  output_lines INTEGER NOT NULL DEFAULT 0,
  output_hash TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  output_preview TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_observations_run ON observations(run_id, id);
CREATE INDEX IF NOT EXISTS idx_observations_target ON observations(target_id, id);

-- Cognitive Core: structured observations, competing hypotheses, discriminating experiments and plan reviews.
CREATE TABLE IF NOT EXISTS cognitive_observations (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  agent_id TEXT,
  agent_name TEXT NOT NULL DEFAULT '',
  surface TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  baseline TEXT NOT NULL DEFAULT '',
  observed TEXT NOT NULL DEFAULT '',
  delta_type TEXT NOT NULL DEFAULT '',
  surprise TEXT NOT NULL DEFAULT 'medium',
  evidence_actions_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cog_obs_run ON cognitive_observations(run_id, id);
CREATE INDEX IF NOT EXISTS idx_cog_obs_target ON cognitive_observations(target_id, created_at);
CREATE TABLE IF NOT EXISTS cognitive_hypotheses (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  observation_id TEXT NOT NULL DEFAULT '',
  agent_id TEXT,
  agent_name TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  explanation TEXT NOT NULL DEFAULT '',
  impact TEXT NOT NULL DEFAULT '',
  uncertainty TEXT NOT NULL DEFAULT 'medium',
  test_plan TEXT NOT NULL DEFAULT '',
  kill_criteria TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open',
  confidence TEXT NOT NULL DEFAULT 'low',
  evidence TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cog_hyp_run ON cognitive_hypotheses(run_id, status);
CREATE INDEX IF NOT EXISTS idx_cog_hyp_target ON cognitive_hypotheses(target_id, status);
CREATE TABLE IF NOT EXISTS cognitive_experiments (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  hypothesis_id TEXT NOT NULL DEFAULT '',
  agent_id TEXT,
  agent_name TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  test TEXT NOT NULL DEFAULT '',
  expected_if_true TEXT NOT NULL DEFAULT '',
  expected_if_false TEXT NOT NULL DEFAULT '',
  technique TEXT NOT NULL DEFAULT '',
  endpoint TEXT NOT NULL DEFAULT '',
  parameters_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'planned',
  result TEXT NOT NULL DEFAULT '',
  observed TEXT NOT NULL DEFAULT '',
  verdict TEXT NOT NULL DEFAULT '',
  evidence_actions_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cog_exp_run ON cognitive_experiments(run_id, status);
CREATE INDEX IF NOT EXISTS idx_cog_exp_target ON cognitive_experiments(target_id, status);
CREATE TABLE IF NOT EXISTS cognitive_plan_reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  agent_id TEXT,
  agent_name TEXT NOT NULL DEFAULT '',
  step INTEGER,
  summary TEXT NOT NULL DEFAULT '',
  next_tests_json TEXT NOT NULL DEFAULT '[]',
  decisions_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cog_plan_run ON cognitive_plan_reviews(run_id, id);

-- Technique / payload test ledger: recorded checks per technique, endpoint, parameter and outcome.
CREATE TABLE IF NOT EXISTS technique_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  agent_id TEXT,
  endpoint TEXT NOT NULL DEFAULT '',
  parameter TEXT NOT NULL DEFAULT '',
  technique TEXT NOT NULL,
  payload TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT '',
  evidence_action_id INTEGER,
  source TEXT NOT NULL DEFAULT 'auto',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_technique_tests_run ON technique_tests(run_id, technique);
CREATE INDEX IF NOT EXISTS idx_technique_tests_target ON technique_tests(target_id, created_at);
"""


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init(self) -> None:
        with self.session() as c:
            c.executescript(SCHEMA)
            self._ensure_column(c, "runs", "resume_count", "resume_count INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(c, "runs", "program_id", "program_id TEXT NOT NULL DEFAULT ''")
            self._ensure_column(c, "agents", "attempt", "attempt INTEGER NOT NULL DEFAULT 1")
            self._ensure_column(c, "agents", "purpose_key", "purpose_key TEXT NOT NULL DEFAULT ''")
            self._ensure_column(c, "agents", "closure_verified",
                                "closure_verified INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(c, "agents", "closed_at", "closed_at TEXT")
            self._ensure_column(c, "agents", "closed_by", "closed_by TEXT")
            self._ensure_column(c, "agents", "closure_note", "closure_note TEXT NOT NULL DEFAULT ''")
            self._ensure_column(c, "agents", "resume_count",
                                "resume_count INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(c, "agents", "working_json",
                                "working_json TEXT NOT NULL DEFAULT '{}'")
            self._ensure_column(c, "run_targets", "coverage_json",
                                "coverage_json TEXT NOT NULL DEFAULT '{}'")
            self._ensure_column(c, "leads", "impact", "impact TEXT NOT NULL DEFAULT ''")
            self._ensure_column(c, "leads", "test_plan", "test_plan TEXT NOT NULL DEFAULT ''")
            self._ensure_column(c, "leads", "priority", "priority TEXT NOT NULL DEFAULT 'medium'")
            self._ensure_column(c, "leads", "owner", "owner TEXT NOT NULL DEFAULT ''")
            self._ensure_column(c, "leads", "attempts_json", "attempts_json TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(c, "leads", "blockers_json", "blockers_json TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(c, "leads", "depends_on_json", "depends_on_json TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(c, "leads", "verification_json",
                                "verification_json TEXT NOT NULL DEFAULT '{}'")
            self._ensure_column(c, "kg_nodes", "graph", "graph TEXT NOT NULL DEFAULT 'attack-surface'")
            self._ensure_column(c, "kg_edges", "graph", "graph TEXT NOT NULL DEFAULT 'attack-surface'")
            c.execute("CREATE INDEX IF NOT EXISTS idx_kg_nodes_target_graph ON kg_nodes(target_id, graph)")
            c.execute("CREATE INDEX IF NOT EXISTS idx_kg_edges_graph ON kg_edges(graph)")

    @staticmethod
    def _ensure_column(c: sqlite3.Connection, table: str, column: str, ddl: str) -> None:
        cols = {str(r[1]) for r in c.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            c.execute(f"ALTER TABLE {table} ADD COLUMN {ddl}")

    def stats(self) -> dict[str, int]:
        with self.session() as c:
            def one(sql: str) -> int:
                return int(c.execute(sql).fetchone()[0])
            return {
                "agents": one("SELECT COUNT(*) FROM agents"),
                "runs": one("SELECT COUNT(*) FROM runs"),
                "findings": one("SELECT COUNT(*) FROM findings"),
                "events": one("SELECT COUNT(*) FROM events"),
                "nodes": one("SELECT COUNT(*) FROM kg_nodes"),
                "edges": one("SELECT COUNT(*) FROM kg_edges"),
                "reports": one("SELECT COUNT(*) FROM reports"),
            }

    def request_total(self) -> int:
        with self.session() as c:
            row = c.execute("SELECT COALESCE(SUM(request_count), 0) AS n FROM runs").fetchone()
        return int(row["n"] or 0)

    # ------------------------------------------------------------------ runs
    def create_run(self, run_id: str, *, goal: str, target_ids: list[str],
                   program_id: str = "", phase: str = "agentic-redteam") -> dict[str, Any]:
        ts = now_iso()
        with self.session() as c:
            c.execute(
                """INSERT INTO runs(id,status,phase,goal,started_at,created_at,targets_json,summary_json,program_id)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (run_id, "queued", str(phase or "agentic-redteam"), goal, ts, ts, _j(target_ids), _j({}),
                 str(program_id or "")[:64]),
            )
            for tid in target_ids:
                c.execute("INSERT OR IGNORE INTO run_targets(run_id,target_id,status) VALUES (?,?,?)", (run_id, tid, "queued"))
        return self.get_run(run_id) or {}

    def mark_run_running(self, run_id: str) -> None:
        with self.session() as c:
            c.execute("UPDATE runs SET status='running', started_at=COALESCE(started_at, ?) WHERE id=?", (now_iso(), run_id))

    def prepare_run_resume(self, run_id: str) -> dict[str, Any] | None:
        """Reopen a terminal run for another attempt on the same run id."""
        with self.session() as c:
            cur = c.execute(
                """UPDATE runs SET status='queued', finished_at=NULL, duration_ms=NULL, error=NULL,
                   stop_requested=0, resume_count=resume_count+1, summary_json='{}'
                   WHERE id=? AND status IN ('failed','stopped','completed')""",
                (run_id,),
            )
            if cur.rowcount == 0:
                return self.get_run(run_id)
        return self.get_run(run_id)

    def request_stop(self, run_id: str) -> bool:
        with self.session() as c:
            cur = c.execute("UPDATE runs SET stop_requested=1 WHERE id=? AND status IN ('queued','running')", (run_id,))
            return cur.rowcount > 0

    def is_stop_requested(self, run_id: str) -> bool:
        with self.session() as c:
            row = c.execute("SELECT stop_requested FROM runs WHERE id=?", (run_id,)).fetchone()
            return bool(row and row["stop_requested"])

    def finish_run(self, run_id: str, status: str, *, error: str | None = None,
                   summary: dict[str, Any] | None = None) -> None:
        row = self.get_run(run_id)
        if row is None:
            return
        finished = now_iso()
        duration = _duration_ms(row.get("startedAt") or row.get("createdAt"), finished)
        with self.session() as c:
            c.execute(
                """UPDATE runs SET status=?, finished_at=?, duration_ms=?, error=?,
                   summary_json=CASE WHEN ? IS NULL THEN summary_json ELSE ? END WHERE id=?""",
                (status, finished, duration, error, None if summary is None else _j(summary),
                 None if summary is None else _j(summary), run_id),
            )

    def mark_interrupted_runs(self) -> int:
        ts = now_iso()
        with self.session() as c:
            cur = c.execute(
                """UPDATE runs SET status='failed', finished_at=COALESCE(finished_at, ?),
                   error=COALESCE(error, 'Interrupted when the harness restarted')
                   WHERE status IN ('queued','running')""",
                (ts,),
            )
            c.execute(
                """UPDATE agents SET status='failed', finished_at=COALESCE(finished_at, ?),
                   error=COALESCE(error, 'Interrupted when the harness restarted')
                   WHERE status IN ('queued','running')""",
                (ts,),
            )
            return cur.rowcount

    def _run_row(self, row: sqlite3.Row, c: sqlite3.Connection | None = None) -> dict[str, Any]:
        d = dict(row)
        targets = _unjson(d.pop("targets_json"), [])
        summary = _unjson(d.pop("summary_json"), {})
        report_available = False
        agent_count = 0
        if c is not None:
            report_available = c.execute("SELECT 1 FROM reports WHERE run_id=?", (d["id"],)).fetchone() is not None
            agent_count = int(c.execute("SELECT COUNT(*) FROM agents WHERE run_id=?", (d["id"],)).fetchone()[0])
        return {
            "id": d["id"],
            "agentCount": agent_count,
            "status": d["status"],
            "phase": d["phase"],
            "goal": d["goal"],
            "startedAt": d["started_at"],
            "finishedAt": d["finished_at"],
            "durationMs": d["duration_ms"],
            "error": d["error"],
            "requests": d["request_count"],
            "findings": d["finding_count"],
            "newFindings": d["new_finding_count"],
            "targetIds": targets,
            "program": d.get("program_id") or "",
            "summary": summary,
            "reportAvailable": report_available,
            "stopRequested": bool(d["stop_requested"]),
            "resumeCount": int(d.get("resume_count") or 0),
            "attempt": int(d.get("resume_count") or 0) + 1,
            "createdAt": d["created_at"],
        }

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            if row is None:
                return None
            run = self._run_row(row, c)
            run["targets"] = [self._run_target_row(r) for r in c.execute(
                "SELECT * FROM run_targets WHERE run_id=? ORDER BY rowid", (run_id,)).fetchall()]
            return run

    # ------------------------------------------------------------------ run targets
    def _run_target_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        return {
            "runId": d["run_id"],
            "targetId": d["target_id"],
            "status": d["status"],
            "startedAt": d["started_at"],
            "finishedAt": d["finished_at"],
            "durationMs": d["duration_ms"],
            "requests": d["request_count"],
            "findings": d["finding_count"],
            "newFindings": d["new_finding_count"],
            "graphNodes": d["graph_nodes"],
            "graphEdges": d["graph_edges"],
            "summary": _unjson(d["summary_json"], {}),
        }

    def start_run_target(self, run_id: str, target_id: str) -> None:
        with self.session() as c:
            c.execute(
                """UPDATE run_targets SET status='running', started_at=?, finished_at=NULL,
                   duration_ms=NULL, summary_json='{}' WHERE run_id=? AND target_id=?""",
                (now_iso(), run_id, target_id),
            )

    def finish_run_target(self, run_id: str, target_id: str, status: str, *, summary: dict[str, Any] | None = None) -> None:
        with self.session() as c:
            row = c.execute("SELECT started_at FROM run_targets WHERE run_id=? AND target_id=?", (run_id, target_id)).fetchone()
            finished = now_iso()
            duration = _duration_ms(row["started_at"] if row else None, finished)
            c.execute(
                """UPDATE run_targets SET status=?, finished_at=?, duration_ms=?, summary_json=?,
                   graph_nodes=?, graph_edges=? WHERE run_id=? AND target_id=?""",
                (status, finished, duration, _j(summary or {}),
                 int((summary or {}).get("graphNodes", 0)), int((summary or {}).get("graphEdges", 0)),
                 run_id, target_id),
            )

    def update_run_target_coverage(self, run_id: str, target_id: str,
                                   state: dict[str, Any] | None) -> None:
        """Persist the live coverage frontier for this target/run across restarts."""
        payload = state if isinstance(state, dict) else {}
        with self.session() as c:
            c.execute(
                "UPDATE run_targets SET coverage_json=? WHERE run_id=? AND target_id=?",
                (_j(payload), run_id, target_id),
            )

    def get_run_target_coverage(self, run_id: str, target_id: str) -> dict[str, Any]:
        with self.session() as c:
            row = c.execute(
                "SELECT coverage_json FROM run_targets WHERE run_id=? AND target_id=?",
                (run_id, target_id),
            ).fetchone()
        if row is None:
            return {}
        state = _unjson(row["coverage_json"], {})
        return state if isinstance(state, dict) else {}

    def bump_request(self, run_id: str, target_id: str) -> None:
        with self.session() as c:
            c.execute("UPDATE runs SET request_count=request_count+1 WHERE id=?", (run_id,))
            c.execute("UPDATE run_targets SET request_count=request_count+1 WHERE run_id=? AND target_id=?", (run_id, target_id))

    def bump_findings(self, run_id: str, target_id: str, *, new_count: int = 0) -> None:
        with self.session() as c:
            c.execute("UPDATE run_targets SET finding_count=finding_count+1, new_finding_count=new_finding_count+? WHERE run_id=? AND target_id=?",
                      (new_count, run_id, target_id))
            c.execute("UPDATE runs SET finding_count=finding_count+1, new_finding_count=new_finding_count+? WHERE id=?",
                      (new_count, run_id))

    def list_runs(self, limit: int = 50, target_id: str | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit or 50), 500))
        with self.session() as c:
            if target_id:
                rows = c.execute(
                    """SELECT r.* FROM runs r JOIN run_targets rt ON rt.run_id=r.id
                       WHERE rt.target_id=? ORDER BY r.created_at DESC, r.rowid DESC LIMIT ?""",
                    (target_id, limit),
                ).fetchall()
            else:
                rows = c.execute("SELECT * FROM runs ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for row in rows:
                run = self._run_row(row, c)
                # outcome counts for quick list rendering
                with_counts = c.execute(
                    """SELECT COUNT(*) AS total,
                       SUM(CASE WHEN f.severity='critical' THEN 1 ELSE 0 END) AS critical,
                       SUM(CASE WHEN f.severity='high' THEN 1 ELSE 0 END) AS high
                       FROM run_findings rf JOIN findings f ON f.id=rf.finding_id
                       WHERE rf.run_id=? AND rf.is_new=1""",
                    (row["id"],),
                ).fetchone()
                run["newCritical"] = int(with_counts["critical"] or 0)
                run["newHigh"] = int(with_counts["high"] or 0)
                run["newCount"] = int(with_counts["total"] or 0)
                run["targetCount"] = len(run["targetIds"])
                out.append(run)
            return out

    def get_active_run(self) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT id FROM runs WHERE status IN ('queued','running') ORDER BY created_at DESC LIMIT 1").fetchone()
        return self.get_run(row["id"]) if row else None

    # ------------------------------------------------------------------ agents
    def _agent_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        return {
            "id": d["id"], "runId": d["run_id"], "targetId": d["target_id"],
            "parentId": d["parent_id"], "name": d["name"], "role": d["role"],
            "objective": d["objective"], "depth": int(d["depth"]), "spawnOrder": int(d["spawn_order"]),
            "attempt": int(d.get("attempt") or 1),
            "purposeKey": d.get("purpose_key") or "",
            "closureVerified": bool(d.get("closure_verified")),
            "closed": bool(d.get("closure_verified")),
            "closedAt": d.get("closed_at"), "closedBy": d.get("closed_by"),
            "closureNote": d.get("closure_note") or "",
            "resumeCount": int(d.get("resume_count") or 0),
            "status": d["status"], "provider": d["provider"], "model": d["model"],
            "startedAt": d["started_at"], "finishedAt": d["finished_at"], "durationMs": d["duration_ms"],
            "steps": int(d["step_count"]), "requests": int(d["request_count"]),
            "findings": int(d["finding_count"]), "children": int(d["child_count"]),
            "tokenUsage": _unjson(d["token_usage_json"], {}),
            "workingState": _unjson(d.get("working_json"), {}),
            "summary": d["summary"],
            "error": d["error"], "createdAt": d["created_at"],
        }

    def create_agent(self, *, run_id: str, target_id: str, parent_id: str | None, name: str,
                     role: str, objective: str, depth: int, spawn_order: int,
                     provider: str = "", model: str = "", attempt: int = 1,
                     purpose_key: str = "") -> dict[str, Any]:
        agent_id = f"agt-{secrets_token_hex()}"
        ts = now_iso()
        with self.session() as c:
            c.execute(
                """INSERT INTO agents(id,run_id,target_id,parent_id,name,role,objective,depth,spawn_order,
                   attempt,purpose_key,status,provider,model,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (agent_id, run_id, target_id, parent_id, name[:120], role[:120], objective[:4000],
                 int(depth), int(spawn_order), int(attempt), str(purpose_key or "")[:160],
                 "queued", provider, model, ts),
            )
            row = c.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()
        return self._agent_row(row)

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM agents WHERE id=?", (agent_id,)).fetchone()
        return self._agent_row(row) if row else None

    def list_agents(self, *, run_id: str | None = None, target_id: str | None = None,
                    attempt: int | None = None) -> list[dict[str, Any]]:
        sql = "SELECT * FROM agents"
        where: list[str] = []
        params: list[Any] = []
        if run_id:
            where.append("run_id=?")
            params.append(run_id)
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        if attempt is not None:
            where.append("attempt=?")
            params.append(int(attempt))
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY attempt, spawn_order, rowid"
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        return [self._agent_row(r) for r in rows]

    def start_agent(self, agent_id: str) -> None:
        with self.session() as c:
            c.execute("UPDATE agents SET status='running', started_at=? WHERE id=?", (now_iso(), agent_id))

    def finish_agent(self, agent_id: str, status: str, *, summary: str = "",
                     error: str | None = None) -> None:
        with self.session() as c:
            row = c.execute("SELECT started_at, created_at FROM agents WHERE id=?", (agent_id,)).fetchone()
            finished = now_iso()
            duration = _duration_ms((row["started_at"] or row["created_at"]) if row else None, finished)
            c.execute(
                "UPDATE agents SET status=?, finished_at=?, duration_ms=?, summary=?, error=? WHERE id=?",
                (status, finished, duration, str(summary or "")[:8000], error, agent_id),
            )

    def finish_orphan_agents(self, run_id: str, target_id: str, status: str, *, error: str | None = None) -> None:
        ts = now_iso()
        with self.session() as c:
            c.execute(
                """UPDATE agents SET status=?, finished_at=COALESCE(finished_at, ?), error=COALESCE(error, ?)
                   WHERE run_id=? AND target_id=? AND status IN ('queued','running')""",
                (status, ts, error, run_id, target_id),
            )

    def close_agent(self, agent_id: str, *, closed_by: str, note: str = "") -> dict[str, Any] | None:
        ts = now_iso()
        with self.session() as c:
            c.execute(
                """UPDATE agents SET closure_verified=1, closed_at=COALESCE(closed_at, ?),
                   closed_by=?, closure_note=? WHERE id=?""",
                (ts, str(closed_by or "")[:80], str(note or "")[:2000], agent_id),
            )
        return self.get_agent(agent_id)

    def reopen_agent(self, agent_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            c.execute(
                """UPDATE agents SET status='queued', started_at=NULL, finished_at=NULL, duration_ms=NULL,
                   error=NULL, closure_verified=0, closed_at=NULL, closed_by=NULL, closure_note='',
                   resume_count=resume_count+1 WHERE id=?""",
                (agent_id,),
            )
        return self.get_agent(agent_id)

    def save_agent_working_state(self, agent_id: str, state: dict[str, Any] | None) -> None:
        """Persist the agent's latest bounded working checkpoint across steps/restarts."""
        clean = state if isinstance(state, dict) else {}
        payload = _j(clean)
        if len(payload) > 24000:
            payload = _j({"truncated": True, "preview": payload[:23000]})
        with self.session() as c:
            c.execute("UPDATE agents SET working_json=? WHERE id=?", (payload, agent_id))

    def bump_agent(self, agent_id: str, *, steps: int = 0, requests: int = 0,
                   findings: int = 0, children: int = 0) -> None:
        with self.session() as c:
            c.execute(
                """UPDATE agents SET step_count=step_count+?, request_count=request_count+?,
                   finding_count=finding_count+?, child_count=child_count+? WHERE id=?""",
                (int(steps), int(requests), int(findings), int(children), agent_id),
            )

    def add_agent_usage(self, agent_id: str, usage: dict[str, Any] | None) -> None:
        if not usage:
            return
        with self.session() as c:
            row = c.execute("SELECT token_usage_json FROM agents WHERE id=?", (agent_id,)).fetchone()
            if row is None:
                return
            current = _unjson(row["token_usage_json"], {})
            for key in ("promptTokens", "completionTokens", "totalTokens"):
                value = usage.get(key)
                if value is not None:
                    current[key] = int(current.get(key) or 0) + int(value)
            c.execute("UPDATE agents SET token_usage_json=? WHERE id=?", (_j(current), agent_id))

    # ------------------------------------------------------------------ actions
    def add_action(self, *, run_id: str, target_id: str, agent_id: str | None = None, tool: str,
                   category: str, label: str, arguments: dict[str, Any] | None = None,
                   result: dict[str, Any] | None = None, output_text: str = "", ok: bool = True,
                   error: str | None = None, duration_ms: int = 0) -> int:
        with self.session() as c:
            row = c.execute("SELECT COALESCE(MAX(idx),0)+1 AS n FROM run_actions WHERE run_id=?", (run_id,)).fetchone()
            idx = int(row["n"])
            cur = c.execute(
                """INSERT INTO run_actions(run_id,target_id,agent_id,idx,tool,category,label,arguments_json,result_json,
                   output_text,ok,error,duration_ms,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (run_id, target_id, agent_id, idx, tool, category, label, _j(arguments or {}), _j(result or {}),
                 str(output_text or ""), 1 if ok else 0, error, int(duration_ms or 0), now_iso()),
            )
            return int(cur.lastrowid)

    @staticmethod
    def _action_row(r: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": r["id"], "runId": r["run_id"], "targetId": r["target_id"], "agentId": r["agent_id"],
            "idx": r["idx"], "tool": r["tool"], "category": r["category"], "label": r["label"],
            "arguments": _unjson(r["arguments_json"], {}), "result": _unjson(r["result_json"], {}),
            "outputText": r["output_text"], "ok": bool(r["ok"]),
            "error": r["error"], "durationMs": r["duration_ms"], "createdAt": r["created_at"],
        }

    def list_actions(self, run_id: str) -> list[dict[str, Any]]:
        with self.session() as c:
            rows = c.execute("SELECT * FROM run_actions WHERE run_id=? ORDER BY idx", (run_id,)).fetchall()
        return [self._action_row(r) for r in rows]

    def get_action(self, action_id: int) -> dict[str, Any] | None:
        with self.session() as c:
            r = c.execute("SELECT * FROM run_actions WHERE id=?", (action_id,)).fetchone()
        if r is None:
            return None
        return self._action_row(r)

    # ------------------------------------------------------------------ leads / observations
    def _lead_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        return {
            "id": d["id"], "runId": d["run_id"], "targetId": d["target_id"],
            "program": d.get("program") or "", "agentId": d.get("agent_id"),
            "agentName": d.get("agent_name") or "", "title": d.get("title") or "",
            "hypothesis": d.get("hypothesis") or "", "status": d.get("status") or "open",
            "confidence": d.get("confidence") or "medium",
            "evidence": d.get("evidence") or "", "nextStep": d.get("next_step") or "",
            "note": d.get("note") or "",
            "finding": _unjson(d.get("finding_json"), {}),
            "evidenceActionIds": _unjson(d.get("evidence_actions_json"), []),
            "impact": d.get("impact") or "",
            "testPlan": d.get("test_plan") or "",
            "priority": d.get("priority") or "medium",
            "owner": d.get("owner") or d.get("agent_name") or "",
            "attempts": _unjson(d.get("attempts_json"), []),
            "blockers": _unjson(d.get("blockers_json"), []),
            "dependsOn": _unjson(d.get("depends_on_json"), []),
            "verification": _unjson(d.get("verification_json"), {}),
            "verifiedBy": d.get("verified_by"), "verifiedAt": d.get("verified_at"),
            "findingId": d.get("finding_id"),
            "createdAt": d.get("created_at"), "updatedAt": d.get("updated_at"),
        }

    def create_lead(self, *, run_id: str, target_id: str, program: str = "",
                    agent_id: str | None, agent_name: str = "", title: str = "",
                    hypothesis: str = "", status: str = "open", confidence: str = "medium",
                    evidence: str = "", next_step: str = "", note: str = "",
                    finding: dict[str, Any] | None = None,
                    evidence_actions: list[Any] | None = None,
                    impact: str = "", test_plan: str = "", priority: str = "medium",
                    owner: str = "", attempts: list[Any] | None = None,
                    blockers: list[Any] | None = None,
                    depends_on: list[Any] | None = None) -> dict[str, Any]:
        lead_id = f"lead-{secrets_token_hex()}"
        ts = now_iso()
        with self.session() as c:
            c.execute(
                """INSERT INTO leads(id,run_id,target_id,program,agent_id,agent_name,title,
                   hypothesis,status,confidence,evidence,next_step,note,finding_json,
                   evidence_actions_json,impact,test_plan,priority,owner,attempts_json,
                   blockers_json,depends_on_json,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (lead_id, run_id, target_id, str(program or "")[:120], agent_id,
                 str(agent_name or "")[:160], str(title or "")[:400],
                 str(hypothesis or "")[:4000], str(status or "open")[:40],
                 str(confidence or "medium")[:40], str(evidence or "")[:8000],
                 str(next_step or "")[:2000], str(note or "")[:2000],
                 _j(finding or {}), _j(evidence_actions or []),
                 str(impact or "")[:2000], str(test_plan or "")[:2000],
                 str(priority or "medium")[:20],
                 str(owner or agent_name or "")[:160],
                 _j(attempts or []), _j(blockers or []), _j(depends_on or []), ts, ts),
            )
            row = c.execute("SELECT * FROM leads WHERE id=?", (lead_id,)).fetchone()
        return self._lead_row(row)

    def update_lead(self, lead_id: str, **fields: Any) -> dict[str, Any] | None:
        allowed = {"title", "hypothesis", "status", "confidence", "evidence", "next_step",
                   "note", "verified_by", "verified_at", "finding_id", "program",
                   "impact", "test_plan", "priority", "owner"}
        sets: list[str] = []
        params: list[Any] = []
        for key, value in fields.items():
            if key not in allowed:
                continue
            sets.append(f"{key}=?")
            if key in ("title", "status", "confidence", "priority"):
                params.append(str(value or "")[:400])
            elif key in ("hypothesis", "next_step", "note", "impact", "test_plan"):
                params.append(str(value or "")[:4000])
            elif key == "evidence":
                params.append(str(value or "")[:8000])
            elif key in ("program", "owner"):
                params.append(str(value or "")[:160])
            else:
                params.append(value)
        if "finding" in fields:
            sets.append("finding_json=?")
            params.append(_j(fields.get("finding") or {}))
        if "evidence_actions" in fields:
            sets.append("evidence_actions_json=?")
            params.append(_j(fields.get("evidence_actions") or []))
        if "attempts" in fields:
            sets.append("attempts_json=?")
            params.append(_j((fields.get("attempts") or [])[:60]))
        if "blockers" in fields:
            sets.append("blockers_json=?")
            params.append(_j((fields.get("blockers") or [])[:30]))
        if "depends_on" in fields:
            sets.append("depends_on_json=?")
            params.append(_j((fields.get("depends_on") or [])[:30]))
        if "verification" in fields:
            sets.append("verification_json=?")
            params.append(_j(fields.get("verification") or {}))
        if not sets:
            return self.get_lead(lead_id)
        sets.append("updated_at=?")
        params.append(now_iso())
        params.append(lead_id)
        with self.session() as c:
            c.execute(f"UPDATE leads SET {', '.join(sets)} WHERE id=?", params)
        return self.get_lead(lead_id)

    def get_lead(self, lead_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM leads WHERE id=?", (lead_id,)).fetchone()
        return self._lead_row(row) if row else None

    def list_leads(self, *, run_id: str | None = None, target_id: str | None = None,
                   program: str | None = None, status: str | None = None,
                   limit: int = 200) -> list[dict[str, Any]]:
        sql = "SELECT * FROM leads"
        where: list[str] = []
        params: list[Any] = []
        if run_id:
            where.append("run_id=?")
            params.append(run_id)
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        if program:
            where.append("program=?")
            params.append(program)
        if status:
            where.append("status=?")
            params.append(status)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY updated_at DESC, rowid DESC LIMIT ?"
        params.append(max(1, min(int(limit or 200), 2000)))
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        return [self._lead_row(r) for r in rows]

    def add_observation(self, *, run_id: str, target_id: str, agent_id: str | None,
                        action_id: int | None, step: int | None, tool: str,
                        input_preview: str = "", ok: bool = True, exit_code: int | None = None,
                        duration_ms: int = 0, output_bytes: int = 0, output_lines: int = 0,
                        output_hash: str = "", summary: str = "",
                        output_preview: str = "") -> int:
        with self.session() as c:
            cur = c.execute(
                """INSERT INTO observations(run_id,target_id,agent_id,action_id,step,tool,
                   input_preview,ok,exit_code,duration_ms,output_bytes,output_lines,output_hash,
                   summary,output_preview,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (run_id, target_id, agent_id, action_id, step, str(tool or "")[:80],
                 str(input_preview or "")[:1000], 1 if ok else 0, exit_code,
                 int(duration_ms or 0), int(output_bytes or 0), int(output_lines or 0),
                 str(output_hash or "")[:64], str(summary or "")[:1200],
                 str(output_preview or "")[:1800], now_iso()),
            )
            return int(cur.lastrowid)

    def _observation_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        return {
            "id": int(d["id"]), "runId": d["run_id"], "targetId": d["target_id"],
            "agentId": d.get("agent_id"), "actionId": d.get("action_id"),
            "step": d.get("step"), "tool": d.get("tool") or "",
            "inputPreview": d.get("input_preview") or "", "ok": bool(d.get("ok")),
            "exitCode": d.get("exit_code"), "durationMs": int(d.get("duration_ms") or 0),
            "outputBytes": int(d.get("output_bytes") or 0),
            "outputLines": int(d.get("output_lines") or 0),
            "outputHash": d.get("output_hash") or "",
            "summary": d.get("summary") or "", "outputPreview": d.get("output_preview") or "",
            "createdAt": d.get("created_at"),
        }

    def list_observations(self, *, run_id: str | None = None, target_id: str | None = None,
                          limit: int = 50) -> list[dict[str, Any]]:
        sql = "SELECT * FROM observations"
        where: list[str] = []
        params: list[Any] = []
        if run_id:
            where.append("run_id=?")
            params.append(run_id)
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(int(limit or 50), 1000)))
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        return [self._observation_row(r) for r in rows]

    # ------------------------------------------------------------------ findings
    def _finding_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        return {
            "id": d["id"], "targetId": d["target_id"], "fingerprint": d["fingerprint"], "title": d["title"],
            "severity": d["severity"], "category": d["category"], "status": d["status"],
            "statusNote": d["status_note"], "confidence": d["confidence"], "description": d["description"],
            "location": d["location"], "evidence": _unjson(d["evidence_json"], {}),
            "remediation": d["remediation"], "references": _unjson(d["references_json"], []),
            "firstSeen": d["first_seen"], "lastSeen": d["last_seen"], "lastRunId": d["last_run_id"],
            "seenCount": d["seen_count"],
        }

    def upsert_finding(self, target_id: str, fingerprint: str, *, title: str, severity: str, category: str,
                       description: str, location: str, evidence: dict[str, Any], remediation: str,
                       references: list[str] | None = None, confidence: str = "high",
                       run_id: str | None = None) -> tuple[dict[str, Any], bool]:
        finding_id = finding_id_for(target_id, fingerprint)
        ts = now_iso()
        with self.session() as c:
            row = c.execute("SELECT id FROM findings WHERE id=?", (finding_id,)).fetchone()
            is_new = row is None
            if is_new:
                c.execute(
                    """INSERT INTO findings(id,target_id,fingerprint,title,severity,category,status,confidence,
                       description,location,evidence_json,remediation,references_json,first_seen,last_seen,last_run_id)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (finding_id, target_id, fingerprint, title, severity, category, "open", confidence,
                     description, location, _j(evidence), remediation, _j(references or []), ts, ts, run_id),
                )
                c.execute(
                    """INSERT INTO finding_history(finding_id,from_status,to_status,note,actor,run_id,created_at)
                       VALUES (?,?,?,?,?,?,?)""",
                    (finding_id, None, "open", "First observed by an LLM agent.", "llm-agent", run_id, ts),
                )
            else:
                c.execute(
                    """UPDATE findings SET title=?, severity=?, category=?, confidence=?, description=?, location=?,
                       evidence_json=?, remediation=?, references_json=?, last_seen=?, last_run_id=?,
                       seen_count=seen_count+1 WHERE id=?""",
                    (title, severity, category, confidence, description, location, _j(evidence),
                     remediation, _j(references or []), ts, run_id, finding_id),
                )
            if run_id:
                c.execute(
                    "INSERT OR REPLACE INTO run_findings(run_id,finding_id,is_new,seen_at) VALUES (?,?,?,?)",
                    (run_id, finding_id, 1 if is_new else 0, ts),
                )
            d = c.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        return self._finding_row(d), is_new

    def list_findings(self, *, target_id: str | None = None, severity: str | None = None,
                      status: str | None = None, q: str | None = None, limit: int = 1000) -> list[dict[str, Any]]:
        sql = "SELECT * FROM findings"
        where: list[str] = []
        params: list[Any] = []
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        if severity:
            where.append("severity=?")
            params.append(severity.lower())
        if status:
            where.append("status=?")
            params.append(status.lower())
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += """ ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
                   WHEN 'low' THEN 3 ELSE 4 END, last_seen DESC, id LIMIT ?"""
        params.append(max(1, min(int(limit or 1000), 5000)))
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        items = [self._finding_row(r) for r in rows]
        if q and q.strip():
            needle = q.strip().lower()
            items = [f for f in items if needle in " ".join([
                f["id"], f["title"], f["description"], f["category"], f["targetId"], f["location"],
                f["severity"], f["status"], _j(f["evidence"]),
            ]).lower()]
        return items

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
            if row is None:
                return None
            finding = self._finding_row(row)
            history = c.execute("SELECT * FROM finding_history WHERE finding_id=? ORDER BY id DESC", (finding_id,)).fetchall()
        finding["statusHistory"] = [{
            "id": h["id"], "fromStatus": h["from_status"], "toStatus": h["to_status"], "note": h["note"],
            "actor": h["actor"], "runId": h["run_id"], "createdAt": h["created_at"],
        } for h in history]
        return finding

    def update_finding_status(self, finding_id: str, status: str, note: str = "", *,
                              actor: str = "operator", run_id: str | None = None) -> dict[str, Any] | None:
        status = str(status or "").strip().lower()
        if status not in FINDING_STATUSES:
            raise ValueError(f"status must be one of: {', '.join(FINDING_STATUSES)}")
        ts = now_iso()
        with self.session() as c:
            row = c.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
            if row is None:
                return None
            old = row["status"]
            note = str(note or "").strip()[:2000]
            c.execute("UPDATE findings SET status=?, status_note=? WHERE id=?", (status, note, finding_id))
            c.execute(
                """INSERT INTO finding_history(finding_id,from_status,to_status,note,actor,run_id,created_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (finding_id, old, status, note, actor, run_id, ts),
            )
        return self.get_finding(finding_id)

    def list_run_findings(self, run_id: str) -> list[dict[str, Any]]:
        with self.session() as c:
            rows = c.execute(
                """SELECT f.*, rf.is_new, rf.seen_at FROM run_findings rf JOIN findings f ON f.id=rf.finding_id
                   WHERE rf.run_id=? ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                   WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.title""",
                (run_id,),
            ).fetchall()
        out = []
        for r in rows:
            item = self._finding_row(r)
            item["isNew"] = bool(r["is_new"])
            item["seenAt"] = r["seen_at"]
            out.append(item)
        return out

    def finding_counts(self, target_id: str | None = None) -> dict[str, Any]:
        sql = "SELECT status, severity, COUNT(*) AS n FROM findings"
        params: list[Any] = []
        if target_id:
            sql += " WHERE target_id=?"
            params.append(target_id)
        sql += " GROUP BY status, severity"
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        by_status: dict[str, int] = {s: 0 for s in FINDING_STATUSES}
        by_severity: dict[str, int] = {s: 0 for s in SEVERITIES}
        total = 0
        for r in rows:
            n = int(r["n"])
            total += n
            by_status[r["status"]] = by_status.get(r["status"], 0) + n
            by_severity[r["severity"]] = by_severity.get(r["severity"], 0) + n
        return {"total": total, "byStatus": by_status, "bySeverity": by_severity}

    # ------------------------------------------------------------------ per-finding reports
    def list_finding_run_ids(self, finding_id: str) -> list[str]:
        """Return every run linked to a finding via direct link, last_run_id or triage history."""
        with self.session() as c:
            out: list[str] = []
            seen: set[str] = set()

            def add(value: Any) -> None:
                rid = str(value or "").strip()
                if rid and rid not in seen:
                    seen.add(rid)
                    out.append(rid)

            row = c.execute("SELECT last_run_id FROM findings WHERE id=?", (finding_id,)).fetchone()
            if row is not None:
                add(row["last_run_id"])
            for r in c.execute(
                "SELECT run_id FROM run_findings WHERE finding_id=? ORDER BY seen_at DESC, run_id DESC",
                (finding_id,),
            ).fetchall():
                add(r["run_id"])
            for r in c.execute(
                """SELECT run_id FROM finding_history WHERE finding_id=? AND run_id IS NOT NULL
                   ORDER BY created_at DESC, id DESC""",
                (finding_id,),
            ).fetchall():
                add(r["run_id"])
            return out

    def save_finding_report(self, finding_id: str, *, target_id: str, title: str,
                            report: dict[str, Any], screenshots: list[dict[str, Any]],
                            screenshot_status: str, llm: dict[str, Any], meta: dict[str, Any],
                            generated_at: str | None = None) -> None:
        meta_doc = {
            "screenshotStatus": str(screenshot_status or "none"),
            "llm": llm if isinstance(llm, dict) else {},
            "meta": meta if isinstance(meta, dict) else {},
        }
        with self.session() as c:
            c.execute(
                """INSERT INTO finding_reports(finding_id,target_id,generated_at,title,report_json,
                   screenshots_json,meta_json) VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(finding_id) DO UPDATE SET target_id=excluded.target_id,
                   generated_at=excluded.generated_at, title=excluded.title,
                   report_json=excluded.report_json, screenshots_json=excluded.screenshots_json,
                   meta_json=excluded.meta_json""",
                (finding_id, target_id, generated_at or now_iso(), title, _j(report),
                 _j(screenshots), _j(meta_doc)),
            )

    def get_finding_report(self, finding_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM finding_reports WHERE finding_id=?", (finding_id,)).fetchone()
        if row is None:
            return None
        meta_doc = _unjson(row["meta_json"], {})
        if not isinstance(meta_doc, dict):
            meta_doc = {}
        report = _unjson(row["report_json"], {})
        screenshots = _unjson(row["screenshots_json"], [])
        llm = meta_doc.get("llm") if isinstance(meta_doc.get("llm"), dict) else {}
        meta = meta_doc.get("meta") if isinstance(meta_doc.get("meta"), dict) else {}
        return {
            "findingId": row["finding_id"],
            "targetId": row["target_id"],
            "generatedAt": row["generated_at"],
            "title": row["title"],
            "report": report if isinstance(report, dict) else {},
            "screenshots": screenshots if isinstance(screenshots, list) else [],
            "screenshotStatus": str(meta_doc.get("screenshotStatus") or "none"),
            "llm": llm,
            "meta": meta,
        }

    # ------------------------------------------------------------------ events
    def add_event(self, *, run_id: str | None, target_id: str | None, stage: str | None, type: str,
                  message: str, payload: dict[str, Any] | None = None) -> int:
        with self.session() as c:
            cur = c.execute(
                "INSERT INTO events(run_id,target_id,stage,type,message,payload_json,created_at) VALUES (?,?,?,?,?,?,?)",
                (run_id, target_id, stage, type, message, _j(payload or {}), now_iso()),
            )
            return int(cur.lastrowid)

    @staticmethod
    def _event_failed(type_: str, payload: dict[str, Any]) -> bool:
        if type_ in {"run.failed", "stage.failed", "agent.failed", "probe.failed", "llm.failed",
                     "report.failed", "finding.report.failed"}:
            return True
        if type_ == "probe.completed" and payload.get("ok") is False:
            return True
        return False

    def list_events(self, *, limit: int = 150, order: str = "desc", run_id: str | None = None,
                    target_id: str | None = None, type_: str | None = None, q: str | None = None,
                    failed_only: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM events"
        where: list[str] = []
        params: list[Any] = []
        if run_id:
            where.append("run_id=?")
            params.append(run_id)
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        if type_:
            where.append("type=?")
            params.append(type_)
        if where:
            sql += " WHERE " + " AND ".join(where)
        direction = "ASC" if str(order).lower() == "asc" else "DESC"
        sql += f" ORDER BY id {direction}"
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        needle = (q or "").strip().lower()
        out: list[dict[str, Any]] = []
        cap = max(1, min(int(limit or 150), 2000))
        for r in rows:
            payload = _unjson(r["payload_json"], {})
            failed = self._event_failed(r["type"], payload)
            if failed_only and not failed:
                continue
            event = {
                "id": r["id"], "runId": r["run_id"], "targetId": r["target_id"], "stage": r["stage"],
                "type": r["type"], "message": r["message"], "payload": payload,
                "createdAt": r["created_at"], "failed": failed,
            }
            if needle and needle not in _j(event).lower():
                continue
            out.append(event)
            if len(out) >= cap:
                break
        return out

    # ------------------------------------------------------------------ knowledge graph
    def delete_target_graph(self, target_id: str) -> None:
        with self.session() as c:
            ids = [r["id"] for r in c.execute("SELECT id FROM kg_nodes WHERE target_id=?", (target_id,)).fetchall()]
            if ids:
                ph = ",".join("?" for _ in ids)
                c.execute(f"DELETE FROM kg_edges WHERE src_id IN ({ph}) OR dst_id IN ({ph})", ids + ids)
            c.execute("DELETE FROM kg_nodes WHERE target_id=?", (target_id,))

    # ------------------------------------------------------------------ target data lifecycle
    @staticmethod
    def _scrub_run_event_target(c: sqlite3.Connection, run_id: str, target_id: str) -> None:
        for row in c.execute(
            "SELECT id, payload_json FROM events WHERE run_id=? AND target_id IS NULL", (run_id,)
        ).fetchall():
            payload = _unjson(row["payload_json"], {})
            if not isinstance(payload, dict):
                continue
            ids = payload.get("targetIds")
            if isinstance(ids, list) and target_id in ids:
                payload["targetIds"] = [x for x in ids if x != target_id]
                c.execute("UPDATE events SET payload_json=? WHERE id=?", (_j(payload), row["id"]))

    @staticmethod
    def _recompute_run_summary(c: sqlite3.Connection, run_id: str) -> None:
        row = c.execute("SELECT targets_json, summary_json FROM runs WHERE id=?", (run_id,)).fetchone()
        if row is None:
            return
        rt_rows = c.execute("SELECT * FROM run_targets WHERE run_id=? ORDER BY rowid", (run_id,)).fetchall()
        remaining = [str(r["target_id"]) for r in rt_rows]
        remaining_set = set(remaining)
        targets_json = _unjson(row["targets_json"], [])
        if not isinstance(targets_json, list):
            targets_json = []
        targets_json = [x for x in targets_json if str(x) in remaining_set] or remaining
        agg = c.execute(
            """SELECT COALESCE(SUM(request_count),0) AS req, COALESCE(SUM(finding_count),0) AS fc,
                      COALESCE(SUM(new_finding_count),0) AS nfc, COALESCE(SUM(graph_nodes),0) AS gn,
                      COALESCE(SUM(graph_edges),0) AS ge
               FROM run_targets WHERE run_id=?""", (run_id,)
        ).fetchone()
        agents = c.execute("SELECT parent_id, depth FROM agents WHERE run_id=?", (run_id,)).fetchall()
        summary = _unjson(row["summary_json"], {})
        if not isinstance(summary, dict):
            summary = {}
        target_summaries = []
        for r in rt_rows:
            s = _unjson(r["summary_json"], {})
            target_summaries.append(s if isinstance(s, dict) else {})
        summary.update({
            "targetCount": len(rt_rows),
            "completedTargets": sum(1 for r in rt_rows if r["status"] == "completed"),
            "failedTargets": sum(1 for r in rt_rows if r["status"] == "failed"),
            "stoppedTargets": sum(1 for r in rt_rows if r["status"] == "stopped"),
            "requests": int(agg["req"] or 0),
            "toolCalls": int(agg["req"] or 0),
            "mcpCalls": sum(int(s.get("mcpCallCount") or 0) for s in target_summaries),
            "sandboxCommands": sum(int(s.get("sandboxCommandCount") or 0) for s in target_summaries),
            "findings": int(agg["fc"] or 0),
            "newFindings": int(agg["nfc"] or 0),
            "agentCount": len(agents),
            "spawnedAgentCount": sum(1 for a in agents if a["parent_id"]),
            "maxAgentDepth": max((int(a["depth"] or 0) for a in agents), default=0),
            "graphNodes": int(agg["gn"] or 0),
            "graphEdges": int(agg["ge"] or 0),
            "reportAvailable": False,
        })
        summary.pop("reportError", None)
        cov_summaries = [s.get("coverage") for s in target_summaries if isinstance(s.get("coverage"), dict)]
        assets_total = sum(int(c.get("assetsTotal") or 0) for c in cov_summaries)
        assets_covered = sum(int(c.get("assetsCovered") or 0) for c in cov_summaries)
        cov_evals = sum(int(c.get("evaluations") or 0) for c in cov_summaries)
        cov_gap_rounds = max((int(c.get("gapRounds") or 0) for c in cov_summaries), default=0)
        cov_targets_complete = sum(1 for c in cov_summaries if c.get("complete"))
        cov_percent = round(100.0 * assets_covered / assets_total, 1) if assets_total else 0.0
        cov_complete = bool(rt_rows) and cov_targets_complete == len(rt_rows)
        summary["coveragePercent"] = cov_percent
        summary["coverageComplete"] = cov_complete
        summary["coverage"] = {
            "percent": cov_percent, "complete": cov_complete,
            "targetsTotal": len(rt_rows), "targetsComplete": cov_targets_complete,
            "assetsTotal": assets_total, "assetsCovered": assets_covered,
            "evaluations": cov_evals, "gapRounds": cov_gap_rounds,
        }
        c.execute(
            """UPDATE runs SET targets_json=?, request_count=?, finding_count=?, new_finding_count=?,
               summary_json=? WHERE id=?""",
            (_j(targets_json), int(agg["req"] or 0), int(agg["fc"] or 0), int(agg["nfc"] or 0),
             _j(summary), run_id),
        )

    def vacuum(self) -> None:
        """Compact the database file and truncate the WAL so deleted rows do not linger on disk."""
        conn = self._connect()
        try:
            conn.isolation_level = None
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.execute("VACUUM")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            conn.close()

    def delete_target_data(self, target_id: str, *, vacuum: bool = True) -> dict[str, int]:
        """Permanently remove every row owned by ``target_id``.

        Single-target runs are deleted in full. For multi-target runs, only the
        deleted target's agents, actions, events, findings, run-target row,
        graph nodes/edges and stored report are removed; the run is kept and its
        aggregate counters/summary are recomputed for the remaining targets.
        """
        tid = str(target_id or "")
        counts = {"runs": 0, "agents": 0, "actions": 0, "findings": 0, "events": 0,
                  "reports": 0, "nodes": 0, "edges": 0, "runTargets": 0, "questions": 0,
                  "tasks": 0, "llmUsage": 0, "findingReports": 0, "leads": 0, "observations": 0}
        if not tid:
            return counts
        with self.session() as c:
            run_ids: set[str] = set()
            for r in c.execute("SELECT run_id FROM run_targets WHERE target_id=?", (tid,)).fetchall():
                run_ids.add(str(r["run_id"]))
            for r in c.execute("SELECT id, targets_json FROM runs").fetchall():
                ids = _unjson(r["targets_json"], [])
                if isinstance(ids, list) and tid in ids:
                    run_ids.add(str(r["id"]))
            for run_id in sorted(run_ids):
                others = [str(r["target_id"]) for r in c.execute(
                    "SELECT target_id FROM run_targets WHERE run_id=? AND target_id<>?", (run_id, tid)
                ).fetchall()]
                if not others:
                    counts["reports"] += c.execute("DELETE FROM reports WHERE run_id=?", (run_id,)).rowcount
                    counts["questions"] += c.execute("DELETE FROM run_questions WHERE run_id=?", (run_id,)).rowcount
                    counts["tasks"] += c.execute("DELETE FROM run_tasks WHERE run_id=?", (run_id,)).rowcount
                    counts["llmUsage"] += c.execute("DELETE FROM llm_usage WHERE run_id=?", (run_id,)).rowcount
                    c.execute("DELETE FROM run_findings WHERE run_id=?", (run_id,))
                    counts["events"] += c.execute("DELETE FROM events WHERE run_id=?", (run_id,)).rowcount
                    counts["actions"] += c.execute("DELETE FROM run_actions WHERE run_id=?", (run_id,)).rowcount
                    counts["leads"] += c.execute("DELETE FROM leads WHERE run_id=?", (run_id,)).rowcount
                    counts["observations"] += c.execute(
                        "DELETE FROM observations WHERE run_id=?", (run_id,)).rowcount
                    counts["agents"] += c.execute("DELETE FROM agents WHERE run_id=?", (run_id,)).rowcount
                    counts["runTargets"] += c.execute("DELETE FROM run_targets WHERE run_id=?", (run_id,)).rowcount
                    counts["runs"] += c.execute("DELETE FROM runs WHERE id=?", (run_id,)).rowcount
                    continue
                counts["agents"] += c.execute(
                    "DELETE FROM agents WHERE run_id=? AND target_id=?", (run_id, tid)).rowcount
                counts["actions"] += c.execute(
                    "DELETE FROM run_actions WHERE run_id=? AND target_id=?", (run_id, tid)).rowcount
                counts["events"] += c.execute(
                    "DELETE FROM events WHERE run_id=? AND target_id=?", (run_id, tid)).rowcount
                counts["leads"] += c.execute(
                    "DELETE FROM leads WHERE run_id=? AND target_id=?", (run_id, tid)).rowcount
                counts["observations"] += c.execute(
                    "DELETE FROM observations WHERE run_id=? AND target_id=?", (run_id, tid)).rowcount
                counts["runTargets"] += c.execute(
                    "DELETE FROM run_targets WHERE run_id=? AND target_id=?", (run_id, tid)).rowcount
                counts["reports"] += c.execute("DELETE FROM reports WHERE run_id=?", (run_id,)).rowcount
                counts["questions"] += c.execute(
                    "DELETE FROM run_questions WHERE run_id=? AND (target_id=? OR target_id IS NULL)",
                    (run_id, tid)).rowcount
                counts["tasks"] += c.execute(
                    "DELETE FROM run_tasks WHERE run_id=? AND (target_id=? OR target_id IS NULL)",
                    (run_id, tid)).rowcount
                counts["llmUsage"] += c.execute(
                    "DELETE FROM llm_usage WHERE run_id=? AND target_id=?", (run_id, tid)).rowcount
                c.execute(
                    """DELETE FROM run_findings WHERE run_id=? AND finding_id IN
                       (SELECT id FROM findings WHERE target_id=?)""", (run_id, tid))
                self._recompute_run_summary(c, run_id)
                self._scrub_run_event_target(c, run_id, tid)

            finding_ids = [str(r["id"]) for r in c.execute(
                "SELECT id FROM findings WHERE target_id=?", (tid,)).fetchall()]
            if finding_ids:
                ph = ",".join("?" for _ in finding_ids)
                c.execute(f"DELETE FROM finding_history WHERE finding_id IN ({ph})", finding_ids)
                c.execute(f"DELETE FROM run_findings WHERE finding_id IN ({ph})", finding_ids)
                counts["findingReports"] += c.execute(
                    f"DELETE FROM finding_reports WHERE finding_id IN ({ph})", finding_ids
                ).rowcount
            counts["findings"] += c.execute("DELETE FROM findings WHERE target_id=?", (tid,)).rowcount

            # Defensive cleanup for any orphaned rows not covered by a run row above.
            counts["agents"] += c.execute("DELETE FROM agents WHERE target_id=?", (tid,)).rowcount
            counts["actions"] += c.execute("DELETE FROM run_actions WHERE target_id=?", (tid,)).rowcount
            counts["events"] += c.execute("DELETE FROM events WHERE target_id=?", (tid,)).rowcount
            counts["leads"] += c.execute("DELETE FROM leads WHERE target_id=?", (tid,)).rowcount
            counts["observations"] += c.execute("DELETE FROM observations WHERE target_id=?", (tid,)).rowcount
            counts["runTargets"] += c.execute("DELETE FROM run_targets WHERE target_id=?", (tid,)).rowcount
            counts["questions"] += c.execute("DELETE FROM run_questions WHERE target_id=?", (tid,)).rowcount
            counts["tasks"] += c.execute("DELETE FROM run_tasks WHERE target_id=?", (tid,)).rowcount
            counts["llmUsage"] += c.execute("DELETE FROM llm_usage WHERE target_id=?", (tid,)).rowcount
            counts["findingReports"] += c.execute(
                "DELETE FROM finding_reports WHERE target_id=?", (tid,)
            ).rowcount

            node_ids = [str(r["id"]) for r in c.execute(
                "SELECT id FROM kg_nodes WHERE target_id=?", (tid,)).fetchall()]
            if node_ids:
                ph = ",".join("?" for _ in node_ids)
                counts["edges"] += c.execute(
                    f"DELETE FROM kg_edges WHERE src_id IN ({ph}) OR dst_id IN ({ph})", node_ids + node_ids
                ).rowcount
            counts["nodes"] += c.execute("DELETE FROM kg_nodes WHERE target_id=?", (tid,)).rowcount
        if vacuum and any(counts.values()):
            self.vacuum()
        return counts

    def purge_orphan_target_data(self, valid_target_ids: set[str] | list[str]) -> dict[str, int]:
        """Delete data for target IDs that are no longer present in the config."""
        valid = {str(x) for x in valid_target_ids if str(x)}
        orphan_ids: set[str] = set()
        with self.session() as c:
            for table in ("run_targets", "agents", "run_actions", "findings", "events", "kg_nodes",
                          "run_questions", "run_tasks", "llm_usage", "finding_reports",
                          "leads", "observations"):
                for r in c.execute(
                    f"SELECT DISTINCT target_id FROM {table} WHERE target_id IS NOT NULL AND target_id <> ''"
                ).fetchall():
                    tid = str(r["target_id"])
                    if tid not in valid:
                        orphan_ids.add(tid)
            for r in c.execute("SELECT targets_json FROM runs").fetchall():
                ids = _unjson(r["targets_json"], [])
                if isinstance(ids, list):
                    for tid in ids:
                        if str(tid) not in valid:
                            orphan_ids.add(str(tid))
        totals = {"runs": 0, "agents": 0, "actions": 0, "findings": 0, "events": 0,
                  "reports": 0, "nodes": 0, "edges": 0, "runTargets": 0, "questions": 0,
                  "tasks": 0, "llmUsage": 0, "findingReports": 0, "leads": 0, "observations": 0,
                  "targets": 0}
        for tid in sorted(orphan_ids):
            result = self.delete_target_data(tid, vacuum=False)
            totals["targets"] += 1
            for key, value in result.items():
                totals[key] = totals.get(key, 0) + int(value)
        if any(v for k, v in totals.items() if k != "targets"):
            self.vacuum()
        return totals

    @staticmethod
    def _graph_name(graph: str | None, default: str = "attack-surface") -> str:
        name = str(graph or default).strip().lower()
        return name or default

    def upsert_node(self, target_id: str, kind: str, key: str, *, name: str | None = None,
                    properties: dict[str, Any] | None = None,
                    graph: str = "attack-surface") -> str:
        graph_name = self._graph_name(graph)
        nid = stable_node_id(target_id, kind, key, graph_name)
        ts = now_iso()
        with self.session() as c:
            row = c.execute("SELECT properties_json, name FROM kg_nodes WHERE id=?", (nid,)).fetchone()
            if row is None:
                c.execute(
                    """INSERT INTO kg_nodes(id,kind,key,name,target_id,graph,properties_json,created_at,updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (nid, kind, str(key)[:500], (name or str(key))[:300], target_id, graph_name,
                     _j(properties or {}), ts, ts),
                )
            else:
                merged = _unjson(row["properties_json"], {})
                if isinstance(properties, dict):
                    merged.update(properties)
                c.execute("UPDATE kg_nodes SET name=?, graph=?, properties_json=?, updated_at=? WHERE id=?",
                          ((name or row["name"])[:300], graph_name, _j(merged), ts, nid))
        return nid

    def update_node_properties(self, target_id: str, kind: str, key: str,
                               properties: dict[str, Any], *,
                               graph: str = "attack-surface") -> bool:
        """Merge ``properties`` into an existing graph node; never creates a node."""
        nid = stable_node_id(target_id, kind, key, self._graph_name(graph))
        with self.session() as c:
            row = c.execute("SELECT properties_json FROM kg_nodes WHERE id=?", (nid,)).fetchone()
            if row is None:
                return False
            merged = _unjson(row["properties_json"], {})
            merged.update(properties)
            c.execute("UPDATE kg_nodes SET properties_json=?, updated_at=? WHERE id=?",
                      (_j(merged), now_iso(), nid))
        return True

    def add_edge(self, src_id: str, dst_id: str, relation: str, properties: dict[str, Any] | None = None,
                 *, graph: str = "attack-surface") -> int:
        graph_name = self._graph_name(graph)
        with self.session() as c:
            c.execute(
                """INSERT OR IGNORE INTO kg_edges(src_id,dst_id,relation,graph,properties_json,created_at)
                   VALUES (?,?,?,?,?,?)""",
                (src_id, dst_id, relation[:80], graph_name, _j(properties or {}), now_iso()),
            )
            row = c.execute("SELECT id FROM kg_edges WHERE src_id=? AND dst_id=? AND relation=?",
                            (src_id, dst_id, relation[:80])).fetchone()
        return int(row["id"])

    def target_graph(self, target_id: str, board: str = "attack-surface") -> dict[str, Any]:
        graph_name = self._graph_name(board)
        with self.session() as c:
            nrows = c.execute(
                "SELECT * FROM kg_nodes WHERE target_id=? AND graph=? ORDER BY kind, name",
                (target_id, graph_name),
            ).fetchall()
            erows = c.execute(
                """SELECT e.id, e.src_id, e.dst_id, e.relation, e.properties_json, e.created_at
                   FROM kg_edges e JOIN kg_nodes sn ON sn.id=e.src_id JOIN kg_nodes dn ON dn.id=e.dst_id
                   WHERE sn.target_id=? AND dn.target_id=? AND e.graph=? AND sn.graph=? AND dn.graph=?
                   ORDER BY e.id""",
                (target_id, target_id, graph_name, graph_name, graph_name),
            ).fetchall()
        nodes = [{
            "id": r["id"], "kind": r["kind"], "key": r["key"], "name": r["name"], "targetId": r["target_id"],
            "graph": r["graph"],
            "properties": _unjson(r["properties_json"], {}), "createdAt": r["created_at"], "updatedAt": r["updated_at"],
        } for r in nrows]
        edges = [{
            "id": r["id"], "source": r["src_id"], "target": r["dst_id"], "relation": r["relation"],
            "properties": _unjson(r["properties_json"], {}), "createdAt": r["created_at"],
        } for r in erows]
        # only include edges whose both endpoints exist
        ids = {n["id"] for n in nodes}
        edges = [e for e in edges if e["source"] in ids and e["target"] in ids]
        by_kind: dict[str, int] = {}
        for n in nodes:
            by_kind[n["kind"]] = by_kind.get(n["kind"], 0) + 1
        return {"nodes": nodes, "edges": edges, "byKind": by_kind, "nodeCount": len(nodes), "edgeCount": len(edges)}

    def list_target_graphs(self, target_id: str) -> list[dict[str, Any]]:
        """Stored graph boards for one target with node/edge counts."""
        with self.session() as c:
            rows = c.execute(
                "SELECT graph, COUNT(*) AS n FROM kg_nodes WHERE target_id=? GROUP BY graph ORDER BY graph",
                (target_id,),
            ).fetchall()
            out = []
            for r in rows:
                g = str(r["graph"])
                edges = c.execute(
                    """SELECT COUNT(*) FROM kg_edges e JOIN kg_nodes sn ON sn.id=e.src_id
                       JOIN kg_nodes dn ON dn.id=e.dst_id
                       WHERE sn.target_id=? AND dn.target_id=? AND e.graph=? AND sn.graph=? AND dn.graph=?""",
                    (target_id, target_id, g, g, g),
                ).fetchone()[0]
                out.append({"graph": g, "nodes": int(r["n"]), "edges": int(edges)})
        return out

    def graph_stats(self, target_id: str | None = None, graph: str | None = None) -> dict[str, int]:
        graph_name = self._graph_name(graph) if graph else None
        with self.session() as c:
            if target_id and graph_name:
                nodes = c.execute("SELECT COUNT(*) FROM kg_nodes WHERE target_id=? AND graph=?",
                                  (target_id, graph_name)).fetchone()[0]
                edges = c.execute(
                    """SELECT COUNT(*) FROM kg_edges e JOIN kg_nodes sn ON sn.id=e.src_id
                       JOIN kg_nodes dn ON dn.id=e.dst_id
                       WHERE sn.target_id=? AND dn.target_id=? AND e.graph=? AND sn.graph=? AND dn.graph=?""",
                    (target_id, target_id, graph_name, graph_name, graph_name),
                ).fetchone()[0]
            elif target_id:
                nodes = c.execute("SELECT COUNT(*) FROM kg_nodes WHERE target_id=?", (target_id,)).fetchone()[0]
                edges = c.execute(
                    """SELECT COUNT(*) FROM kg_edges e JOIN kg_nodes sn ON sn.id=e.src_id
                       JOIN kg_nodes dn ON dn.id=e.dst_id WHERE sn.target_id=? AND dn.target_id=?""",
                    (target_id, target_id),
                ).fetchone()[0]
            elif graph_name:
                nodes = c.execute("SELECT COUNT(*) FROM kg_nodes WHERE graph=?", (graph_name,)).fetchone()[0]
                edges = c.execute(
                    """SELECT COUNT(*) FROM kg_edges e JOIN kg_nodes sn ON sn.id=e.src_id
                       JOIN kg_nodes dn ON dn.id=e.dst_id
                       WHERE e.graph=? AND sn.graph=? AND dn.graph=?""",
                    (graph_name, graph_name, graph_name),
                ).fetchone()[0]
            else:
                nodes = c.execute("SELECT COUNT(*) FROM kg_nodes").fetchone()[0]
                edges = c.execute("SELECT COUNT(*) FROM kg_edges e JOIN kg_nodes sn ON sn.id=e.src_id JOIN kg_nodes dn ON dn.id=e.dst_id").fetchone()[0]
        return {"nodes": int(nodes), "edges": int(edges)}

    # ------------------------------------------------------------------ reports
    def save_report(self, run_id: str, *, title: str, markdown: str, sections: list[dict[str, str]],
                    source: str = "llm-engine", meta: dict[str, Any] | None = None) -> None:
        with self.session() as c:
            c.execute(
                """INSERT INTO reports(run_id,title,generated_at,source,markdown,sections_json,meta_json)
                   VALUES (?,?,?,?,?,?,?)
                   ON CONFLICT(run_id) DO UPDATE SET title=excluded.title, generated_at=excluded.generated_at,
                   source=excluded.source, markdown=excluded.markdown, sections_json=excluded.sections_json,
                   meta_json=excluded.meta_json""",
                (run_id, title, now_iso(), source, markdown, _j(sections), _j(meta or {})),
            )

    def get_report(self, run_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            r = c.execute("SELECT * FROM reports WHERE run_id=?", (run_id,)).fetchone()
        if r is None:
            return None
        return {
            "runId": r["run_id"], "title": r["title"], "generatedAt": r["generated_at"], "source": r["source"],
            "markdown": r["markdown"], "sections": _unjson(r["sections_json"], []), "meta": _unjson(r["meta_json"], {}),
        }

    # ------------------------------------------------------------------ run questions
    @staticmethod
    def _question_row(r: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(r["id"]), "runId": r["run_id"], "targetId": r["target_id"],
            "agentId": r["agent_id"], "question": r["question"], "answer": r["answer"],
            "citations": _unjson(r["citations_json"], []),
            "suggestedFollowUps": _unjson(r["suggested_json"], []),
            "provider": r["provider"], "model": r["model"],
            "durationMs": int(r["duration_ms"] or 0), "ok": bool(r["ok"]),
            "error": r["error"], "createdAt": r["created_at"],
        }

    def add_run_question(self, run_id: str, *, target_id: str | None, agent_id: str | None,
                         question: str, answer: str, citations: list[str] | None = None,
                         suggested_follow_ups: list[str] | None = None,
                         provider: str = "", model: str = "", duration_ms: int = 0,
                         ok: bool = True, error: str | None = None) -> dict[str, Any]:
        ts = now_iso()
        with self.session() as c:
            cur = c.execute(
                """INSERT INTO run_questions(run_id,target_id,agent_id,question,answer,
                   citations_json,suggested_json,provider,model,duration_ms,ok,error,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (run_id, target_id, agent_id, str(question)[:4000], str(answer)[:20000],
                 _j(citations or []), _j(suggested_follow_ups or []), provider, model,
                 int(duration_ms or 0), 1 if ok else 0, error, ts),
            )
            row = c.execute("SELECT * FROM run_questions WHERE id=?", (cur.lastrowid,)).fetchone()
        return self._question_row(row)

    def list_run_questions(self, run_id: str, limit: int = 100) -> list[dict[str, Any]]:
        cap = max(1, min(int(limit or 100), 500))
        with self.session() as c:
            rows = c.execute(
                """SELECT * FROM (SELECT * FROM run_questions WHERE run_id=? ORDER BY id DESC LIMIT ?)
                   ORDER BY id ASC""",
                (run_id, cap),
            ).fetchall()
        return [self._question_row(r) for r in rows]

    # ------------------------------------------------------------------ operator tasks
    @staticmethod
    def _task_row(r: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(r["id"]), "runId": r["run_id"], "targetId": r["target_id"],
            "agentId": r["agent_id"], "agentName": r["agent_name"], "task": r["task"],
            "status": r["status"], "result": r["result"], "error": r["error"],
            "createdAt": r["created_at"], "deliveredAt": r["delivered_at"],
            "completedAt": r["completed_at"],
        }

    def add_run_task(self, run_id: str, *, target_id: str | None, agent_id: str | None,
                     agent_name: str = "", task: str, status: str = "queued",
                     result: str = "", error: str | None = None) -> dict[str, Any]:
        ts = now_iso()
        with self.session() as c:
            cur = c.execute(
                """INSERT INTO run_tasks(run_id,target_id,agent_id,agent_name,task,status,result,error,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (run_id, target_id, agent_id, str(agent_name or "")[:120], str(task)[:4000],
                 status, str(result or "")[:2000], error, ts),
            )
            row = c.execute("SELECT * FROM run_tasks WHERE id=?", (cur.lastrowid,)).fetchone()
        return self._task_row(row)

    def get_run_task(self, task_id: int) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM run_tasks WHERE id=?", (int(task_id),)).fetchone()
        return self._task_row(row) if row else None

    def list_run_tasks(self, run_id: str, limit: int = 100, *,
                       target_id: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
        cap = max(1, min(int(limit or 100), 500))
        where = ["run_id=?"]
        params: list[Any] = [run_id]
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        if status:
            where.append("status=?")
            params.append(status)
        params.append(cap)
        with self.session() as c:
            rows = c.execute(
                f"""SELECT * FROM (SELECT * FROM run_tasks WHERE {' AND '.join(where)}
                    ORDER BY id DESC LIMIT ?) ORDER BY id ASC""",
                params,
            ).fetchall()
        return [self._task_row(r) for r in rows]

    def update_run_task(self, task_id: int, *, status: str | None = None,
                        target_id: str | None = None, agent_id: str | None = None,
                        agent_name: str | None = None, result: str | None = None,
                        error: str | None = None) -> dict[str, Any] | None:
        sets: list[str] = []
        params: list[Any] = []
        if status is not None:
            sets.append("status=?")
            params.append(str(status))
            if status == "delivered":
                sets.extend(["delivered_at=COALESCE(delivered_at, ?)", "error=NULL"])
                params.append(now_iso())
            elif status in ("completed", "failed", "cancelled"):
                sets.append("completed_at=COALESCE(completed_at, ?)")
                params.append(now_iso())
        if target_id is not None:
            sets.append("target_id=?")
            params.append(target_id)
        if agent_id is not None:
            sets.append("agent_id=?")
            params.append(agent_id)
        if agent_name is not None:
            sets.append("agent_name=?")
            params.append(str(agent_name)[:120])
        if result is not None:
            sets.append("result=?")
            params.append(str(result)[:2000])
        if error is not None:
            sets.append("error=?")
            params.append(str(error)[:1000])
        if not sets:
            return self.get_run_task(task_id)
        params.append(int(task_id))
        with self.session() as c:
            c.execute(f"UPDATE run_tasks SET {', '.join(sets)} WHERE id=?", params)
            row = c.execute("SELECT * FROM run_tasks WHERE id=?", (int(task_id),)).fetchone()
        return self._task_row(row) if row else None

    # ------------------------------------------------------------------ LLM usage & cost
    _USAGE_SELECT = """
      COUNT(*) AS calls,
      COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
      COALESCE(SUM(completion_tokens), 0) AS completion_tokens,
      COALESCE(SUM(total_tokens), 0) AS total_tokens,
      COALESCE(SUM(reasoning_tokens), 0) AS reasoning_tokens,
      COALESCE(SUM(cached_tokens), 0) AS cached_tokens,
      COALESCE(SUM(CASE WHEN cost_source IN ('vendor_api','estimated','local') AND cost_usd IS NOT NULL THEN cost_usd ELSE 0 END), 0) AS cost_total,
      COALESCE(SUM(CASE WHEN cost_source='vendor_api' AND cost_usd IS NOT NULL THEN cost_usd ELSE 0 END), 0) AS vendor_cost,
      COALESCE(SUM(CASE WHEN cost_source='estimated' AND cost_usd IS NOT NULL THEN cost_usd ELSE 0 END), 0) AS estimated_cost,
      COALESCE(SUM(CASE WHEN cost_source='vendor_api' AND cost_usd IS NOT NULL THEN 1 ELSE 0 END), 0) AS vendor_calls,
      COALESCE(SUM(CASE WHEN cost_source='estimated' AND cost_usd IS NOT NULL THEN 1 ELSE 0 END), 0) AS estimated_calls,
      COALESCE(SUM(CASE WHEN cost_source='local' AND cost_usd IS NOT NULL THEN 1 ELSE 0 END), 0) AS local_calls,
      COALESCE(SUM(CASE WHEN cost_source IN ('vendor_api','estimated','local') AND cost_usd IS NOT NULL THEN 1 ELSE 0 END), 0) AS costed_calls,
      COALESCE(SUM(allowance_usd), 0) AS allowance_total,
      COALESCE(SUM(list_cost_usd), 0) AS list_cost_total
    """

    def add_llm_usage(self, *, run_id: str | None = None, target_id: str | None = None,
                      agent_id: str | None = None, kind: str = "llm",
                      usage: dict[str, Any] | None = None) -> int:
        u = usage or {}
        raw = {
            "usage": u.get("raw_usage") if isinstance(u.get("raw_usage"), dict) else {},
            "pricing": u.get("pricing") if isinstance(u.get("pricing"), dict) else {},
        }
        with self.session() as c:
            cur = c.execute(
                """INSERT INTO llm_usage(run_id,target_id,agent_id,kind,provider,model,
                   prompt_tokens,completion_tokens,total_tokens,reasoning_tokens,cached_tokens,
                   cost_usd,cost_source,list_cost_usd,allowance_usd,billing_source,currency,
                   pricing_json,raw_json,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (run_id, target_id, agent_id, kind,
                 str(u.get("provider") or ""), str(u.get("model") or ""),
                 _int_or_none(u.get("prompt_tokens")),
                 _int_or_none(u.get("completion_tokens")),
                 _int_or_none(u.get("total_tokens")),
                 _int_or_none(u.get("reasoning_tokens")),
                 _int_or_none(u.get("cached_tokens")),
                 _float_or_none(u.get("cost_usd")),
                 str(u.get("cost_source") or "none"),
                 _float_or_none(u.get("list_cost_usd")),
                 _float_or_none(u.get("allowance_usd")),
                 u.get("billing_source"),
                 str(u.get("currency") or "USD"),
                 _j(u.get("pricing") if isinstance(u.get("pricing"), dict) else {}),
                 _j(raw),
                 now_iso()),
            )
            return int(cur.lastrowid)

    @staticmethod
    def _usage_totals_from_row(row: sqlite3.Row) -> dict[str, Any]:
        calls = int(row["calls"] or 0)
        vendor_calls = int(row["vendor_calls"] or 0)
        estimated_calls = int(row["estimated_calls"] or 0)
        local_calls = int(row["local_calls"] or 0)
        costed_calls = int(row["costed_calls"] or 0)
        if calls == 0:
            source = "none"
        elif costed_calls == 0:
            source = "tokens_only"
        elif vendor_calls == costed_calls and vendor_calls > 0:
            source = "vendor_api"
        elif estimated_calls == costed_calls and estimated_calls > 0:
            source = "estimated"
        elif local_calls == costed_calls and local_calls > 0:
            source = "local"
        elif vendor_calls > 0 and estimated_calls == 0 and local_calls == 0:
            source = "vendor_api"
        elif vendor_calls == 0 and estimated_calls > 0 and local_calls == 0:
            source = "estimated"
        else:
            source = "mixed"
        return {
            "calls": calls,
            "promptTokens": int(row["prompt_tokens"] or 0),
            "completionTokens": int(row["completion_tokens"] or 0),
            "totalTokens": int(row["total_tokens"] or 0),
            "reasoningTokens": int(row["reasoning_tokens"] or 0),
            "cachedTokens": int(row["cached_tokens"] or 0),
            "costUsd": (round(float(row["cost_total"] or 0.0), 10) if costed_calls > 0 else None),
            "vendorCostUsd": round(float(row["vendor_cost"] or 0.0), 10),
            "estimatedCostUsd": round(float(row["estimated_cost"] or 0.0), 10),
            "allowanceUsd": round(float(row["allowance_total"] or 0.0), 10),
            "listCostUsd": round(float(row["list_cost_total"] or 0.0), 10),
            "costSource": source,
            "costedCalls": costed_calls,
        }

    def llm_usage_summary(self, *, run_id: str | None = None,
                          target_id: str | None = None) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if run_id:
            clauses.append("run_id=?")
            params.append(run_id)
        if target_id:
            clauses.append("target_id=?")
            params.append(target_id)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        with self.session() as c:
            total_row = c.execute(
                f"SELECT {self._USAGE_SELECT} FROM llm_usage{where}", params
            ).fetchone()
            model_rows = c.execute(
                f"""SELECT provider, model, {self._USAGE_SELECT}
                    FROM llm_usage{where}
                    GROUP BY provider, model
                    ORDER BY cost_total DESC, total_tokens DESC""",
                params,
            ).fetchall()
        by_model = []
        for row in model_rows:
            item = {"provider": row["provider"], "model": row["model"]}
            item.update(self._usage_totals_from_row(row))
            by_model.append(item)
        return {"totals": self._usage_totals_from_row(total_row), "byModel": by_model}

    def llm_usage_by_agent(self, run_id: str) -> dict[str, dict[str, Any]]:
        with self.session() as c:
            rows = c.execute(
                f"""SELECT agent_id, {self._USAGE_SELECT}
                    FROM llm_usage
                    WHERE run_id=? AND agent_id IS NOT NULL AND agent_id<>''
                    GROUP BY agent_id""",
                (run_id,),
            ).fetchall()
        return {str(r["agent_id"]): self._usage_totals_from_row(r) for r in rows}

    # ------------------------------------------------------------------ cognitive core
    @staticmethod
    def _cog_obs_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"], "runId": row["run_id"], "targetId": row["target_id"],
            "agentId": row["agent_id"], "agentName": row["agent_name"],
            "surface": row["surface"], "summary": row["summary"], "detail": row["detail"],
            "baseline": row["baseline"], "observed": row["observed"],
            "deltaType": row["delta_type"], "surprise": row["surprise"],
            "evidenceActionIds": _unjson(row["evidence_actions_json"], []),
            "createdAt": row["created_at"],
        }

    @staticmethod
    def _cog_hyp_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"], "runId": row["run_id"], "targetId": row["target_id"],
            "observationId": row["observation_id"], "agentId": row["agent_id"],
            "agentName": row["agent_name"], "title": row["title"],
            "explanation": row["explanation"], "impact": row["impact"],
            "uncertainty": row["uncertainty"], "testPlan": row["test_plan"],
            "killCriteria": row["kill_criteria"], "status": row["status"],
            "confidence": row["confidence"], "evidence": row["evidence"],
            "createdAt": row["created_at"], "updatedAt": row["updated_at"],
        }

    @staticmethod
    def _cog_exp_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"], "runId": row["run_id"], "targetId": row["target_id"],
            "hypothesisId": row["hypothesis_id"], "agentId": row["agent_id"],
            "agentName": row["agent_name"], "title": row["title"], "test": row["test"],
            "expectedIfTrue": row["expected_if_true"], "expectedIfFalse": row["expected_if_false"],
            "technique": row["technique"], "endpoint": row["endpoint"],
            "parameters": _unjson(row["parameters_json"], []), "status": row["status"],
            "result": row["result"], "observed": row["observed"], "verdict": row["verdict"],
            "evidenceActionIds": _unjson(row["evidence_actions_json"], []),
            "createdAt": row["created_at"], "updatedAt": row["updated_at"],
        }

    @staticmethod
    def _cog_plan_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]), "runId": row["run_id"], "targetId": row["target_id"],
            "agentId": row["agent_id"], "agentName": row["agent_name"], "step": row["step"],
            "summary": row["summary"], "nextTests": _unjson(row["next_tests_json"], []),
            "decisions": _unjson(row["decisions_json"], []), "createdAt": row["created_at"],
        }

    def create_cognitive_observation(self, *, run_id: str, target_id: str, agent_id: str | None,
                                     agent_name: str = "", surface: str = "", summary: str,
                                     detail: str = "", baseline: str = "", observed: str = "",
                                     delta_type: str = "", surprise: str = "medium",
                                     evidence_action_ids: list[int] | None = None) -> dict[str, Any]:
        obs_id = f"obs-{secrets_token_hex()[:12]}"
        ts = now_iso()
        with self.session() as c:
            c.execute(
                """INSERT INTO cognitive_observations(id,run_id,target_id,agent_id,agent_name,surface,
                   summary,detail,baseline,observed,delta_type,surprise,evidence_actions_json,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (obs_id, run_id, target_id, agent_id, str(agent_name or "")[:120],
                 str(surface or "")[:400], str(summary or "")[:800], str(detail or "")[:6000],
                 str(baseline or "")[:1500], str(observed or "")[:2500], str(delta_type or "")[:120],
                 str(surprise or "medium")[:20], _j(evidence_action_ids or []), ts),
            )
            row = c.execute("SELECT * FROM cognitive_observations WHERE id=?", (obs_id,)).fetchone()
        return self._cog_obs_row(row)

    def get_cognitive_observation(self, obs_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM cognitive_observations WHERE id=?", (obs_id,)).fetchone()
        return self._cog_obs_row(row) if row else None

    def list_cognitive_observations(self, *, run_id: str | None = None, target_id: str | None = None,
                                    limit: int = 100, newest_first: bool = False) -> list[dict[str, Any]]:
        cap = max(1, min(int(limit or 100), 1000))
        where: list[str] = []
        params: list[Any] = []
        if run_id:
            where.append("run_id=?")
            params.append(run_id)
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        sql = "SELECT * FROM cognitive_observations"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY created_at DESC, rowid DESC LIMIT ?" if newest_first else " ORDER BY created_at ASC, rowid ASC LIMIT ?"
        params.append(cap)
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        return [self._cog_obs_row(r) for r in rows]

    def create_cognitive_hypothesis(self, *, run_id: str, target_id: str, agent_id: str | None,
                                    agent_name: str = "", observation_id: str = "", title: str,
                                    explanation: str = "", impact: str = "", uncertainty: str = "medium",
                                    test_plan: str = "", kill_criteria: str = "", status: str = "open",
                                    confidence: str = "low", evidence: str = "") -> dict[str, Any]:
        hyp_id = f"hyp-{secrets_token_hex()[:12]}"
        ts = now_iso()
        with self.session() as c:
            c.execute(
                """INSERT INTO cognitive_hypotheses(id,run_id,target_id,observation_id,agent_id,agent_name,
                   title,explanation,impact,uncertainty,test_plan,kill_criteria,status,confidence,evidence,
                   created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (hyp_id, run_id, target_id, str(observation_id or "")[:80], agent_id,
                 str(agent_name or "")[:120], str(title or "")[:400], str(explanation or "")[:5000],
                 str(impact or "")[:1500], str(uncertainty or "medium")[:20], str(test_plan or "")[:3000],
                 str(kill_criteria or "")[:1500], str(status or "open")[:30],
                 str(confidence or "low")[:20], str(evidence or "")[:5000], ts, ts),
            )
            row = c.execute("SELECT * FROM cognitive_hypotheses WHERE id=?", (hyp_id,)).fetchone()
        return self._cog_hyp_row(row)

    def get_cognitive_hypothesis(self, hyp_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM cognitive_hypotheses WHERE id=?", (hyp_id,)).fetchone()
        return self._cog_hyp_row(row) if row else None

    def update_cognitive_hypothesis(self, hyp_id: str, **fields: Any) -> dict[str, Any] | None:
        allowed = {"observation_id": "observationId", "title": "title", "explanation": "explanation",
                   "impact": "impact", "uncertainty": "uncertainty", "test_plan": "testPlan",
                   "kill_criteria": "killCriteria", "status": "status", "confidence": "confidence",
                   "evidence": "evidence"}
        sets: list[str] = []
        params: list[Any] = []
        for src, key in allowed.items():
            camel = key if key in ("observationId", "testPlan", "killCriteria") else None
            val = None
            if camel and camel in fields:
                val = fields.get(camel)
            elif key in fields:
                val = fields.get(key)
            elif src in fields:
                val = fields.get(src)
            if val is None:
                continue
            sets.append(f"{src}=?")
            if src == "observation_id":
                params.append(str(val)[:80])
            elif src in ("uncertainty", "status", "confidence"):
                params.append(str(val)[:30])
            elif src in ("title", "impact", "kill_criteria"):
                params.append(str(val)[:1500] if src != "title" else str(val)[:400])
            elif src == "explanation":
                params.append(str(val)[:5000])
            else:
                params.append(str(val)[:5000])
        if not sets:
            return self.get_cognitive_hypothesis(hyp_id)
        sets.append("updated_at=?")
        params.append(now_iso())
        params.append(hyp_id)
        with self.session() as c:
            c.execute(f"UPDATE cognitive_hypotheses SET {', '.join(sets)} WHERE id=?", params)
            row = c.execute("SELECT * FROM cognitive_hypotheses WHERE id=?", (hyp_id,)).fetchone()
        return self._cog_hyp_row(row) if row else None

    def list_cognitive_hypotheses(self, *, run_id: str | None = None, target_id: str | None = None,
                                  status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        cap = max(1, min(int(limit or 200), 1000))
        where: list[str] = []
        params: list[Any] = []
        if run_id:
            where.append("run_id=?")
            params.append(run_id)
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        if status:
            where.append("status=?")
            params.append(status)
        sql = "SELECT * FROM cognitive_hypotheses"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY updated_at DESC, rowid DESC LIMIT ?"
        params.append(cap)
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        return [self._cog_hyp_row(r) for r in rows]

    def create_cognitive_experiment(self, *, run_id: str, target_id: str, agent_id: str | None,
                                    agent_name: str = "", hypothesis_id: str = "", title: str = "",
                                    test: str = "", expected_if_true: str = "", expected_if_false: str = "",
                                    technique: str = "", endpoint: str = "", parameters: list[Any] | None = None,
                                    status: str = "planned", result: str = "", observed: str = "",
                                    verdict: str = "", evidence_action_ids: list[int] | None = None) -> dict[str, Any]:
        exp_id = f"exp-{secrets_token_hex()[:12]}"
        ts = now_iso()
        with self.session() as c:
            c.execute(
                """INSERT INTO cognitive_experiments(id,run_id,target_id,hypothesis_id,agent_id,agent_name,
                   title,test,expected_if_true,expected_if_false,technique,endpoint,parameters_json,status,
                   result,observed,verdict,evidence_actions_json,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (exp_id, run_id, target_id, str(hypothesis_id or "")[:80], agent_id,
                 str(agent_name or "")[:120], str(title or "")[:400], str(test or "")[:4000],
                 str(expected_if_true or "")[:1500], str(expected_if_false or "")[:1500],
                 str(technique or "")[:200], str(endpoint or "")[:400], _j(parameters or []),
                 str(status or "planned")[:30], str(result or "")[:4000], str(observed or "")[:2500],
                 str(verdict or "")[:30], _j(evidence_action_ids or []), ts, ts),
            )
            row = c.execute("SELECT * FROM cognitive_experiments WHERE id=?", (exp_id,)).fetchone()
        return self._cog_exp_row(row)

    def get_cognitive_experiment(self, exp_id: str) -> dict[str, Any] | None:
        with self.session() as c:
            row = c.execute("SELECT * FROM cognitive_experiments WHERE id=?", (exp_id,)).fetchone()
        return self._cog_exp_row(row) if row else None

    def update_cognitive_experiment(self, exp_id: str, **fields: Any) -> dict[str, Any] | None:
        column_map = {
            "hypothesis_id": "hypothesisId", "title": "title", "test": "test",
            "expected_if_true": "expectedIfTrue", "expected_if_false": "expectedIfFalse",
            "technique": "technique", "endpoint": "endpoint", "parameters": "parameters",
            "status": "status", "result": "result", "observed": "observed", "verdict": "verdict",
            "evidence_action_ids": "evidenceActionIds",
        }
        sets: list[str] = []
        params: list[Any] = []
        for col, camel in column_map.items():
            if camel in fields:
                val = fields.get(camel)
            elif col in fields:
                val = fields.get(col)
            else:
                continue
            if val is None:
                continue
            if col == "parameters":
                sets.append("parameters_json=?")
                params.append(_j(val if isinstance(val, list) else [val]))
            elif col == "evidence_action_ids":
                sets.append("evidence_actions_json=?")
                params.append(_j(val if isinstance(val, list) else []))
            elif col in ("hypothesis_id", "technique", "endpoint", "status", "verdict"):
                limit = 80 if col in ("hypothesis_id", "status", "verdict") else 400
                sets.append(f"{col}=?")
                params.append(str(val)[:limit])
            elif col in ("expected_if_true", "expected_if_false"):
                sets.append(f"{col}=?")
                params.append(str(val)[:1500])
            else:
                sets.append(f"{col}=?")
                params.append(str(val)[:4000] if col in ("title", "test", "result") else str(val)[:2500])
        if not sets:
            return self.get_cognitive_experiment(exp_id)
        sets.append("updated_at=?")
        params.append(now_iso())
        params.append(exp_id)
        with self.session() as c:
            c.execute(f"UPDATE cognitive_experiments SET {', '.join(sets)} WHERE id=?", params)
            row = c.execute("SELECT * FROM cognitive_experiments WHERE id=?", (exp_id,)).fetchone()
        return self._cog_exp_row(row) if row else None

    def list_cognitive_experiments(self, *, run_id: str | None = None, target_id: str | None = None,
                                   hypothesis_id: str | None = None, status: str | None = None,
                                   limit: int = 200) -> list[dict[str, Any]]:
        cap = max(1, min(int(limit or 200), 1000))
        where: list[str] = []
        params: list[Any] = []
        if run_id:
            where.append("run_id=?")
            params.append(run_id)
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        if hypothesis_id:
            where.append("hypothesis_id=?")
            params.append(hypothesis_id)
        if status:
            where.append("status=?")
            params.append(status)
        sql = "SELECT * FROM cognitive_experiments"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
        params.append(cap)
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        return [self._cog_exp_row(r) for r in rows]

    def save_cognitive_plan_review(self, *, run_id: str, target_id: str, agent_id: str | None,
                                   agent_name: str = "", step: int | None = None, summary: str = "",
                                   next_tests: list[Any] | None = None,
                                   decisions: list[Any] | None = None) -> dict[str, Any]:
        with self.session() as c:
            cur = c.execute(
                """INSERT INTO cognitive_plan_reviews(run_id,target_id,agent_id,agent_name,step,summary,
                   next_tests_json,decisions_json,created_at) VALUES (?,?,?,?,?,?,?,?,?)""",
                (run_id, target_id, agent_id, str(agent_name or "")[:120], step,
                 str(summary or "")[:4000], _j(next_tests or []), _j(decisions or []), now_iso()),
            )
            row = c.execute("SELECT * FROM cognitive_plan_reviews WHERE id=?", (cur.lastrowid,)).fetchone()
        return self._cog_plan_row(row)

    def list_cognitive_plan_reviews(self, *, run_id: str | None = None, target_id: str | None = None,
                                    limit: int = 50) -> list[dict[str, Any]]:
        cap = max(1, min(int(limit or 50), 500))
        where: list[str] = []
        params: list[Any] = []
        if run_id:
            where.append("run_id=?")
            params.append(run_id)
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        sql = "SELECT * FROM cognitive_plan_reviews"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(cap)
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        return [self._cog_plan_row(r) for r in rows]

    @staticmethod
    def _technique_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]), "runId": row["run_id"], "targetId": row["target_id"],
            "agentId": row["agent_id"], "endpoint": row["endpoint"], "parameter": row["parameter"],
            "technique": row["technique"], "payload": row["payload"], "outcome": row["outcome"],
            "evidenceActionId": row["evidence_action_id"], "source": row["source"],
            "createdAt": row["created_at"],
        }

    def add_technique_test(self, *, run_id: str, target_id: str, technique: str,
                           agent_id: str | None = None, endpoint: str = "", parameter: str = "",
                           payload: str = "", outcome: str = "", evidence_action_id: int | None = None,
                           source: str = "auto", dedupe: bool = False) -> dict[str, Any] | None:
        tech = str(technique or "").strip()[:80]
        if not tech:
            return None
        endpoint_clean = str(endpoint or "").strip()[:400]
        parameter_clean = str(parameter or "").strip()[:300]
        payload_clean = str(payload or "").strip()[:1200]
        outcome_clean = str(outcome or "").strip()[:300]
        with self.session() as c:
            if dedupe:
                existing = c.execute(
                    """SELECT * FROM technique_tests WHERE run_id=? AND target_id=? AND technique=?
                       AND endpoint=? AND parameter=? AND payload=? ORDER BY id DESC LIMIT 1""",
                    (run_id, target_id, tech, endpoint_clean, parameter_clean, payload_clean),
                ).fetchone()
                if existing is not None:
                    return self._technique_row(existing)
            cur = c.execute(
                """INSERT INTO technique_tests(run_id,target_id,agent_id,endpoint,parameter,technique,
                   payload,outcome,evidence_action_id,source,created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (run_id, target_id, agent_id, endpoint_clean, parameter_clean, tech, payload_clean,
                 outcome_clean, evidence_action_id, str(source or "auto")[:40], now_iso()),
            )
            row = c.execute("SELECT * FROM technique_tests WHERE id=?", (cur.lastrowid,)).fetchone()
        return self._technique_row(row)

    def list_technique_tests(self, *, run_id: str | None = None, target_id: str | None = None,
                             technique: str | None = None, limit: int = 500) -> list[dict[str, Any]]:
        cap = max(1, min(int(limit or 500), 5000))
        where: list[str] = []
        params: list[Any] = []
        if run_id:
            where.append("run_id=?")
            params.append(run_id)
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        if technique:
            where.append("technique=?")
            params.append(technique)
        sql = "SELECT * FROM technique_tests"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(cap)
        with self.session() as c:
            rows = c.execute(sql, params).fetchall()
        return [self._technique_row(r) for r in rows]

    def technique_summary(self, run_id: str, target_id: str | None = None) -> dict[str, Any]:
        where = ["run_id=?"]
        params: list[Any] = [run_id]
        if target_id:
            where.append("target_id=?")
            params.append(target_id)
        clause = " AND ".join(where)
        with self.session() as c:
            rows = c.execute(
                f"""SELECT technique, COUNT(*) AS n,
                           SUM(CASE WHEN endpoint<>'' THEN 1 ELSE 0 END) AS with_endpoint,
                           SUM(CASE WHEN parameter<>'' THEN 1 ELSE 0 END) AS with_parameter,
                           SUM(CASE WHEN source='experiment' THEN 1 ELSE 0 END) AS from_experiments
                    FROM technique_tests WHERE {clause} GROUP BY technique ORDER BY n DESC, technique ASC""",
                params,
            ).fetchall()
            total = c.execute(f"SELECT COUNT(*) AS n FROM technique_tests WHERE {clause}", params).fetchone()["n"]
            endpoints = c.execute(
                f"SELECT COUNT(DISTINCT endpoint) AS n FROM technique_tests WHERE {clause} AND endpoint<>''",
                params,
            ).fetchone()["n"]
        by_technique = {
            str(r["technique"]): {
                "count": int(r["n"]), "withEndpoint": int(r["with_endpoint"] or 0),
                "withParameter": int(r["with_parameter"] or 0), "fromExperiments": int(r["from_experiments"] or 0),
            }
            for r in rows
        }
        return {
            "runId": run_id, "targetId": target_id, "total": int(total),
            "distinctEndpoints": int(endpoints or 0), "byTechnique": by_technique,
            "note": ("Technique ledger records payload classes detected in sandbox commands and "
                     "agent-declared experiments (technique/endpoint/parameters/outcome)."),
        }

    def cognitive_summary(self, run_id: str, target_id: str | None = None) -> dict[str, Any]:
        def count(table: str, where_extra: str = "", params_extra: tuple[Any, ...] = ()) -> int:
            sql = f"SELECT COUNT(*) AS n FROM {table} WHERE run_id=?"
            params: list[Any] = [run_id]
            if target_id:
                sql += " AND target_id=?"
                params.append(target_id)
            if where_extra:
                sql += " AND " + where_extra
                params.extend(params_extra)
            with self.session() as c:
                return int(c.execute(sql, params).fetchone()["n"])
        return {
            "runId": run_id, "targetId": target_id,
            "observations": count("cognitive_observations"),
            "hypotheses": count("cognitive_hypotheses"),
            "openHypotheses": count("cognitive_hypotheses", "status IN ('open','testing')"),
            "supportedHypotheses": count("cognitive_hypotheses", "status='supported'"),
            "refutedHypotheses": count("cognitive_hypotheses", "status='refuted'"),
            "experiments": count("cognitive_experiments"),
            "plannedExperiments": count("cognitive_experiments", "status IN ('planned','running')"),
            "completedExperiments": count("cognitive_experiments", "status IN ('completed','inconclusive')"),
            "planReviews": count("cognitive_plan_reviews"),
            "techniqueTests": count("technique_tests"),
        }


def _duration_ms(start: str | None, end: str | None) -> int | None:
    if not start or not end:
        return None
    try:
        a = datetime.fromisoformat(start.replace("Z", "+00:00"))
        b = datetime.fromisoformat(end.replace("Z", "+00:00"))
        return max(0, int((b - a).total_seconds() * 1000))
    except Exception:
        return None
