"""On-demand skill library for agents.

Skills are markdown playbooks (``<root>/<skill-id>/SKILL.md``) discovered from
the harness ``skills/`` directory (or ``REDTEAM_SKILLS_DIR``). Agents search
and load them dynamically through the ``skills`` action instead of carrying a
static playbook in their system prompt.
"""
from __future__ import annotations

import math
import os
import re
import threading
from pathlib import Path
from typing import Any

_SKILL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,80}$")
_HEADING_RE = re.compile(r"^#{1,4}\s+(.+?)\s*$", re.M)

_SEARCH_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "this", "that", "into", "over", "under", "about",
    "using", "use", "used", "all", "any", "are", "was", "were", "will", "would", "can",
    "could", "should", "must", "may", "might", "not", "but", "its", "it's", "their", "there",
    "these", "those", "then", "than", "when", "where", "which", "while", "who", "how", "why",
    "what", "your", "you", "our", "we", "they", "them", "his", "her", "him", "she", "he",
    "is", "of", "to", "in", "on", "at", "by", "as", "or", "an", "be", "do", "if", "so",
    "continue", "deeper", "deep", "full", "spectrum", "attacks", "attack", "attacking",
    "observed", "items", "findings", "finding", "leads", "lead", "knowledge", "graph",
    "snapshot", "coverage", "gaps", "gap", "target", "targets", "run", "running", "testing",
    "test", "tests", "checked", "checks", "check", "scan", "scans", "scanning", "scanner",
    "scanners", "right", "dynamic", "dynamically", "avoid", "default", "generic", "sweeps",
    "sweep", "skills", "skill", "tools", "tool", "prior", "more", "plan", "planned", "planning",
    "objective", "roles", "role", "report", "reporting", "evidence", "results", "result",
    "new", "existing", "current", "latest", "next", "follow", "agent", "agents", "task",
    "tasks", "work", "working", "steps", "step", "context", "memory", "output", "outputs",
    "until", "drive", "driven", "agent", "agents", "approach", "methodology", "purpose",
    "goal", "goals", "scope", "in-scope", "inscope", "wildcard", "domain", "domains",
    "chain", "chains", "chaining", "exploit", "exploits", "exploitation", "observation",
    "observations", "consult", "spawn", "resume", "useful", "path", "paths", "advanced",
    "dynamic", "intelligent", "prioritize", "observe", "observed", "continue", "continue",
})


def _parse_frontmatter(text: str) -> tuple[str, str]:
    raw = str(text or "").lstrip("\ufeff")
    lines = raw.splitlines()
    if not lines or lines[0].strip() != "---":
        return "", ""
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() in ("---", "..."):
            end = i
            break
    if end is None:
        return "", ""
    name = ""
    desc = ""
    for line in lines[1:end]:
        m = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*:\s*(.*)$", line)
        if not m:
            continue
        key, val = m.group(1).lower(), m.group(2).strip()
        if val.startswith((">", "|")):
            val = ""
        val = val.strip().strip('"').strip("'")
        if key == "name" and not name:
            name = val[:160]
        elif key == "description" and not desc:
            desc = val[:800]
    return name, desc


def default_skills_root() -> Path:
    override = os.environ.get("REDTEAM_SKILLS_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return Path(__file__).resolve().parents[1] / "skills"


class SkillLibrary:
    def __init__(self, root: str | Path | None = None):
        self.root = Path(root).expanduser() if root is not None else default_skills_root()
        self._lock = threading.RLock()
        self._skills: dict[str, dict[str, Any]] | None = None

    def _load(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            if self._skills is not None:
                return self._skills
            skills: dict[str, dict[str, Any]] = {}
            if self.root.is_dir():
                for path in sorted(self.root.glob("*/SKILL.md")):
                    sid = path.parent.name
                    if not _SKILL_ID_RE.match(sid):
                        continue
                    try:
                        text = path.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    name, desc = _parse_frontmatter(text)
                    headings = [m.group(1).strip() for m in _HEADING_RE.finditer(text)][:80]
                    skills[sid] = {
                        "id": sid, "name": name or sid, "description": desc,
                        "headings": headings, "text": text, "path": str(path),
                    }
            self._skills = skills
            return skills

    def count(self) -> int:
        return len(self._load())

    def search(self, query: str, limit: int = 15) -> dict[str, Any]:
        skills = self._load()
        q = str(query or "").strip().lower()
        raw_tokens = [t for t in re.split(r"[^a-z0-9_+.-]+", q) if len(t) >= 2]
        tokens = [t for t in dict.fromkeys(raw_tokens) if t not in _SEARCH_STOPWORDS]
        if not tokens:
            tokens = list(dict.fromkeys(raw_tokens))[:40]
        tokens = tokens[:60]
        if not tokens:
            # Empty query: return a stable catalog sample.
            scored = [(1.0, sid) for sid in sorted(skills)]
        else:
            docs: dict[str, dict[str, str]] = {}
            for sid, item in skills.items():
                docs[sid] = {
                    "id": sid.lower(),
                    "name": item["name"].lower(),
                    "desc": item["description"].lower(),
                    "headings": " ".join(item["headings"]).lower(),
                }
            total_docs = max(1, len(docs))
            df = {tok: sum(1 for doc in docs.values() if tok in " ".join(doc.values())) for tok in tokens}
            weights = {
                tok: (1.0 + math.log((total_docs + 1) / (df[tok] + 0.5))) if df[tok] > 0 else 0.0
                for tok in tokens
            }
            scored = []
            for sid, doc in docs.items():
                score = 0.0
                for tok in tokens:
                    w = weights[tok]
                    if w <= 0:
                        continue
                    if tok in doc["id"]:
                        score += 3.0 * w
                    if tok in doc["name"]:
                        score += 2.5 * w
                    if tok in doc["desc"]:
                        score += 1.8 * w
                    if tok in doc["headings"]:
                        score += 1.0 * w
                # Bonus for exact phrase matches in the name/description.
                for phrase in (q[:120], " ".join(tokens[:4])):
                    if phrase and len(phrase) >= 4 and (phrase in doc["name"] or phrase in doc["desc"]):
                        score += 2.0
                if score > 0:
                    scored.append((score, sid))
            scored.sort(key=lambda pair: (-pair[0], pair[1]))
        lim = max(1, min(int(limit or 15), 50))
        return {
            "query": q,
            "total": len(scored),
            "results": [
                {"id": sid, "name": skills[sid]["name"],
                 "description": skills[sid]["description"][:400]}
                for _, sid in scored[:lim]
            ],
            "hint": "Use action='load' with a result id to read the full skill.",
        }

    def load(self, skill_id: str, limit: int = 12000) -> dict[str, Any]:
        sid = str(skill_id or "").strip().lower()
        if sid.endswith("/skill.md"):
            sid = sid.rsplit("/", 1)[0]
        skills = self._load()
        item = skills.get(sid)
        if item is None:
            # Allow loading by exact display name as a convenience.
            for candidate in skills.values():
                if candidate["name"].strip().lower() == sid:
                    item = candidate
                    break
        if item is None:
            return {"error": f"Unknown skill '{sid}'. Use action='search' first."}
        text = item["text"]
        cap = max(1000, min(int(limit or 12000), 30000))
        if len(text) > cap:
            text = text[:cap] + f"\n…[truncated {len(item['text']) - cap} chars]"
        return {
            "id": item["id"], "name": item["name"],
            "description": item["description"], "content": text,
        }
