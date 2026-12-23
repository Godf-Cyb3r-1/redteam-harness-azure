"""On-demand skill library for agents.

Skills are markdown playbooks (``<root>/<skill-id>/SKILL.md``) discovered from
the harness ``skills/`` directory (or ``REDTEAM_SKILLS_DIR``). Agents search
and load them dynamically through the ``skills`` action instead of carrying a
static playbook in their system prompt.
"""
from __future__ import annotations

import os
import re
import threading
from pathlib import Path
from typing import Any

_SKILL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,80}$")
_HEADING_RE = re.compile(r"^#{1,4}\s+(.+?)\s*$", re.M)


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
        tokens = [t for t in re.split(r"[^a-z0-9_+.-]+", q) if t]
        scored: list[tuple[float, str]] = []
        for sid, item in skills.items():
            hay_id = sid.lower()
            hay_name = item["name"].lower()
            hay_desc = item["description"].lower()
            hay_head = " ".join(item["headings"]).lower()
            if not tokens:
                score = 1.0
            else:
                score = 0.0
                for token in tokens:
                    if token in hay_id:
                        score += 5
                    if token in hay_name:
                        score += 3
                    if token in hay_desc:
                        score += 2
                    if token in hay_head:
                        score += 1
                if score <= 0:
                    continue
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
