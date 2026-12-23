"""Load, search and rank the cybersecurity tool catalogue."""

from __future__ import annotations

import json
import re
from importlib.resources import files
from pathlib import Path
from typing import Any, Iterable

CATEGORY_ALIASES = {
    "reconnaissance": "recon",
    "asset discovery": "recon",
    "asset-discovery": "recon",
    "subdomain": "recon",
    "osint": "osint",
    "port scanning": "port-scan",
    "port-scanning": "port-scan",
    "enumeration": "port-scan",
    "web app": "web",
    "webapp": "web",
    "appsec": "web",
    "api security": "api",
    "cms": "cms",
    "cloud security": "cloud",
    "aws": "cloud",
    "azure": "cloud",
    "gcp": "cloud",
    "kubernetes": "containers",
    "k8s": "containers",
    "docker": "containers",
    "containers": "containers",
    "iac": "iac",
    "sbom": "iac",
    "secrets": "secrets",
    "secret detection": "secrets",
    "active directory": "ad",
    "active-directory": "ad",
    "windows": "ad",
    "kerberos": "ad",
    "network": "network",
    "traffic": "network",
    "mitm": "network",
    "pcap": "network",
    "wireless": "wireless",
    "wifi": "wireless",
    "bluetooth": "wireless",
    "mobile": "mobile",
    "android": "mobile",
    "ios": "mobile",
    "reverse engineering": "reverse",
    "reverse-engineering": "reverse",
    "binary": "reverse",
    "malware": "reverse",
    "fuzzing": "fuzzing",
    "fuzzer": "fuzzing",
    "credentials": "credentials",
    "password": "credentials",
    "cracking": "credentials",
    "hashes": "credentials",
    "osint": "osint",
    "threat intel": "osint",
    "phishing": "phishing",
    "social engineering": "phishing",
    "c2": "c2",
    "post-exploitation": "c2",
    "vulnerability": "vuln",
    "vuln": "vuln",
    "scanner": "vuln",
    "dfir": "dfir",
    "forensics": "dfir",
    "incident response": "dfir",
    "tunneling": "tunnel",
    "tunnel": "tunnel",
    "pivot": "tunnel",
    "pivoting": "tunnel",
    "helpers": "helpers",
    "utility": "helpers",
    "cli": "helpers",
}

STOPWORDS = {
    "a", "an", "the", "and", "or", "for", "to", "of", "in", "on", "with", "my",
    "i", "we", "need", "want", "use", "using", "tool", "tools", "please", "me",
    "some", "any", "do", "does", "is", "are", "it", "this", "that", "find",
    "how", "can", "should", "would", "best", "good", "great", "help", "run",
}


def _stem(token: str) -> str:
    """Very small plural stemmer so 'subdomains' matches 'subdomain'."""
    if len(token) > 3 and token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


def _tokens(text: str) -> list[str]:
    return [
        _stem(token)
        for token in re.findall(r"[a-z0-9]+", text.lower())
        if token not in STOPWORDS and len(token) > 1
    ]


def _normalise(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", text.lower()).strip()


class UnknownTool(KeyError):
    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.name = name


class Catalogue:
    def __init__(self, path: Path | None = None) -> None:
        if path is None:
            resource = files("cyber_tool_enforcer").joinpath("data/tools.json")
            raw = resource.read_text(encoding="utf-8")
        else:
            raw = path.read_text(encoding="utf-8")
        self.data = json.loads(raw)
        self.tools: list[dict[str, Any]] = self.data["tools"]
        self.by_id = {tool["id"]: tool for tool in self.tools}
        self.category_meta: dict[str, Any] = self.data.get("category_meta", {})
        self._index: dict[str, set[str]] = {}
        for tool in self.tools:
            self._index[tool["id"]] = self._tool_tokens(tool)

    @staticmethod
    def _tool_tokens(tool: dict[str, Any]) -> set[str]:
        parts = [
            tool.get("id", ""),
            tool.get("name", ""),
            " ".join(tool.get("aliases", [])),
            " ".join(tool.get("tags", [])),
            " ".join(tool.get("categories", [])),
            tool.get("purpose", ""),
            " ".join(tool.get("capabilities", [])),
            " ".join(tool.get("use_cases", [])),
        ]
        return set(_tokens(" ".join(parts)))

    # ------------------------------------------------------------------ lookup
    def resolve(self, name: str) -> dict[str, Any]:
        needle = _normalise(name)
        if not needle:
            raise UnknownTool(name)
        if needle in self.by_id:
            return self.by_id[needle]
        for tool in self.tools:
            candidates = [tool["id"], tool["name"], *tool.get("aliases", [])]
            if any(_normalise(candidate) == needle for candidate in candidates):
                return tool
        matches = [
            tool
            for tool in self.tools
            if needle in _normalise(tool["name"]) or needle in _normalise(tool["id"])
        ]
        if len(matches) == 1:
            return matches[0]
        if matches:
            names = ", ".join(tool["id"] for tool in matches[:8])
            raise UnknownTool(f"{name} (ambiguous: {names})")
        raise UnknownTool(name)

    def get(self, name: str) -> dict[str, Any]:
        return self.resolve(name)

    # ------------------------------------------------------------------ search
    def search(
        self,
        query: str = "",
        category: str | None = None,
        limit: int = 10,
        offset: int = 0,
    ) -> list[tuple[float, dict[str, Any], list[str]]]:
        category = CATEGORY_ALIASES.get(_normalise(category), category) if category else None
        if category:
            category = _normalise(category).replace(" ", "-")
        query_tokens = _tokens(query)
        query_norm = _normalise(query)
        scored: list[tuple[float, dict[str, Any], list[str]]] = []

        category_terms = set(query_tokens)
        if category:
            category_terms.add(category)
            meta = self.category_meta.get(category, {})
            category_terms |= set(_tokens(meta.get("purpose", "")))
            category_terms |= set(_tokens(" ".join(meta.get("tags", []))))

        # Infer intent categories from the task text so a generic verb in a tool
        # name cannot outrank tools that actually solve the requested job.
        inferred = {
            CATEGORY_ALIASES[token]
            for token in query_tokens
            if token in CATEGORY_ALIASES
        }
        if query_norm in CATEGORY_ALIASES:
            inferred.add(CATEGORY_ALIASES[query_norm])

        for tool in self.tools:
            tool_categories = set(tool.get("categories", []))
            primary = tool.get("primary_category", "")
            if category and category not in tool_categories and category != primary:
                continue
            score = 0.0
            reasons: list[str] = []
            tool_tokens = self._index[tool["id"]]
            name_norm = _normalise(tool["name"])
            id_norm = _normalise(tool["id"])

            if not query_tokens and not category:
                scored.append((0.0, tool, []))
                continue

            for token in set(query_tokens) | (category_terms - set(query_tokens)):
                if token in tool_tokens:
                    weight = 3.0
                    if token in _tokens(tool.get("name", "")):
                        weight = 8.0
                    elif token in _tokens(" ".join(tool.get("tags", []))):
                        weight = 6.0
                    score += weight
                    reasons.append(token)

            if inferred & (tool_categories | {primary}):
                score += 8.0
                reasons.append("task intent")

            if query_norm:
                if query_norm == name_norm or query_norm == id_norm:
                    score += 50
                    reasons.append("exact name")
                elif query_norm in name_norm:
                    score += 18
                    reasons.append("name match")
                elif query_norm in _normalise(tool.get("purpose", "")):
                    score += 8
                    reasons.append("purpose match")

            if score > 0:
                scored.append((score, tool, sorted(set(reasons))))

        def rank(item: tuple[float, dict[str, Any], list[str]]) -> tuple:
            score, tool, _ = item
            # Prefer richer curated records and more install coverage on ties.
            curated = sum(1 for m in tool.get("install", []) if m.get("kind") != "manual")
            return (-score, -curated, -len(tool.get("capabilities", [])), tool["name"].lower())

        scored.sort(key=rank)
        return scored[offset : offset + max(0, limit)]

    # --------------------------------------------------------------- recommend
    def recommend(
        self, task: str, category: str | None = None, limit: int = 5
    ) -> dict[str, Any]:
        hits = self.search(task, category=category, limit=limit)
        if not hits and category is None:
            # Fall back to category detection from the task text.
            for token in _tokens(task):
                if token in CATEGORY_ALIASES:
                    hits = self.search(task, category=CATEGORY_ALIASES[token], limit=limit)
                    if hits:
                        break
        results = [
            {
                "id": tool["id"],
                "name": tool["name"],
                "category": tool["primary_category"],
                "purpose": tool["purpose"],
                "score": round(score, 2),
                "why": why,
            }
            for score, tool, why in hits
        ]
        best = results[0] if results else None
        return {
            "task": task,
            "best": best,
            "alternatives": results[1:],
            "enforcement": _enforcement_text(best),
            "next_steps": _next_steps(best),
        }

    # ---------------------------------------------------------------- compare
    def compare(self, names: Iterable[str]) -> dict[str, Any]:
        tools: list[dict[str, Any]] = []
        missing: list[str] = []
        for name in names:
            try:
                tool = self.resolve(name)
            except UnknownTool:
                missing.append(name)
                continue
            tools.append(
                {
                    "id": tool["id"],
                    "name": tool["name"],
                    "categories": tool["categories"],
                    "purpose": tool["purpose"],
                    "capabilities": tool["capabilities"],
                    "use_cases": tool["use_cases"],
                    "requirements": tool["requirements"],
                    "license": tool.get("license"),
                    "os": tool.get("os", []),
                    "binaries": tool.get("binaries", []),
                    "install_methods": [m["kind"] for m in tool.get("install", [])],
                    "homepage": tool.get("homepage"),
                }
            )
        return {"tools": tools, "missing": missing}

    # ------------------------------------------------------------------- misc
    def stats(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for tool in self.tools:
            counts[tool["primary_category"]] = counts.get(tool["primary_category"], 0) + 1
        curated = sum(1 for tool in self.tools if any(m["kind"] != "manual" for m in tool.get("install", [])))
        return {
            "count": len(self.tools),
            "curated_install": curated,
            "by_category": dict(sorted(counts.items())),
            "source": self.data.get("source"),
            "source_url": self.data.get("source_url"),
            "seed_section": self.data.get("seed_section"),
        }

    def categories(self) -> list[dict[str, Any]]:
        counts: dict[str, int] = {}
        for tool in self.tools:
            for category in tool.get("categories", []):
                counts[category] = counts.get(category, 0) + 1
        return [
            {
                "id": category,
                "name": self.category_meta.get(category, {}).get("purpose", category),
                "count": count,
                "purpose": self.category_meta.get(category, {}).get("purpose"),
            }
            for category, count in sorted(counts.items())
        ]


def _enforcement_text(best: dict[str, Any] | None) -> str:
    if not best:
        return (
            "No catalogue tool matched this task. Do not install or run a tool by guesswork. "
            "Call list_categories and search_tools with a narrower task, or state that the "
            "request needs manual review."
        )
    return (
        f"Use {best['name']} ({best['id']}) as the primary tool instead of assembling "
        "ad-hoc shell pipelines. Run check_installed, then install_plan, then install_tool "
        "if it is missing, and verify_install before relying on the result."
    )


def _next_steps(best: dict[str, Any] | None) -> list[str]:
    if not best:
        return ["Refine the task or browse categories with list_categories."]
    return [
        f"check_installed(tool='{best['id']}')",
        f"install_plan(tool='{best['id']}')",
        f"install_tool(tool='{best['id']}', dry_run=False) if missing",
        f"verify_install(tool='{best['id']}')",
    ]


_CATALOGUE: Catalogue | None = None


def load() -> Catalogue:
    global _CATALOGUE
    if _CATALOGUE is None:
        _CATALOGUE = Catalogue()
    return _CATALOGUE
