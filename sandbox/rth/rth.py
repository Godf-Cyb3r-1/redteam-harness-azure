"""Python bridge to the Rust rth multi-request HTTP workbench (inside the sandbox).

LLM-written probe scripts import this module:

    from rth import Workbench, summarize
    wb = Workbench(scope="www.example.com")
    res = wb.batch([
        {"name": "base", "method": "GET", "url": "https://www.example.com/path"},
        {"name": "alt",  "method": "GET", "url": "https://www.example.com/path",
         "headers": {"Accept": "application/json"}},
    ])
    print(summarize(res))

The Rust binary handles concurrency, cookies/sessions, scope enforcement, templating,
extraction and artifact storage. No vulnerability logic lives here.
"""
from __future__ import annotations

import json
import os
import subprocess
from typing import Any


class RthError(RuntimeError):
    pass


class BatchResult:
    """Result of a workbench batch: iterable over response rows AND dict-like for metadata.

    Common LLM script patterns all work:
        for r in res: r.get("status")         # iterates response row dicts
        res[0]["bodyPreview"]
        res.summary / res["summary"]          # metadata
        res.results / res["results"]          # row list
    """

    def __init__(self, doc: dict[str, Any]) -> None:
        self._doc = doc or {}

    @property
    def raw(self) -> dict[str, Any]:
        return self._doc

    @property
    def results(self) -> list[dict[str, Any]]:
        rows = self._doc.get("results")
        return rows if isinstance(rows, list) else []

    @property
    def summary(self) -> dict[str, Any]:
        s = self._doc.get("summary")
        return s if isinstance(s, dict) else {}

    @property
    def vars(self) -> dict[str, Any]:
        v = self._doc.get("vars")
        return v if isinstance(v, dict) else {}

    @property
    def phases(self) -> list[dict[str, Any]]:
        ph = self._doc.get("phases")
        return ph if isinstance(ph, list) else []

    @property
    def ok(self) -> bool:
        return bool(self._doc.get("ok"))

    def __iter__(self):
        return iter(self.results)

    def __len__(self) -> int:
        return len(self.results)

    def __getitem__(self, key):
        if isinstance(key, int):
            return self.results[key]
        if isinstance(key, slice):
            return self.results[key]
        return self._doc[key]

    def __contains__(self, key) -> bool:
        return key in self._doc

    def get(self, key: str, default=None):
        return self._doc.get(key, default)

    def keys(self):
        return self._doc.keys()

    def items(self):
        return self._doc.items()

    def values(self):
        return self._doc.values()

    def to_dict(self) -> dict[str, Any]:
        return dict(self._doc)

    def __repr__(self) -> str:
        return f"BatchResult(requests={len(self.results)}, summary={self.summary!r})"


def _binary() -> str:
    return os.environ.get("RTH_BIN", "rth")


class Workbench:
    def __init__(
        self,
        scope: str,
        *,
        base_url: str | None = None,
        concurrency: int = 12,
        timeout_ms: int = 15000,
        artifacts_dir: str | None = None,
        body_preview_chars: int = 1200,
    ) -> None:
        self.scope = str(scope or "").strip()
        if not self.scope:
            raise RthError("Workbench requires scope (exact host or *.domain)")
        self.base_url = base_url
        self.concurrency = int(concurrency)
        self.timeout_ms = int(timeout_ms)
        self.artifacts_dir = artifacts_dir or os.environ.get("RTH_ARTIFACTS_DIR") or "/workspace/.rth_evidence"
        self.body_preview_chars = int(body_preview_chars)

    def run(self, plan: dict[str, Any], *, timeout: float = 120.0) -> dict[str, Any]:
        doc = dict(plan or {})
        doc.setdefault("scope", self.scope)
        doc.setdefault("concurrency", self.concurrency)
        doc.setdefault("timeoutMs", self.timeout_ms)
        doc.setdefault("bodyPreviewChars", self.body_preview_chars)
        if self.base_url and not doc.get("baseUrl"):
            doc["baseUrl"] = self.base_url
        if self.artifacts_dir and not doc.get("artifactsDir"):
            doc["artifactsDir"] = self.artifacts_dir
        try:
            proc = subprocess.run(
                [_binary(), "run"], input=json.dumps(doc), text=True,
                capture_output=True, timeout=timeout, check=False,
            )
        except FileNotFoundError:
            raise RthError("rth binary not found in sandbox") from None
        except subprocess.TimeoutExpired:
            raise RthError(f"rth timed out after {timeout:g}s") from None
        if proc.returncode != 0:
            raise RthError((proc.stderr or proc.stdout or f"rth exited {proc.returncode}").strip()[:2000])
        try:
            out = json.loads(proc.stdout)
        except Exception as exc:
            raise RthError(f"rth returned invalid JSON: {exc}: {proc.stdout[:400]}") from None
        if not isinstance(out, dict):
            raise RthError("rth returned non-object JSON")
        return out

    def batch(self, requests: list[dict[str, Any]], *, extract: dict[str, Any] | None = None,
              base_url: str | None = None, timeout: float = 120.0) -> dict[str, Any]:
        """Run one phase of concurrent requests.

        Request fields: name, method, url, headers, body, session, timeoutMs.
        Use {{var}} placeholders and an ``extract`` map ({var: {from, json|header|regex}})
        for chained multi-phase plans, or call batch() repeatedly from Python.
        Returns BatchResult: iterate `for r in res:` for row dicts, or access
        res.summary / res.vars / res.results / res["summary"].
        """
        plan: dict[str, Any] = {"requests": list(requests or [])}
        if extract:
            plan["extract"] = extract
        if base_url:
            plan["baseUrl"] = base_url
        return BatchResult(self.run(plan, timeout=timeout))

    def phases(self, phases: list[dict[str, Any]], *, timeout: float = 180.0) -> BatchResult:
        """Run multi-phase plan with templating/extraction across phases."""
        return BatchResult(self.run({"phases": list(phases or [])}, timeout=timeout))


def summarize(result: dict[str, Any], *, max_rows: int = 60, max_preview: int = 240) -> str:
    """Compact one-screen text summary for LLM consumption."""
    lines: list[str] = []
    summary = result.get("summary") or {}
    lines.append(
        f"requests={summary.get('requests', 0)} errors={summary.get('errors', 0)} "
        f"byStatus={json.dumps(summary.get('byStatus') or {}, sort_keys=True)} "
        f"elapsedMs={result.get('elapsedMs', 0)}"
    )
    rows = result.get("results") or []
    for r in rows[:max_rows]:
        status = r.get("status")
        flags = [
            str(status) if status is not None else "ERR",
            f"{r.get('bodyLen', 0)}B",
            f"{r.get('elapsedMs', 0)}ms",
        ]
        if r.get("error"):
            flags.append(f"err={r.get('error')}")
        name = r.get("name") or f"r{r.get('index')}"
        req = r.get("request") or {}
        line = f"[{name}] {' '.join(flags)} {req.get('method', '')} {req.get('url', '')}"
        title = r.get("title")
        if title:
            line += f" title={title[:80]!r}"
        if r.get("location"):
            line += f" -> {r.get('location')}"
        if r.get("artifact"):
            line += f" artifact={r.get('artifact')}"
        lines.append(line)
        preview = (r.get("bodyPreview") or "").replace("\n", " ").replace("\r", " ")[:max_preview]
        if preview and not r.get("error"):
            lines.append(f"    {preview}")
    if len(rows) > max_rows:
        lines.append(f"... ({len(rows) - max_rows} more rows; full structured result is the return value)")
    return "\n".join(lines)
