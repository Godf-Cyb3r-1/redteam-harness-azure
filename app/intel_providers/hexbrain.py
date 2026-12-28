"""HexBrain provider adapter (https://github.com/hackerspider1/hexbrainai.com).

Supports the documented read-only REST tools (`/api/v1/<tool>`) and Streamable HTTP
MCP endpoint (`/api/mcp`, JSON-RPC tools/call). The provider is standalone: it does
not import the core engine, graph, planner, executor or verifier.
"""
from __future__ import annotations

import json
import time
from typing import Any, Iterator

from .base import (
    BaseIntelProvider, IntelCache, ProviderAuthError, ProviderConfig, ProviderError,
    ProviderRateLimitError, ProviderUnavailable, ProviderValidationError, RateLimiter,
)

KNOWN_TOOLS = {
    "hexbrain_list_classes", "hexbrain_search_reports", "hexbrain_get_report",
    "hexbrain_plan_tests", "hexbrain_find_bypasses", "hexbrain_find_payloads",
    "hexbrain_find_cves", "hexbrain_get_cve", "hexbrain_get_attack_surface",
    "hexbrain_get_testing_playbook", "hexbrain_get_program_history",
}
MAX_BODY_BYTES = 64 * 1024  # HexBrain request limit


class HexBrainProvider(BaseIntelProvider):
    provider_name = "hexbrain"

    def __init__(self, config: ProviderConfig, *, cache: IntelCache | None = None,
                 rate_limiter: RateLimiter | None = None, sleep=None):
        super().__init__(config, cache=cache, rate_limiter=rate_limiter, sleep=sleep or time.sleep)
        self._mcp_id = 0
        self.tools_supported = set(KNOWN_TOOLS)

    # -- low-level tool call
    def _tool_name(self, tool: str) -> str:
        name = str(tool or "").strip().lower()
        if not name.startswith("hexbrain_"):
            name = "hexbrain_" + name
        if name not in KNOWN_TOOLS:
            raise ProviderValidationError(f"unknown HexBrain tool '{tool}'")
        return name

    def call_tool(self, tool: str, arguments: dict[str, Any] | None = None, *,
                  use_cache: bool = True) -> dict[str, Any]:
        name = self._tool_name(tool)
        args = arguments if isinstance(arguments, dict) else {}
        encoded = json.dumps(args, ensure_ascii=False, sort_keys=True)
        if len(encoded.encode("utf-8")) > MAX_BODY_BYTES:
            raise ProviderValidationError("HexBrain tool request exceeds 64KB body limit")
        if self.config.transport == "mcp":
            self._mcp_id += 1
            body = {"jsonrpc": "2.0", "id": self._mcp_id, "method": "tools/call",
                    "params": {"name": name, "arguments": args}}
            raw = self.request_json(
                "POST", "/api/mcp", body=body,
                cache_namespace=f"mcp:call:{name}" if use_cache else "",
                cache_key_payload={"baseUrl": self.config.base_url, "transport": "mcp", "tool": name, "args": args},
                use_cache=use_cache)
            if isinstance(raw.get("error"), dict):
                msg = str(raw["error"].get("message") or "MCP error")[:300]
                if "unauthorized" in msg.lower() or "key" in msg.lower():
                    raise ProviderAuthError(f"HexBrain MCP error: {msg}")
                raise ProviderValidationError(f"HexBrain MCP error: {msg}")
            result = raw.get("result") if isinstance(raw.get("result"), dict) else {}
            if result.get("isError"):
                text = ""
                content = result.get("content")
                if isinstance(content, list) and content and isinstance(content[0], dict):
                    text = str(content[0].get("text") or "")[:300]
                raise ProviderValidationError(f"HexBrain tool error: {text or 'tool returned isError'}")
            structured = result.get("structuredContent")
            if isinstance(structured, dict):
                return structured
            if isinstance(structured, list):
                return {"items": structured}
            # fall back to JSON text content if structuredContent is missing
            content = result.get("content")
            if isinstance(content, list) and content and isinstance(content[0], dict):
                text = str(content[0].get("text") or "")
                try:
                    parsed = json.loads(text)
                    if isinstance(parsed, dict):
                        return parsed
                    return {"items": parsed}
                except Exception:
                    return {"text": text[:20000]}
            return {}
        # REST transport
        short = name.removeprefix("hexbrain_")
        raw = self.request_json(
            "POST", f"/api/v1/{short}", body=args,
            cache_namespace=f"rest:call:{name}" if use_cache else "",
            cache_key_payload={"baseUrl": self.config.base_url, "transport": "rest", "tool": name, "args": args},
            use_cache=use_cache)
        if not isinstance(raw, dict):
            return {"items": raw}
        return raw

    def mcp_list_tools(self) -> dict[str, Any]:
        if self.config.transport != "mcp":
            return {"tools": [{"name": n} for n in sorted(KNOWN_TOOLS)], "transport": "rest"}
        self._mcp_id += 1
        raw = self.request_json("POST", "/api/mcp", use_cache=True,
                                cache_namespace="mcp:tools/list",
                                body={"jsonrpc": "2.0", "id": self._mcp_id, "method": "tools/list", "params": {}})
        result = raw.get("result") if isinstance(raw.get("result"), dict) else {}
        return {"tools": result.get("tools") or [], "transport": "mcp"}

    # -- validated tool wrappers
    def list_classes(self, *, use_cache: bool = True) -> dict[str, Any]:
        return self.call_tool("hexbrain_list_classes", {}, use_cache=use_cache)

    def search_reports(self, *, query: str = "", topic: str = "", program: str = "", status: str = "",
                       min_severity: str = "", min_bounty: int | None = None, search_writeups: bool = False,
                       sort: str = "", limit: int = 25, offset: int = 0, use_cache: bool = True) -> dict[str, Any]:
        args: dict[str, Any] = {"limit": max(1, min(int(limit), 25)), "offset": max(0, int(offset))}
        for k, v in (("query", query), ("topic", topic), ("program", program), ("status", status),
                     ("min_severity", min_severity), ("sort", sort)):
            if v:
                args[k] = str(v)[:200]
        if min_bounty:
            args["min_bounty"] = max(0, min(int(min_bounty), 1_000_000_000))
        if search_writeups:
            args["search_writeups"] = True
        return self.call_tool("hexbrain_search_reports", args, use_cache=use_cache)

    def get_report(self, report_id: int | str, *, max_chars: int | None = None, use_cache: bool = True) -> dict[str, Any]:
        try:
            rid = int(report_id)
        except Exception as exc:
            raise ProviderValidationError("report id must be an integer") from exc
        if rid <= 0:
            raise ProviderValidationError("report id must be positive")
        chars = max(500, min(int(max_chars or self.config.max_content_chars), 60000, self.config.max_content_chars))
        return self.call_tool("hexbrain_get_report", {"id": rid, "max_chars": chars}, use_cache=use_cache)

    def plan_tests(self, feature: str, *, program: str = "", limit: int = 6, use_cache: bool = True) -> dict[str, Any]:
        feat = str(feature or "").strip()[:240]
        if not feat:
            raise ProviderValidationError("feature description is required")
        args: dict[str, Any] = {"feature": feat, "limit": max(1, min(int(limit), 10))}
        if program:
            args["program"] = str(program)[:160]
        return self.call_tool("hexbrain_plan_tests", args, use_cache=use_cache)

    def get_testing_playbook(self, topic: str, *, program: str = "", limit: int = 5,
                             excerpt_chars: int = 2500, use_cache: bool = True) -> dict[str, Any]:
        top = str(topic or "").strip()[:200]
        if not top:
            raise ProviderValidationError("topic is required")
        chars = max(300, min(int(excerpt_chars), 8000, self.config.max_content_chars))
        args: dict[str, Any] = {"topic": top, "limit": max(1, min(int(limit), 10)), "excerpt_chars": chars}
        if program:
            args["program"] = str(program)[:160]
        return self.call_tool("hexbrain_get_testing_playbook", args, use_cache=use_cache)

    def find_bypasses(self, *, protection: str = "", blocked_by: str = "", topic: str = "", program: str = "",
                      limit: int = 5, excerpt_chars: int = 900, use_cache: bool = True) -> dict[str, Any]:
        args: dict[str, Any] = {"limit": max(1, min(int(limit), 10)),
                                "excerpt_chars": max(200, min(int(excerpt_chars), 3000, self.config.max_content_chars))}
        for k, v in (("protection", protection), ("blocked_by", blocked_by), ("topic", topic), ("program", program)):
            if v:
                args[k] = str(v)[:300]
        return self.call_tool("hexbrain_find_bypasses", args, use_cache=use_cache)

    def find_payloads(self, *, topic: str = "", need: str = "", limit: int = 4,
                      excerpt_chars: int = 2200, use_cache: bool = True) -> dict[str, Any]:
        args: dict[str, Any] = {"limit": max(1, min(int(limit), 10)),
                                "excerpt_chars": max(300, min(int(excerpt_chars), 6000, self.config.max_content_chars))}
        if topic:
            args["topic"] = str(topic)[:200]
        if need:
            args["need"] = str(need)[:300]
        return self.call_tool("hexbrain_find_payloads", args, use_cache=use_cache)

    def find_cves(self, technologies: list[str] | str, *, only_exploited: bool = False,
                  min_severity: str = "", limit: int = 8, use_cache: bool = True) -> dict[str, Any]:
        if isinstance(technologies, str):
            techs = [x.strip() for x in technologies.split(",") if x.strip()]
        else:
            techs = [str(x).strip() for x in (technologies or []) if str(x).strip()]
        techs = techs[:15]
        if not techs:
            raise ProviderValidationError("technologies is required")
        args: dict[str, Any] = {"technologies": [t[:100] for t in techs], "limit": max(1, min(int(limit), 20))}
        if only_exploited:
            args["only_exploited"] = True
        if min_severity:
            args["min_severity"] = str(min_severity)[:20]
        return self.call_tool("hexbrain_find_cves", args, use_cache=use_cache)

    def get_cve(self, cve_id: str, *, use_cache: bool = True) -> dict[str, Any]:
        cid = str(cve_id or "").strip().upper()
        if not cid.startswith("CVE-") or len(cid) > 30:
            raise ProviderValidationError("CVE id must look like CVE-YYYY-NNNN")
        return self.call_tool("hexbrain_get_cve", {"id": cid}, use_cache=use_cache)

    def get_program_history(self, program: str, *, limit: int = 8, use_cache: bool = True) -> dict[str, Any]:
        prog = str(program or "").strip()[:160]
        if not prog:
            raise ProviderValidationError("program is required")
        return self.call_tool("hexbrain_get_program_history", {"program": prog, "limit": max(1, min(int(limit), 20))},
                              use_cache=use_cache)

    def get_attack_surface(self, program: str, *, domain: str = "", contains: str = "",
                           limit: int = 60, offset: int = 0, use_cache: bool = True) -> dict[str, Any]:
        prog = str(program or "").strip()[:160]
        if not prog:
            raise ProviderValidationError("program is required")
        args: dict[str, Any] = {"program": prog, "limit": max(1, min(int(limit), 300)),
                                "offset": max(0, min(int(offset), 10_000_000))}
        if domain:
            args["domain"] = str(domain)[:253]
        if contains:
            args["contains"] = str(contains)[:100]
        return self.call_tool("hexbrain_get_attack_surface", args, use_cache=use_cache)

    # -- pagination helper
    def iter_search_reports(self, *, query: str = "", topic: str = "", program: str = "", status: str = "",
                            page_size: int = 25, start_offset: int = 0, max_pages: int = 50,
                            use_cache: bool = True) -> Iterator[dict[str, Any]]:
        offset = max(0, int(start_offset))
        for _ in range(max(1, int(max_pages))):
            data = self.search_reports(query=query, topic=topic, program=program, status=status,
                                       limit=page_size, offset=offset, use_cache=use_cache)
            yield data
            items = data.get("reports") if isinstance(data.get("reports"), list) else []
            total = int(data.get("total") or 0)
            has_more = bool(data.get("has_more")) or (offset + len(items) < total)
            if not has_more or not items:
                break
            nxt = data.get("next_offset")
            offset = int(nxt) if isinstance(nxt, (int, float)) else offset + len(items)

    # -- health
    def health_check(self) -> dict[str, Any]:
        started = time.monotonic()
        base = {
            "provider": self.provider_name, "transport": self.config.transport,
            "baseUrl": self.config.base_url, "enabled": bool(self.config.enabled),
            "hasApiKey": bool(self.config.api_key),
        }
        try:
            data = self.list_classes(use_cache=False)
            classes = data.get("classes") if isinstance(data.get("classes"), list) else []
            return {**base, "ok": True, "status": "healthy",
                    "latencyMs": int((time.monotonic() - started) * 1000),
                    "classes": len(classes), "totalReports": data.get("total_reports")}
        except ProviderAuthError as exc:
            return {**base, "ok": False, "status": "auth_required",
                    "latencyMs": int((time.monotonic() - started) * 1000),
                    "error": str(exc)[:240]}
        except ProviderRateLimitError as exc:
            return {**base, "ok": False, "status": "rate_limited",
                    "latencyMs": int((time.monotonic() - started) * 1000), "error": str(exc)[:240]}
        except (ProviderUnavailable, ProviderValidationError, ProviderError) as exc:
            return {**base, "ok": False, "status": "unavailable",
                    "latencyMs": int((time.monotonic() - started) * 1000), "error": str(exc)[:240]}
        except Exception as exc:
            return {**base, "ok": False, "status": "error",
                    "latencyMs": int((time.monotonic() - started) * 1000),
                    "error": f"{type(exc).__name__}: {str(exc)[:200]}"}


def create_hexbrain_provider(cfg: Any, *, base_dir: Any = None, db: Any = None,
                             transport: str | None = None, **overrides: Any) -> HexBrainProvider:
    """Build a HexBrainProvider from a config object/mapping; API key resolved from file/env only."""
    from .base import provider_config_from_obj
    pc = provider_config_from_obj(cfg, base_dir=base_dir)
    if transport:
        pc.transport = "mcp" if str(transport).lower() == "mcp" else "rest"
    for k, v in overrides.items():
        if hasattr(pc, k) and v is not None:
            setattr(pc, k, v)
    pc.validate()
    cache = IntelCache("hexbrain", ttl_seconds=pc.cache_ttl_seconds, db=db)
    return HexBrainProvider(pc, cache=cache)
