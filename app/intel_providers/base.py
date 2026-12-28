"""Provider adapter contracts, configuration, HTTP/cache/rate-limit helpers.

This module is intentionally independent of the core application database/graph: a
provider can be used standalone (CLI/tests/another service) by supplying a config dict
or ProviderConfig object.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field
import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable


class ProviderError(Exception):
    """Base class for provider failures. Messages must never contain credentials."""


class ProviderAuthError(ProviderError):
    pass


class ProviderRateLimitError(ProviderError):
    pass


class ProviderBudgetExceeded(ProviderError):
    pass


class ProviderUnavailable(ProviderError):
    pass


class ProviderValidationError(ProviderError):
    pass


class ProviderNotFound(ProviderError):
    pass


@dataclass
class ProviderConfig:
    provider: str = "hexbrain"
    enabled: bool = False
    base_url: str = "https://hexbrainai.com"
    transport: str = "rest"  # rest | mcp
    api_key: str = ""
    api_key_env: str = "HEXBRAIN_API_KEY"
    api_key_file: str = ""
    timeout_seconds: float = 10.0
    max_retries: int = 2
    backoff_seconds: float = 0.5
    rate_limit_per_minute: int = 30
    max_requests_per_sync: int = 40
    max_response_bytes: int = 4 * 1024 * 1024
    max_content_chars: int = 12000
    cache_ttl_seconds: int = 3600
    user_agent: str = "redteam-harness-intel/1.0"
    local_dataset_path: str = ""
    sync_queries: dict[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        if not str(self.base_url or "").strip():
            raise ProviderValidationError("provider base_url is required")
        parsed = urllib.parse.urlsplit(str(self.base_url))
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ProviderValidationError("provider base_url must be an http(s) URL")
        if parsed.username or parsed.password:
            raise ProviderValidationError("provider base_url must not embed credentials")
        self.base_url = self.base_url.rstrip("/")
        self.transport = "mcp" if str(self.transport).lower() == "mcp" else "rest"
        if not (0.5 <= float(self.timeout_seconds) <= 120):
            raise ProviderValidationError("timeout_seconds must be between 0.5 and 120")
        if not (0 <= int(self.max_retries) <= 6):
            raise ProviderValidationError("max_retries must be 0..6")
        if not (0 <= float(self.backoff_seconds) <= 30):
            raise ProviderValidationError("backoff_seconds must be 0..30")
        if not (0 <= int(self.rate_limit_per_minute) <= 600):
            raise ProviderValidationError("rate_limit_per_minute must be 0..600")
        if not (1 <= int(self.max_requests_per_sync) <= 10000):
            raise ProviderValidationError("max_requests_per_sync must be 1..10000")
        if not (1000 <= int(self.max_response_bytes) <= 50 * 1024 * 1024):
            raise ProviderValidationError("max_response_bytes out of range")
        if not (500 <= int(self.max_content_chars) <= 100000):
            raise ProviderValidationError("max_content_chars out of range")
        if not (0 <= int(self.cache_ttl_seconds) <= 7 * 86400):
            raise ProviderValidationError("cache_ttl_seconds out of range")


def resolve_api_key(cfg: Any, *, base_dir: Path | None = None) -> str:
    """Resolve a provider key from explicit value, file, or environment; never log it."""
    def getv(name: str, default: Any = "") -> Any:
        if isinstance(cfg, dict):
            return cfg.get(name, default)
        return getattr(cfg, name, default)

    explicit = str(getv("api_key", "") or "").strip()
    if explicit and explicit != "***":
        return explicit
    key_file = str(getv("api_key_file", "") or getv("apiKeyFile", "") or "").strip()
    if key_file:
        p = Path(key_file).expanduser()
        if not p.is_absolute() and base_dir is not None:
            p = (base_dir / p).resolve()
        try:
            if p.is_file():
                value = p.read_text(encoding="utf-8").strip()
                if value:
                    return value
        except OSError:
            pass
    env_name = str(getv("api_key_env", "") or getv("apiKeyEnv", "") or "").strip()
    if env_name:
        try:
            value = os.environ.get(env_name, "").strip()
            if value:
                return value
        except Exception:
            pass
    return ""


def provider_config_from_obj(cfg: Any, *, base_dir: Path | None = None, provider: str = "hexbrain") -> ProviderConfig:
    """Construct ProviderConfig from a pydantic config object or mapping."""
    if isinstance(cfg, ProviderConfig):
        c = ProviderConfig(**vars(cfg))
    elif isinstance(cfg, dict):
        c = ProviderConfig(provider=str(cfg.get("provider") or provider),
                           enabled=bool(cfg.get("enabled", cfg.get("enabled", False))),
                           base_url=str(cfg.get("baseUrl") or cfg.get("base_url") or "https://hexbrainai.com"),
                           transport=str(cfg.get("transport") or "rest"),
                           api_key=str(cfg.get("api_key") or ""),
                           api_key_env=str(cfg.get("apiKeyEnv") or cfg.get("api_key_env") or "HEXBRAIN_API_KEY"),
                           api_key_file=str(cfg.get("apiKeyFile") or cfg.get("api_key_file") or ""),
                           timeout_seconds=float(cfg.get("timeoutSeconds", cfg.get("timeout_seconds", 10.0))),
                           max_retries=int(cfg.get("maxRetries", cfg.get("max_retries", 2))),
                           backoff_seconds=float(cfg.get("retryBackoffSeconds", cfg.get("backoff_seconds", 0.5))),
                           rate_limit_per_minute=int(cfg.get("rateLimitPerMinute", cfg.get("rate_limit_per_minute", 30))),
                           max_requests_per_sync=int(cfg.get("maxRequestsPerSync", cfg.get("max_requests_per_sync", 40))),
                           max_response_bytes=int(cfg.get("maxResponseBytes", cfg.get("max_response_bytes", 4 * 1024 * 1024))),
                           max_content_chars=int(cfg.get("maxContentChars", cfg.get("max_content_chars", 12000))),
                           cache_ttl_seconds=int(cfg.get("cacheTtlSeconds", cfg.get("cache_ttl_seconds", 3600))),
                           user_agent=str(cfg.get("userAgent") or cfg.get("user_agent") or "redteam-harness-intel/1.0"),
                           local_dataset_path=str(cfg.get("localDatasetPath") or cfg.get("local_dataset_path") or ""),
                           sync_queries=dict(cfg.get("syncQueries") or cfg.get("sync_queries") or {}))
    else:
        c = ProviderConfig(
            provider=provider, enabled=bool(getattr(cfg, "enabled", False)),
            base_url=str(getattr(cfg, "baseUrl", getattr(cfg, "base_url", "https://hexbrainai.com"))),
            transport=str(getattr(cfg, "transport", "rest")),
            api_key_env=str(getattr(cfg, "apiKeyEnv", getattr(cfg, "api_key_env", "HEXBRAIN_API_KEY"))),
            api_key_file=str(getattr(cfg, "apiKeyFile", getattr(cfg, "api_key_file", ""))),
            timeout_seconds=float(getattr(cfg, "timeoutSeconds", getattr(cfg, "timeout_seconds", 10.0))),
            max_retries=int(getattr(cfg, "maxRetries", getattr(cfg, "max_retries", 2))),
            backoff_seconds=float(getattr(cfg, "retryBackoffSeconds", getattr(cfg, "backoff_seconds", 0.5))),
            rate_limit_per_minute=int(getattr(cfg, "rateLimitPerMinute", getattr(cfg, "rate_limit_per_minute", 30))),
            max_requests_per_sync=int(getattr(cfg, "maxRequestsPerSync", getattr(cfg, "max_requests_per_sync", 40))),
            max_response_bytes=int(getattr(cfg, "maxResponseBytes", getattr(cfg, "max_response_bytes", 4 * 1024 * 1024))),
            max_content_chars=int(getattr(cfg, "maxContentChars", getattr(cfg, "max_content_chars", 12000))),
            cache_ttl_seconds=int(getattr(cfg, "cacheTtlSeconds", getattr(cfg, "cache_ttl_seconds", 3600))),
            user_agent=str(getattr(cfg, "userAgent", getattr(cfg, "user_agent", "redteam-harness-intel/1.0"))),
            local_dataset_path=str(getattr(cfg, "localDatasetPath", getattr(cfg, "local_dataset_path", ""))),
            sync_queries=dict(getattr(cfg, "syncQueries", getattr(cfg, "sync_queries", {})) or {}),
        )
    c.api_key = resolve_api_key(cfg, base_dir=base_dir)
    c.validate()
    return c


class IntelCache:
    """TTL cache with optional SQLite persistence (duck-typed db.session())."""

    def __init__(self, provider: str = "hexbrain", *, ttl_seconds: int = 3600, db: Any = None,
                 clock: Callable[[], float] = time.time):
        self.provider = provider
        self.ttl_seconds = int(ttl_seconds)
        self.db = db
        self.clock = clock
        self._mem: dict[str, tuple[float, dict[str, Any]]] = {}

    @staticmethod
    def key(provider: str, namespace: str, payload: Any) -> str:
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(f"{provider}|{namespace}|{raw}".encode()).hexdigest()

    def get(self, key: str) -> dict[str, Any] | None:
        if self.ttl_seconds <= 0:
            return None
        now = self.clock()
        mem = self._mem.get(key)
        if mem and mem[0] > now:
            return mem[1]
        if self.db is not None:
            try:
                with self.db.session() as c:
                    row = c.execute("SELECT response_json, expires_at FROM intel_cache WHERE provider=? AND cache_key=?",
                                    (self.provider, key)).fetchone()
                if row and float(row["expires_at"]) > now:
                    value = json.loads(row["response_json"])
                    self._mem[key] = (float(row["expires_at"]), value)
                    return value
            except Exception:
                pass
        return None

    def set(self, key: str, value: dict[str, Any]) -> None:
        if self.ttl_seconds <= 0:
            return
        expires = self.clock() + self.ttl_seconds
        self._mem[key] = (expires, value)
        if self.db is not None:
            try:
                with self.db.session() as c:
                    c.execute(
                        """INSERT INTO intel_cache(provider,cache_key,response_json,expires_at,created_at)
                           VALUES(?,?,?,?,?) ON CONFLICT(provider,cache_key) DO UPDATE SET
                           response_json=excluded.response_json, expires_at=excluded.expires_at""",
                        (self.provider, key, json.dumps(value, ensure_ascii=False, default=str)[:2_000_000],
                         expires, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
            except Exception:
                pass

    def clear(self) -> None:
        self._mem.clear()
        if self.db is not None:
            try:
                with self.db.session() as c:
                    c.execute("DELETE FROM intel_cache WHERE provider=?", (self.provider,))
            except Exception:
                pass


class RateLimiter:
    """Simple sliding-window limiter (no external dependency; testable clock/sleep)."""

    def __init__(self, per_minute: int, *, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep):
        self.per_minute = max(0, int(per_minute))
        self.clock = clock
        self.sleep = sleep
        self._hits: deque[float] = deque()

    def acquire(self) -> None:
        if self.per_minute <= 0:
            return
        now = self.clock()
        while self._hits and now - self._hits[0] >= 60.0:
            self._hits.popleft()
        if len(self._hits) >= self.per_minute:
            wait = max(0.0, 60.0 - (now - self._hits[0]))
            if wait > 0:
                self.sleep(wait)
                now = self.clock()
                while self._hits and now - self._hits[0] >= 60.0:
                    self._hits.popleft()
        self._hits.append(now)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so bearer credentials cannot be redirected to another origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class BaseIntelProvider(ABC):
    """Common HTTP/cache/rate-limit/retry/budget behavior for intelligence providers."""

    provider_name = "provider"

    def __init__(self, config: ProviderConfig, *, cache: IntelCache | None = None,
                 rate_limiter: RateLimiter | None = None, sleep: Callable[[float], None] = time.sleep):
        config.validate()
        self.config = config
        self.cache = cache or IntelCache(self.provider_name, ttl_seconds=config.cache_ttl_seconds)
        self.rate_limiter = rate_limiter or RateLimiter(config.rate_limit_per_minute, sleep=sleep)
        self._sleep = sleep
        self.requests_made = 0
        self.cache_hits = 0
        self.retries = 0
        self.session_requests = 0
        self.session_limit: int | None = None
        self.last_request_url_sanitized = ""

    # -- session/request budget
    def begin_session(self, max_requests: int | None = None) -> None:
        self.session_limit = int(max_requests if max_requests is not None else self.config.max_requests_per_sync)
        self.session_requests = 0

    def end_session(self) -> None:
        self.session_limit = None

    def _check_budget(self) -> None:
        if self.session_limit is not None and self.session_requests >= self.session_limit:
            raise ProviderBudgetExceeded(f"request budget exhausted ({self.session_limit})")

    def _consume_budget(self) -> None:
        self.requests_made += 1
        if self.session_limit is not None:
            self.session_requests += 1

    @staticmethod
    def _safe_endpoint(base_url: str, path: str) -> str:
        if "://" in path or path.startswith("//"):
            raise ProviderValidationError("provider path must be relative")
        return base_url.rstrip("/") + "/" + path.lstrip("/")

    def request_json(self, method: str, path: str, *, params: dict[str, Any] | None = None,
                     body: Any = None, headers: dict[str, str] | None = None,
                     cache_namespace: str = "", cache_key_payload: Any = None,
                     use_cache: bool = True, max_bytes: int | None = None) -> dict[str, Any]:
        """JSON HTTP request with retry/backoff, 429 Retry-After, rate limiting, cache and size cap."""
        method = method.upper()
        url = self._safe_endpoint(self.config.base_url, path)
        if params:
            q = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
            if q:
                url += ("&" if "?" in url else "?") + q
        cache_key = IntelCache.key(self.provider_name, cache_namespace or f"{method}:{path}",
                                   {"url": url, "body": body, "transport": self.config.transport} if cache_key_payload is None else cache_key_payload)
        cacheable = bool(use_cache and (method == "GET" or cache_namespace))
        if cacheable:
            cached = self.cache.get(cache_key)
            if cached is not None:
                self.cache_hits += 1
                return cached
        self._check_budget()
        self.rate_limiter.acquire()
        req_headers = {"Accept": "application/json", "User-Agent": self.config.user_agent}
        if headers:
            req_headers.update({str(k): str(v) for k, v in headers.items() if str(k).lower() != "authorization"})
        if self.config.api_key:
            req_headers["Authorization"] = f"Bearer {self.config.api_key}"
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        attempts = int(self.config.max_retries) + 1
        last_error: Exception | None = None
        for attempt in range(attempts):
            self._check_budget()
            self._consume_budget()
            self.last_request_url_sanitized = urllib.parse.urlsplit(url)._replace(query="").geturl()
            req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
            opener = urllib.request.build_opener(_NoRedirect)
            started = time.monotonic()
            try:
                with opener.open(req, timeout=float(self.config.timeout_seconds)) as resp:
                    raw = resp.read(int(max_bytes or self.config.max_response_bytes) + 1)
                    if len(raw) > int(max_bytes or self.config.max_response_bytes):
                        raise ProviderValidationError("provider response exceeded max_response_bytes")
                    if "json" not in (resp.headers.get("Content-Type", "").lower()):
                        raise ProviderValidationError("provider response was not JSON")
                    parsed = json.loads(raw.decode("utf-8", "replace"))
                    if not isinstance(parsed, dict):
                        parsed = {"items": parsed}
                    if cacheable:
                        self.cache.set(cache_key, parsed)
                    return parsed
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                retry_after = 0.0
                try:
                    retry_after = float(exc.headers.get("Retry-After", "0") or 0)
                except Exception:
                    retry_after = 0.0
                detail = ""
                try:
                    detail = exc.read(800).decode("utf-8", "replace")
                except Exception:
                    detail = ""
                if status in (301, 302, 303, 307, 308):
                    raise ProviderValidationError(f"provider redirect refused (HTTP {status})") from exc
                if status in (401, 403):
                    raise ProviderAuthError(f"provider authentication failed (HTTP {status})") from exc
                if status == 404:
                    raise ProviderNotFound(f"provider resource not found (HTTP 404)") from exc
                if status == 400:
                    raise ProviderValidationError(f"provider rejected request (HTTP 400): {detail[:200]}") from exc
                if status == 429 or 500 <= status <= 599:
                    last_error = ProviderRateLimitError("provider rate limited (HTTP 429)") if status == 429 else ProviderUnavailable(f"provider unavailable (HTTP {status})")
                    if attempt + 1 < attempts:
                        delay = min(30.0, max(retry_after, float(self.config.backoff_seconds) * (2 ** attempt)))
                        self.retries += 1
                        self._sleep(delay)
                        continue
                    raise last_error from exc
                raise ProviderValidationError(f"provider returned HTTP {status}") from exc
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                last_error = ProviderUnavailable(f"provider request failed: {type(exc).__name__}")
                if attempt + 1 < attempts:
                    self.retries += 1
                    self._sleep(min(30.0, float(self.config.backoff_seconds) * (2 ** attempt)))
                    continue
                raise last_error from exc
        raise last_error or ProviderUnavailable("provider request failed")

    @abstractmethod
    def call_tool(self, tool: str, arguments: dict[str, Any] | None = None, *,
                  use_cache: bool = True) -> dict[str, Any]:
        ...

    @abstractmethod
    def health_check(self) -> dict[str, Any]:
        ...
