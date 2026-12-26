"""LLM client used by the run engine and report generator.

Every provider path is a live JSON-schema-constrained chat call. Secrets are only
resolved in memory for outbound authentication and are never logged, returned or
included in errors. There is no simulated/offline response path.
"""
from __future__ import annotations

import copy
import json
import math
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

import httpx

from .config import KEY_REQUIRED_PROVIDERS, AppConfig, LLMConfig
from .llm_billing import estimate_usage_cost

HTTP_PROVIDERS = frozenset({"ollama", "openai", "opencode-go", "openai-compatible", "anthropic"})


def _is_google_gemini_base_url(url: str) -> bool:
    """Return True for Google AI Studio/Gemini's OpenAI-compatible endpoint."""
    try:
        host = (urlsplit(str(url or "")).hostname or "").lower()
    except Exception:
        return False
    return host == "generativelanguage.googleapis.com"


def _is_openrouter_base_url(url: str) -> bool:
    try:
        host = (urlsplit(str(url or "")).hostname or "").lower()
    except Exception:
        return False
    return host == "openrouter.ai" or host.endswith(".openrouter.ai")


def _is_opencode_go_base_url(url: str) -> bool:
    try:
        parts = urlsplit(str(url or ""))
        host = (parts.hostname or "").lower()
        return host == "opencode.ai" and "/zen/go" in (parts.path or "")
    except Exception:
        return False


def _openai_reasoning_effort(base_url: str, configured: str | None = "auto") -> str | None:
    """Return reasoning_effort to send for an OpenAI-compatible endpoint (None = omit)."""
    value = str(configured or "auto").strip().lower() or "auto"
    if value != "auto":
        return None if value == "omit" else value
    if _is_google_gemini_base_url(base_url):
        return "low"
    if _is_opencode_go_base_url(base_url):
        # OpenCode Go reasoning models (e.g. deepseek-v4.1-flash) otherwise default to a
        # very large hidden reasoning budget that consumes max_tokens, returning empty/truncated
        # content and retrying slowly. "none" is supported by the endpoint and keeps the visible
        # JSON answer (which already carries thought/planReview fields) within budget.
        return "none"
    # Omitting the field lets the provider/model use its native default reasoning budget
    # instead of guessing a value the endpoint may reject.
    return None


class LLMError(Exception):
    """Raised when the configured LLM cannot be reached or returns unusable output."""


class RetryableLLMError(LLMError):
    """Transient provider failure (timeout, connection error, rate limit, 5xx)."""

    def __init__(self, message: str, *, retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


class LLMCancelled(LLMError):
    """The caller cancelled the LLM call (e.g. the operator stopped the run)."""


class LLMOutputError(LLMError):
    """Provider replied, but the model content was empty, truncated or not valid JSON."""

    def __init__(self, message: str, *, truncated: bool = False,
                 finish_reason: str | None = None):
        super().__init__(message)
        self.truncated = truncated
        self.finish_reason = finish_reason


def _retryable_status(status_code: int) -> bool:
    return status_code in (408, 409, 425, 429) or status_code >= 500


MAX_RETRY_DELAY_SECONDS = 60.0


def _parse_retry_after(value: Any) -> float | None:
    """Parse an HTTP Retry-After value (delta seconds or HTTP-date)."""
    if value is None:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
        if math.isfinite(seconds):
            return max(0.0, seconds)
        return None
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(raw)
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
    except Exception:
        return None


def _retry_after_from_mapping(mapping: Any) -> float | None:
    if mapping is None:
        return None
    try:
        items = list(mapping.items())
    except Exception:
        return None
    lowered = {str(k).lower(): v for k, v in items}
    for key in ("retry-after", "retry_after", "retry_after_seconds"):
        if key in lowered:
            seconds = _parse_retry_after(lowered.get(key))
            if seconds is not None:
                return seconds
    return None


def _extract_retry_after(resp: Any) -> float | None:
    """Return provider-requested retry delay from headers or an OpenRouter-style body."""
    try:
        seconds = _retry_after_from_mapping(getattr(resp, "headers", None))
        if seconds is not None:
            return seconds
    except Exception:
        pass
    try:
        body = resp.json()
    except Exception:
        return None
    if not isinstance(body, dict):
        return None
    candidates: list[Any] = [body]
    err = body.get("error")
    if isinstance(err, dict):
        candidates.append(err)
        metadata = err.get("metadata")
        if isinstance(metadata, dict):
            candidates.append(metadata)
            candidates.append(metadata.get("headers"))
    for candidate in candidates:
        seconds = _retry_after_from_mapping(candidate)
        if seconds is not None:
            return seconds
    return None


def _retry_delay(failure_number: int, base_backoff_seconds: float,
                 retry_after_seconds: float | None = None,
                 max_delay_seconds: float = MAX_RETRY_DELAY_SECONDS) -> float:
    """Exponential backoff (base * 2^(n-1)), honoring Retry-After as a minimum, capped."""
    attempt = max(1, int(failure_number))
    base = max(0.0, float(base_backoff_seconds or 0.0))
    cap = max(0.0, float(max_delay_seconds))
    exponential = min(cap, base * (2 ** (attempt - 1)))
    if retry_after_seconds is not None:
        try:
            requested = float(retry_after_seconds)
        except (TypeError, ValueError):
            requested = 0.0
        if math.isfinite(requested) and requested > 0:
            return min(cap, max(exponential, requested))
    return exponential


def _is_truncated_finish_reason(reason: Any) -> bool:
    return str(reason or "").strip().lower() in (
        "length", "max_tokens", "max_output_tokens", "model_context_window_exceeded",
    )


def _repair_system_prompt(system: str, exc: LLMOutputError) -> str:
    if exc.truncated:
        reason = (
            "The previous reply was cut off at the output token limit before the JSON object closed. "
            "Make the JSON much more compact: shorten every string value, include only the most "
            "essential items, omit optional or empty arrays, and do not repeat data that is already "
            "present in the input."
        )
    else:
        reason = "The previous reply was not valid JSON."
    return (
        f"{system}\n\nCORRECTION: {reason} Return ONLY one complete, compact JSON object "
        "matching the schema: properly escape quotes and newlines inside strings, emit no "
        "markdown fences or extra prose, and keep any 'thought' text to one short sentence. "
        "Close every string, array and object."
    )


@dataclass
class LLMResult:
    data: dict[str, Any]
    provider: str
    model: str
    duration_ms: int
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    reasoning_tokens: int | None = None
    cached_tokens: int | None = None
    cost_usd: float | None = None
    cost_source: str = "none"
    list_cost_usd: float | None = None
    allowance_usd: float | None = None
    billing_source: str | None = None
    currency: str = "USD"
    raw_usage: dict[str, Any] = field(default_factory=dict)
    pricing: dict[str, Any] = field(default_factory=dict)

    def usage(self) -> dict[str, int | None]:
        return {
            "promptTokens": self.prompt_tokens,
            "completionTokens": self.completion_tokens,
            "totalTokens": self.total_tokens,
        }

    def cost_metadata(self) -> dict[str, Any]:
        return {
            "costUsd": self.cost_usd,
            "costSource": self.cost_source,
            "currency": self.currency,
            "listCostUsd": self.list_cost_usd,
            "allowanceUsd": self.allowance_usd,
            "billingSource": self.billing_source,
            "pricing": self.pricing,
        }

    def metadata(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "durationMs": self.duration_ms,
            "usage": self.usage(),
            "cost": self.cost_metadata(),
            "reasoningTokens": self.reasoning_tokens,
            "cachedTokens": self.cached_tokens,
        }

    def billing_record(self) -> dict[str, Any]:
        """Normalized usage/cost record ready for the database."""
        return {
            "provider": self.provider,
            "model": self.model,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "reasoning_tokens": self.reasoning_tokens,
            "cached_tokens": self.cached_tokens,
            "cost_usd": self.cost_usd,
            "cost_source": self.cost_source,
            "list_cost_usd": self.list_cost_usd,
            "allowance_usd": self.allowance_usd,
            "billing_source": self.billing_source,
            "currency": self.currency,
            "raw_usage": self.raw_usage,
            "pricing": self.pricing,
        }


_SECRET_PATTERNS = (
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{6,}"),
    re.compile(r"\b(?:oc_sk|sk|rk|pk)-[A-Za-z0-9._-]{6,}"),
)


def redact_text(text: Any, secret: str | None = None) -> str:
    """Remove configured credentials and common token shapes from error/output text."""
    out = str(text or "")
    if secret:
        out = out.replace(secret, "[redacted]")
        stripped = secret.strip()
        if stripped and stripped != secret:
            out = out.replace(stripped, "[redacted]")
    for pattern in _SECRET_PATTERNS:
        out = pattern.sub(lambda m: (m.group(1) if m.lastindex else "") + "[redacted]", out)
    return out


def _json_from_text(text: str, *, provider: str, model: str, truncated: bool = False,
                    finish_reason: str | None = None) -> dict[str, Any]:
    raw = (text or "").strip()
    if not raw:
        raise LLMOutputError(
            f"{provider} model '{model}' returned empty content.",
            truncated=truncated, finish_reason=finish_reason,
        )
    candidates = [raw]
    fenced = re.search(r"```(?:json)?\s*(.*?)```", raw, re.S | re.I)
    if fenced:
        candidates.append(fenced.group(1).strip())
    first, last = raw.find("{"), raw.rfind("}")
    if first != -1 and last > first:
        candidates.append(raw[first:last + 1])
    last_err: Exception | None = None
    for candidate in candidates:
        try:
            value = json.loads(candidate)
        except Exception as exc:  # try next extraction shape
            last_err = exc
            continue
        if isinstance(value, dict):
            return value
        last_err = ValueError("top-level JSON value is not an object")
    snippet = raw[:220].replace("\n", " ")
    detail = type(last_err).__name__ if last_err else "parse error"
    if truncated:
        detail += f"; response truncated at output limit (finish_reason={finish_reason or 'length'})"
    raise LLMOutputError(
        f"{provider} model '{model}' returned invalid JSON ({detail}): {snippet}",
        truncated=truncated, finish_reason=finish_reason,
    )


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value) if value is not None else None
    except Exception:
        return None


def _float_or_none(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except Exception:
        return None
    if number != number or number in (float("inf"), float("-inf")):
        return None
    return number


def _emit_usage(sink: Callable[[dict[str, Any]], None] | None, usage: dict[str, Any]) -> None:
    """Record a single provider response's usage; telemetry must never break the call."""
    if sink is None:
        return
    try:
        sink(usage)
    except Exception:
        pass


def _usage_meta(*, provider: str, model: str, prompt_tokens: int | None,
                completion_tokens: int | None, total_tokens: int | None,
                reasoning_tokens: int | None = None, cached_tokens: int | None = None,
                raw_usage: dict[str, Any] | None = None,
                explicit_cost: float | None = None, explicit_source: str | None = None,
                list_cost_usd: float | None = None, allowance_usd: float | None = None,
                billing_source: str | None = None,
                pricing: dict[str, Any] | None = None) -> dict[str, Any]:
    raw = raw_usage if isinstance(raw_usage, dict) else {}
    pricing_info = dict(pricing or {})
    cost_usd = explicit_cost
    cost_source = explicit_source
    if cost_usd is None and cost_source is None:
        cost_usd, cost_source, pricing_info = estimate_usage_cost(
            provider, model, prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens, cached_tokens=cached_tokens,
            reasoning_tokens=reasoning_tokens,
        )
    if cost_source is None:
        cost_source = "none" if cost_usd is None else "estimated"
    return {
        "provider": provider, "model": model,
        "prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens,
        "total_tokens": total_tokens, "reasoning_tokens": reasoning_tokens,
        "cached_tokens": cached_tokens, "cost_usd": cost_usd,
        "cost_source": cost_source, "list_cost_usd": list_cost_usd,
        "allowance_usd": allowance_usd, "billing_source": billing_source,
        "currency": "USD", "raw_usage": raw, "pricing": pricing_info,
    }


def _openai_usage_meta(provider: str, model: str, usage_obj: Any) -> dict[str, Any]:
    usage = usage_obj if isinstance(usage_obj, dict) else {}
    pt = _int_or_none(usage.get("prompt_tokens"))
    ct = _int_or_none(usage.get("completion_tokens"))
    tt = _int_or_none(usage.get("total_tokens"))
    if tt is None and (pt is not None or ct is not None):
        tt = (pt or 0) + (ct or 0)
    in_details = usage.get("prompt_tokens_details") if isinstance(usage.get("prompt_tokens_details"), dict) else {}
    out_details = usage.get("completion_tokens_details") if isinstance(usage.get("completion_tokens_details"), dict) else {}
    cached = _int_or_none(in_details.get("cached_tokens"))
    reasoning = _int_or_none(out_details.get("reasoning_tokens"))
    oc = usage.get("opencode") if isinstance(usage.get("opencode"), dict) else None
    billing_source = None
    list_cost = None
    allowance = None
    if oc is not None:
        billing_source = str(oc.get("billing_source")) if oc.get("billing_source") is not None else None
        list_cost = _float_or_none(oc.get("list_cost"))
        allowance = _float_or_none(oc.get("allowance"))
        oc_tokens = oc.get("tokens") if isinstance(oc.get("tokens"), dict) else {}
        if cached is None:
            cached = _int_or_none(oc_tokens.get("cache_read"))
        if reasoning is None:
            reasoning = _int_or_none(oc_tokens.get("reasoning"))
        if pt is None:
            pt = _int_or_none(oc_tokens.get("input"))
        if ct is None:
            ct = _int_or_none(oc_tokens.get("output"))
        if tt is None and (pt is not None or ct is not None):
            tt = (pt or 0) + (ct or 0)
    api_cost = _float_or_none(usage.get("cost"))
    if api_cost is None:
        api_cost = _float_or_none(usage.get("total_cost"))

    explicit_cost: float | None = None
    explicit_source: str | None = None
    if list_cost is not None:
        explicit_cost, explicit_source = list_cost, "vendor_api"
    elif api_cost is not None and str(billing_source or "").lower() != "go":
        explicit_cost, explicit_source = api_cost, "vendor_api"
    elif api_cost is not None and api_cost > 0:
        explicit_cost, explicit_source = api_cost, "vendor_api"

    return _usage_meta(
        provider=provider, model=model, prompt_tokens=pt, completion_tokens=ct,
        total_tokens=tt, reasoning_tokens=reasoning, cached_tokens=cached,
        raw_usage=usage, explicit_cost=explicit_cost, explicit_source=explicit_source,
        list_cost_usd=list_cost, allowance_usd=allowance, billing_source=billing_source,
    )


def _strict_codex_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Codex strict output schemas require closed objects and complete properties."""
    out = copy.deepcopy(schema)

    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            props = node.get("properties")
            if isinstance(props, dict):
                props = {k: walk(v) for k, v in props.items()}
                if not props:
                    props = {"result": {"type": "string"}}
                node["properties"] = props
                node["additionalProperties"] = False
                node["required"] = list(props.keys())
            if node.get("type") == "object" and "properties" not in node:
                node["properties"] = {"result": {"type": "string"}}
                node["additionalProperties"] = False
                node["required"] = ["result"]
            if isinstance(node.get("items"), dict):
                node["items"] = walk(node["items"])
            for key in ("anyOf", "oneOf", "allOf"):
                if isinstance(node.get(key), list):
                    node[key] = [walk(x) for x in node[key]]
            if isinstance(node.get("definitions"), dict):
                node["definitions"] = {k: walk(v) for k, v in node["definitions"].items()}
            if isinstance(node.get("$defs"), dict):
                node["$defs"] = {k: walk(v) for k, v in node["$defs"].items()}
        elif isinstance(node, list):
            return [walk(x) for x in node]
        return node

    walked = walk(out)
    if isinstance(walked, dict):
        walked["additionalProperties"] = False
        if isinstance(walked.get("properties"), dict):
            walked["required"] = list(walked["properties"].keys())
    return walked


CLIENT_USER_AGENT = "RedTeamHarness/0.1 (agentic-redteam)"


class LLMClient:
    def __init__(self, config: AppConfig):
        self.config = config
        self.llm: LLMConfig = config.llm
        self.provider = self.llm.provider
        self._api_key: str | None = config.llm_api_key()
        # OpenCode Go routes/caches requests per conversation via x-opencode-session.
        self._session_id = f"rt-{secrets.token_hex(16)}"

    def _uses_opencode_go_routing(self) -> bool:
        if self.provider == "opencode-go":
            return True
        try:
            parts = urlsplit(self.llm.baseUrl)
        except Exception:
            return False
        return (parts.hostname or "").lower() == "opencode.ai" and "/go/" in (parts.path or "")

    def _request_headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": CLIENT_USER_AGENT,
        }
        if self._uses_opencode_go_routing():
            headers["x-opencode-session"] = self._session_id
        return headers

    def __repr__(self) -> str:  # never include credentials
        return f"LLMClient(provider={self.provider!r}, model={self.llm.model!r})"

    # ------------------------------------------------------------------ readiness
    def _ready(self) -> None:
        if self.provider not in HTTP_PROVIDERS and self.provider != "codex":
            raise LLMError(f"Unsupported LLM provider '{self.provider}'.")
        if self.provider == "codex":
            if shutil.which("codex") is None:
                raise LLMError("Codex LLM provider selected but the 'codex' CLI was not found on PATH.")
            return
        if not self.llm.baseUrl:
            raise LLMError(f"LLM provider '{self.provider}' requires llm.baseUrl.")
        if not self.llm.model:
            raise LLMError(f"LLM provider '{self.provider}' requires llm.model.")
        if self.provider in KEY_REQUIRED_PROVIDERS and not self._api_key:
            raise LLMError(
                f"LLM API key is not configured for provider '{self.provider}' "
                f"(checked {self.llm.apiKeyFile or 'no key file'} and environment variable "
                f"{self.llm.apiKeyEnv or 'none'})."
            )

    def safe_error(self, exc: BaseException | str) -> str:
        return redact_text(str(exc), self._api_key)[:900]

    def ensure_ready(self) -> None:
        """Validate local readiness (provider, CLI, endpoint, key) without contacting the model."""
        self._ready()

    # ------------------------------------------------------------------ public call
    def chat_json(self, *, system: str, user: str, schema: dict[str, Any],
                  schema_name: str = "response", max_tokens: int = 2000,
                  temperature: float = 0.2,
                  usage_sink: Callable[[dict[str, Any]], None] | None = None,
                  cancel: Callable[[], bool] | None = None) -> LLMResult:
        """Run one schema-constrained chat call.

        When ``cancel`` is supplied the synchronous provider call runs on a daemon worker
        thread and this method polls it, raising :class:`LLMCancelled` promptly if ``cancel()``
        becomes true. This keeps Stop responsive even while a slow/retrying provider call is
        in flight; the abandoned worker cannot mutate agent state because the agent loop
        checks cancellation before executing any tool actions.
        """
        if cancel is None:
            return self._chat_json_sync(
                system=system, user=user, schema=schema, schema_name=schema_name,
                max_tokens=max_tokens, temperature=temperature, usage_sink=usage_sink,
            )
        if cancel():
            raise LLMCancelled("LLM call cancelled before starting.")
        done = threading.Event()
        box: dict[str, Any] = {}

        def _worker() -> None:
            try:
                box["result"] = self._chat_json_sync(
                    system=system, user=user, schema=schema, schema_name=schema_name,
                    max_tokens=max_tokens, temperature=temperature, usage_sink=usage_sink,
                )
            except BaseException as exc:  # noqa: BLE001 - re-raised on the caller thread
                box["error"] = exc
            finally:
                done.set()

        threading.Thread(target=_worker, name="llm-call", daemon=True).start()
        while not done.wait(0.15):
            if cancel():
                raise LLMCancelled("LLM call cancelled by operator.")
        if "error" in box:
            raise box["error"]
        return box["result"]

    def _chat_json_sync(self, *, system: str, user: str, schema: dict[str, Any],
                        schema_name: str = "response", max_tokens: int = 2000,
                        temperature: float = 0.2,
                        usage_sink: Callable[[dict[str, Any]], None] | None = None) -> LLMResult:
        self._ready()
        started = time.monotonic()
        attempts = max(1, int(getattr(self.llm, "maxRetries", 0) or 0) + 1)
        output_attempts = 2  # initial answer + one correction after malformed/truncated JSON
        backoff = max(0.0, float(getattr(self.llm, "retryBackoffSeconds", 1.0) or 0.0))
        data: dict[str, Any] | None = None
        usage: dict[str, Any] = {}
        transport_failures = 0
        output_failures = 0
        empty_failures = 0
        empty_attempts = max(2, attempts)
        attempt_system = system
        while data is None:
            try:
                if self.provider == "ollama":
                    data, usage = self._call_ollama(system=attempt_system, user=user, schema=schema,
                                                    max_tokens=max_tokens, temperature=temperature,
                                                    usage_sink=usage_sink)
                elif self.provider in ("openai", "opencode-go", "openai-compatible"):
                    data, usage = self._call_openai(system=attempt_system, user=user, schema=schema,
                                                    schema_name=schema_name, max_tokens=max_tokens,
                                                    temperature=temperature, usage_sink=usage_sink)
                elif self.provider == "anthropic":
                    data, usage = self._call_anthropic(system=attempt_system, user=user, schema=schema,
                                                       schema_name=schema_name, max_tokens=max_tokens,
                                                       temperature=temperature, usage_sink=usage_sink)
                elif self.provider == "codex":
                    data, usage = self._call_codex(system=attempt_system, user=user, schema=schema,
                                                   schema_name=schema_name, usage_sink=usage_sink)
                else:  # pragma: no cover - guarded by _ready
                    raise LLMError(f"Unsupported LLM provider '{self.provider}'.")
            except RetryableLLMError as exc:
                transport_failures += 1
                if transport_failures >= attempts:
                    raise LLMError(self.safe_error(exc)) from None
                delay = _retry_delay(
                    transport_failures, backoff, getattr(exc, "retry_after", None)
                )
                if delay > 0:
                    time.sleep(delay)
            except LLMOutputError as exc:
                # Empty provider responses are usually transient (upstream hiccup / safety
                # buffer). Retry them with backoff instead of failing the agent on the first hit.
                text_lower = str(exc).lower()
                if ("empty message content" in text_lower or "returned empty content" in text_lower
                        or "empty text content" in text_lower):
                    empty_failures += 1
                    if empty_failures < empty_attempts:
                        delay = max(0.0, backoff) * empty_failures
                        if delay > 0:
                            time.sleep(delay)
                        continue
                output_failures += 1
                if output_failures >= output_attempts:
                    # Keep the structured error (still an LLMError) so callers can distinguish
                    # truncation from malformed JSON and choose a compact fallback schema.
                    raise LLMOutputError(
                        self.safe_error(exc),
                        truncated=exc.truncated, finish_reason=exc.finish_reason,
                    ) from None
                attempt_system = _repair_system_prompt(system, exc)
            except LLMError as exc:
                raise LLMError(self.safe_error(exc)) from None
            except Exception as exc:
                raise LLMError(self.safe_error(f"{type(exc).__name__}: {exc}")) from None
        if data is None:
            raise LLMError(f"{self.provider} returned no response.")
        duration_ms = int((time.monotonic() - started) * 1000)
        model = self.llm.model or ("codex-default" if self.provider == "codex" else "")
        return LLMResult(
            data=data,
            provider=self.provider,
            model=model,
            duration_ms=duration_ms,
            prompt_tokens=usage.get("prompt_tokens"),
            completion_tokens=usage.get("completion_tokens"),
            total_tokens=usage.get("total_tokens"),
            reasoning_tokens=usage.get("reasoning_tokens"),
            cached_tokens=usage.get("cached_tokens"),
            cost_usd=usage.get("cost_usd"),
            cost_source=str(usage.get("cost_source") or "none"),
            list_cost_usd=usage.get("list_cost_usd"),
            allowance_usd=usage.get("allowance_usd"),
            billing_source=usage.get("billing_source"),
            currency=str(usage.get("currency") or "USD"),
            raw_usage=dict(usage.get("raw_usage") or {}),
            pricing=dict(usage.get("pricing") or {}),
        )

    # ------------------------------------------------------------------ providers
    def _client(self) -> httpx.Client:
        timeout = float(self.llm.timeoutSeconds or 120.0)
        return httpx.Client(
            timeout=httpx.Timeout(timeout, connect=min(15.0, timeout)),
            trust_env=False,
            follow_redirects=False,
        )

    @staticmethod
    def _http_error_text(resp: httpx.Response, secret: str | None) -> str:
        text = ""
        try:
            text = resp.text[:700]
        except Exception:
            text = ""
        return redact_text(f"HTTP {resp.status_code}: {text or resp.reason_phrase}", secret)

    def _raise_http_error(self, resp: httpx.Response, prefix: str) -> None:
        text = f"{prefix} — {self._http_error_text(resp, self._api_key)}"
        if _retryable_status(resp.status_code):
            raise RetryableLLMError(text, retry_after=_extract_retry_after(resp))
        raise LLMError(text)

    def _call_ollama(self, *, system: str, user: str, schema: dict[str, Any],
                     max_tokens: int, temperature: float,
                     usage_sink: Callable[[dict[str, Any]], None] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        base = self.llm.baseUrl.rstrip("/")
        if base.endswith("/api/chat"):
            url = base
        elif base.endswith("/api"):
            url = base + "/chat"
        else:
            url = base + "/api/chat"
        payload: dict[str, Any] = {
            "model": self.llm.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
            "think": False,
            "format": schema,
            "options": {
                "temperature": float(temperature),
                "num_predict": int(max_tokens),
                "num_ctx": 32768,
            },
        }
        try:
            with self._client() as client:
                resp = client.post(url, json=payload)
        except httpx.TimeoutException:
            raise RetryableLLMError(f"Ollama request to {url} timed out after {self.llm.timeoutSeconds:g}s.") from None
        except httpx.HTTPError as exc:
            raise RetryableLLMError(redact_text(f"Ollama request to {url} failed: {type(exc).__name__}: {exc}", self._api_key)) from None
        if resp.status_code >= 400:
            self._raise_http_error(resp, f"Ollama at {url} failed")
        try:
            body = resp.json()
        except Exception:
            raise LLMError(f"Ollama at {url} returned a non-JSON HTTP response.") from None
        if not isinstance(body, dict):
            raise LLMError("Ollama response was not a JSON object.")
        if body.get("error"):
            raise LLMError(f"Ollama error: {redact_text(body['error'], self._api_key)[:500]}")
        prompt_tokens = _int_or_none(body.get("prompt_eval_count"))
        completion_tokens = _int_or_none(body.get("eval_count"))
        total = ((prompt_tokens or 0) + (completion_tokens or 0)
                 if (prompt_tokens is not None or completion_tokens is not None) else None)
        usage_meta = _usage_meta(
            provider="ollama", model=self.llm.model,
            prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
            total_tokens=total, raw_usage={
                "prompt_eval_count": body.get("prompt_eval_count"),
                "eval_count": body.get("eval_count"),
                "done_reason": body.get("done_reason") or body.get("stop_reason"),
            },
        )
        _emit_usage(usage_sink, usage_meta)
        message = body.get("message") if isinstance(body.get("message"), dict) else {}
        content = message.get("content")
        finish_reason_raw = body.get("done_reason") or body.get("stop_reason")
        finish_reason = str(finish_reason_raw) if finish_reason_raw is not None else None
        truncated = _is_truncated_finish_reason(finish_reason)
        if not isinstance(content, str) or not content.strip():
            raise LLMOutputError(
                f"Ollama model '{self.llm.model}' returned empty message.content "
                "(check that the model supports structured output with think disabled).",
                truncated=truncated, finish_reason=finish_reason,
            )
        data = _json_from_text(content, provider="Ollama", model=self.llm.model,
                               truncated=truncated, finish_reason=finish_reason)
        return data, usage_meta

    def _call_openai(self, *, system: str, user: str, schema: dict[str, Any], schema_name: str,
                     max_tokens: int, temperature: float,
                     usage_sink: Callable[[dict[str, Any]], None] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        base = self.llm.baseUrl.rstrip("/")
        url = base if base.endswith("/chat/completions") else base + "/chat/completions"
        schema_note = (
            f"\n\nReturn ONLY one JSON object for schema '{schema_name}' matching this JSON Schema "
            f"(no markdown fences, no prose):\n{json.dumps(schema, ensure_ascii=False)}"
        )
        payload: dict[str, Any] = {
            "model": self.llm.model,
            "messages": [
                {"role": "system", "content": system + schema_note},
                {"role": "user", "content": user},
            ],
            "temperature": float(temperature),
            "max_tokens": int(max_tokens),
            "stream": False,
            "response_format": {"type": "json_object"},
        }
        # `reasoning_effort` is understood by OpenAI-style gateways; Ollama's
        # non-standard `think` field is rejected by some of them, so it is only
        # sent on the native Ollama path. Auto omits it for OpenRouter (some models
        # require reasoning), uses low for Gemini (none is rejected on Gemini 3.x),
        # and keeps none for other OpenAI-compatible endpoints.
        effort = _openai_reasoning_effort(
            self.llm.baseUrl, getattr(self.llm, "reasoningEffort", "auto")
        )
        if effort is not None:
            payload["reasoning_effort"] = effort
        headers = {"Authorization": f"Bearer {self._api_key}", **self._request_headers()}
        try:
            with self._client() as client:
                resp = client.post(url, json=payload, headers=headers)
        except httpx.TimeoutException:
            raise RetryableLLMError(f"{self.provider} request to {url} timed out after {self.llm.timeoutSeconds:g}s.") from None
        except httpx.HTTPError as exc:
            raise RetryableLLMError(redact_text(f"{self.provider} request to {url} failed: {type(exc).__name__}: {exc}", self._api_key)) from None
        if resp.status_code >= 400:
            self._raise_http_error(resp, f"{self.provider} at {url} failed")
        try:
            body = resp.json()
        except Exception:
            raise LLMError(f"{self.provider} at {url} returned a non-JSON HTTP response.") from None
        if not isinstance(body, dict):
            raise LLMError(f"{self.provider} response was not a JSON object.")
        if body.get("error"):
            raise LLMError(f"{self.provider} error: {redact_text(body['error'], self._api_key)[:500]}")
        usage_meta = _openai_usage_meta(self.provider, self.llm.model, body.get("usage"))
        _emit_usage(usage_sink, usage_meta)
        choices = body.get("choices")
        content: Any = None
        finish_reason: str | None = None
        if isinstance(choices, list) and choices:
            choice = choices[0] if isinstance(choices[0], dict) else None
            if choice is not None:
                fr = choice.get("finish_reason")
                finish_reason = str(fr) if fr is not None else None
                msg = choice.get("message")
                if isinstance(msg, dict):
                    content = msg.get("content")
                    if isinstance(content, list):
                        content = "".join(
                            str(part.get("text") or "") for part in content if isinstance(part, dict)
                        )
        truncated = _is_truncated_finish_reason(finish_reason)
        if not isinstance(content, str) or not content.strip():
            raise LLMOutputError(
                f"{self.provider} model '{self.llm.model}' returned empty message content.",
                truncated=truncated, finish_reason=finish_reason,
            )
        data = _json_from_text(content, provider=self.provider, model=self.llm.model,
                               truncated=truncated, finish_reason=finish_reason)
        return data, usage_meta

    def _call_anthropic(self, *, system: str, user: str, schema: dict[str, Any], schema_name: str,
                        max_tokens: int, temperature: float,
                        usage_sink: Callable[[dict[str, Any]], None] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        base = self.llm.baseUrl.rstrip("/")
        url = base if base.endswith("/messages") else base + "/messages"
        schema_note = (
            f"\n\nReturn ONLY one JSON object for schema '{schema_name}' matching this JSON Schema "
            f"(no markdown fences, no prose):\n{json.dumps(schema, ensure_ascii=False)}"
        )
        payload: dict[str, Any] = {
            "model": self.llm.model,
            "max_tokens": int(max_tokens),
            "temperature": float(temperature),
            "system": system + schema_note,
            "messages": [{"role": "user", "content": user}],
        }
        headers = {
            "x-api-key": str(self._api_key or ""),
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            with self._client() as client:
                resp = client.post(url, json=payload, headers=headers)
        except httpx.TimeoutException:
            raise RetryableLLMError(f"Anthropic request to {url} timed out after {self.llm.timeoutSeconds:g}s.") from None
        except httpx.HTTPError as exc:
            raise RetryableLLMError(redact_text(f"Anthropic request to {url} failed: {type(exc).__name__}: {exc}", self._api_key)) from None
        if resp.status_code >= 400:
            self._raise_http_error(resp, f"Anthropic at {url} failed")
        try:
            body = resp.json()
        except Exception:
            raise LLMError(f"Anthropic at {url} returned a non-JSON HTTP response.") from None
        if not isinstance(body, dict):
            raise LLMError("Anthropic response was not a JSON object.")
        if body.get("error"):
            raise LLMError(f"Anthropic error: {redact_text(body['error'], self._api_key)[:500]}")
        usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
        raw_input = _int_or_none(usage.get("input_tokens"))
        output_tokens = _int_or_none(usage.get("output_tokens"))
        cache_read = _int_or_none(usage.get("cache_read_input_tokens"))
        cache_create = _int_or_none(usage.get("cache_creation_input_tokens"))
        prompt_tokens = ((raw_input or 0) + (cache_read or 0) + (cache_create or 0)
                         if any(v is not None for v in (raw_input, cache_read, cache_create)) else None)
        total_tokens = ((prompt_tokens or 0) + (output_tokens or 0)
                        if (prompt_tokens is not None or output_tokens is not None) else None)
        usage_meta = _usage_meta(
            provider="anthropic", model=self.llm.model,
            prompt_tokens=prompt_tokens, completion_tokens=output_tokens,
            total_tokens=total_tokens, cached_tokens=cache_read, raw_usage=usage,
        )
        _emit_usage(usage_sink, usage_meta)
        blocks = body.get("content")
        text = ""
        if isinstance(blocks, list):
            text = "".join(
                str(b.get("text") or "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"
            )
        stop_reason_raw = body.get("stop_reason")
        finish_reason = str(stop_reason_raw) if stop_reason_raw is not None else None
        truncated = _is_truncated_finish_reason(finish_reason)
        if not text.strip():
            raise LLMOutputError(
                f"Anthropic model '{self.llm.model}' returned empty text content.",
                truncated=truncated, finish_reason=finish_reason,
            )
        data = _json_from_text(text, provider="Anthropic", model=self.llm.model,
                               truncated=truncated, finish_reason=finish_reason)
        return data, usage_meta

    def _call_codex(self, *, system: str, user: str, schema: dict[str, Any],
                    schema_name: str,
                    usage_sink: Callable[[dict[str, Any]], None] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        binary = shutil.which("codex")
        if not binary:
            raise LLMError("Codex CLI was not found on PATH.")
        schema_out = _strict_codex_schema(schema)
        prompt = (
            f"{system}\n\n"
            f"Return only the JSON object for schema '{schema_name}'.\n\n{user}"
        )
        with tempfile.TemporaryDirectory(prefix="redteam-codex-") as td:
            schema_path = Path(td) / "schema.json"
            out_path = Path(td) / "out.json"
            schema_path.write_text(json.dumps(schema_out, ensure_ascii=False), encoding="utf-8")
            cmd = [
                binary, "exec", "--skip-git-repo-check", "--sandbox", "read-only",
                "--output-schema", str(schema_path), "-o", str(out_path),
            ]
            if self.llm.model:
                cmd += ["-m", self.llm.model]
            cmd.append(prompt)
            try:
                proc = subprocess.run(
                    cmd, cwd=td, capture_output=True, text=True, encoding="utf-8", errors="replace",
                    timeout=float(self.llm.timeoutSeconds or 120.0),
                )
            except subprocess.TimeoutExpired:
                raise RetryableLLMError(f"Codex CLI timed out after {self.llm.timeoutSeconds:g}s.") from None
            except OSError as exc:
                raise RetryableLLMError(redact_text(f"Could not execute Codex CLI: {exc}", self._api_key)) from None
            if proc.returncode != 0:
                detail = redact_text((proc.stderr or proc.stdout or "").strip()[-600:], self._api_key)
                raise LLMError(f"Codex CLI exited with status {proc.returncode}: {detail or 'no error output'}")
            if not out_path.is_file():
                raise LLMError("Codex CLI finished without writing an output file.")
            text = out_path.read_text(encoding="utf-8", errors="replace")
        model = self.llm.model or "codex-default"
        usage_meta = _usage_meta(provider="codex", model=model, prompt_tokens=None,
                                 completion_tokens=None, total_tokens=None, raw_usage={})
        _emit_usage(usage_sink, usage_meta)
        data = _json_from_text(text, provider="Codex", model=model)
        return data, usage_meta


def test_connection(config: AppConfig,
                    usage_sink: Callable[[dict[str, Any]], None] | None = None) -> dict[str, Any]:
    """Run a live schema-constrained round trip against the configured LLM."""
    llm = config.llm_public()
    schema = {
        "type": "object",
        "properties": {
            "ok": {"type": "boolean"},
            "message": {"type": "string"},
        },
        "required": ["ok", "message"],
        "additionalProperties": False,
    }
    started = time.monotonic()
    try:
        client = LLMClient(config)
        result = client.chat_json(
            system=(
                "You are verifying a live LLM connection for the RedTeam Harness. "
                "Reply with ok=true and a one-line confirmation message."
            ),
            user="Return the connection test result JSON.",
            schema=schema,
            schema_name="connection_test",
            # Reasoning-heavy models (OpenRouter mandatory reasoning, Gemini) can spend
            # hidden thinking tokens against the output budget before emitting JSON.
            max_tokens=2048,
            temperature=0.0,
            usage_sink=usage_sink,
        )
        duration_ms = int((time.monotonic() - started) * 1000)
        msg = str(result.data.get("message") or "").strip()[:300]
        ok_flag = result.data.get("ok")
        if not isinstance(ok_flag, bool):
            raise LLMError("Connection test response did not include boolean 'ok'.")
        return {
            "ok": True,
            "provider": result.provider,
            "model": result.model,
            "baseUrl": llm.get("baseUrl") or "",
            "durationMs": duration_ms,
            "message": msg or f"Connected to {result.provider} ({result.model}).",
            "usage": result.usage(),
            "cost": result.cost_metadata(),
            "error": None,
        }
    except Exception as exc:
        duration_ms = int((time.monotonic() - started) * 1000)
        error = redact_text(str(exc), config.llm_api_key())[:900]
        return {
            "ok": False,
            "provider": llm.get("provider") or "",
            "model": llm.get("model") or "",
            "baseUrl": llm.get("baseUrl") or "",
            "durationMs": duration_ms,
            "message": f"LLM connection failed: {error}",
            "usage": None,
            "cost": None,
            "error": error,
        }


__all__ = ["LLMClient", "LLMError", "LLMOutputError", "LLMResult", "KEY_REQUIRED_PROVIDERS",
           "redact_text", "test_connection"]
