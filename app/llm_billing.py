"""LLM pricing estimates and vendor-reported usage/allowance lookup.

Two independent sources of truth are supported:

* **Vendor API** — when the configured provider exposes exact per-response cost/quota
  fields (OpenCode Go/Zen responses include ``usage.opencode`` and the Go usage endpoint
  returns quota windows), those values are recorded verbatim and marked ``vendor_api``.
* **Estimated cost** — for other compatible providers we record the token counts the
  provider returned and calculate an approximate USD cost from the built-in list-rate
  table below. Estimated values are always labelled as estimates and are never mixed
  into the "exact vendor reported" figure in the UI.
"""
from __future__ import annotations

import copy
import hashlib
import threading
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx

CLIENT_USER_AGENT = "RedTeamHarness/0.1 (agentic-redteam)"

# Approximate public list rates, USD per 1M tokens: (input, output, cached_input or None).
# Used ONLY for providers whose chat response does not include a vendor-computed cost.
# Order matters: more specific patterns first. These are clearly labelled "estimated"
# everywhere in the UI and are separate from API-reported vendor cost totals.
MODEL_RATES: list[tuple[str, float, float, float | None]] = [
    ("deepseek-v4.1-flash", 0.15, 0.60, 0.003),
    ("deepseek-reasoner", 0.55, 2.19, 0.14),
    ("deepseek-chat", 0.27, 1.10, 0.07),
    ("gpt-5-nano", 0.05, 0.40, None),
    ("gpt-5-mini", 0.25, 2.00, 0.025),
    ("gpt-5", 1.25, 10.00, 0.125),
    ("gpt-4.1-nano", 0.10, 0.40, 0.025),
    ("gpt-4.1-mini", 0.40, 1.60, 0.10),
    ("gpt-4.1", 2.00, 8.00, 0.50),
    ("gpt-4o-mini", 0.15, 0.60, 0.075),
    ("gpt-4o", 2.50, 10.00, 1.25),
    ("o4-mini", 1.10, 4.40, 0.275),
    ("o3-mini", 1.10, 4.40, 0.55),
    ("o3", 2.00, 8.00, 0.50),
    ("claude-opus", 15.00, 75.00, 1.50),
    ("claude-sonnet", 3.00, 15.00, 0.30),
    ("claude-haiku", 0.80, 4.00, 0.08),
    ("gemini-2.5-pro", 1.25, 10.00, 0.31),
    ("gemini-2.5-flash", 0.30, 2.50, 0.075),
    ("gemini-2.0-flash", 0.10, 0.40, 0.025),
    ("gemini-1.5-pro", 1.25, 5.00, 0.3125),
    ("gemini-1.5-flash", 0.075, 0.30, 0.01875),
    ("mistral-large", 2.00, 6.00, None),
    ("mistral-small", 0.20, 0.60, None),
]

VENDOR_USAGE_TTL_SECONDS = 30.0
VENDOR_MODELS_TTL_SECONDS = 300.0
_vendor_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_vendor_models_cache: dict[str, tuple[float, dict[str, Any] | None]] = {}
_vendor_lock = threading.RLock()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _finite_float(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number != number or number in (float("inf"), float("-inf")):
        return None
    return number


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _redact(text: Any, secret: str | None) -> str:
    out = str(text or "")
    if secret:
        out = out.replace(secret, "[redacted]")
        stripped = secret.strip()
        if stripped and stripped != secret:
            out = out.replace(stripped, "[redacted]")
    return out[:600]


def estimate_usage_cost(provider: str, model: str, *,
                        prompt_tokens: int | None, completion_tokens: int | None,
                        cached_tokens: int | None = None,
                        reasoning_tokens: int | None = None) -> tuple[float | None, str, dict[str, Any]]:
    """Return ``(usd_cost, cost_source, pricing_info)``.

    ``cost_source`` is one of ``vendor_api`` (never returned here), ``estimated``,
    ``local`` (Ollama, zero charge) or ``tokens_only``/``none`` when no rate matches.
    """
    provider_key = str(provider or "").strip().lower()
    if provider_key == "ollama":
        return 0.0, "local", {"note": "Local Ollama model — no per-token vendor charge."}
    if provider_key == "codex":
        return None, "tokens_only", {"note": "Codex CLI did not report token usage."}
    if prompt_tokens is None and completion_tokens is None:
        return None, "none", {"note": "Provider did not report token consumption."}

    needle = str(model or "").strip().lower()
    matched: tuple[str, float, float, float | None] | None = None
    for entry in MODEL_RATES:
        if entry[0] in needle:
            matched = entry
            break
    if matched is None:
        return None, "tokens_only", {
            "note": "No built-in list rate matches this model; token counts are recorded without an estimated cost.",
        }
    pattern, input_rate, output_rate, cache_rate = matched
    inp = max(0, int(prompt_tokens or 0))
    out = max(0, int(completion_tokens or 0))
    cached = max(0, min(int(cached_tokens or 0), inp))
    billable_input = max(0, inp - cached)
    cost = (
        billable_input * input_rate / 1_000_000.0
        + cached * (cache_rate if cache_rate is not None else input_rate) / 1_000_000.0
        + out * output_rate / 1_000_000.0
    )
    info = {
        "matched": pattern,
        "inputPerMillion": input_rate,
        "outputPerMillion": output_rate,
        "cachedInputPerMillion": cache_rate if cache_rate is not None else input_rate,
        "billedInputTokens": billable_input,
        "cachedInputTokens": cached,
        "billedOutputTokens": out,
        "note": "Estimated from the built-in list-rate table; this is not a vendor-billed amount.",
    }
    if reasoning_tokens is not None:
        info["reasoningTokens"] = int(reasoning_tokens)
    return round(cost, 10), "estimated", info


def _normalized_base(base_url: str) -> str:
    base = str(base_url or "").strip().rstrip("/")
    if base.endswith("/chat/completions"):
        base = base[: -len("/chat/completions")]
    elif base.endswith("/messages"):
        base = base[: -len("/messages")]
    return base.rstrip("/")


def opencode_go_base(config: Any) -> str | None:
    """Return the OpenCode Go API base URL when the configuration targets Go."""
    llm = getattr(config, "llm", config)
    provider = str(getattr(llm, "provider", "") or "").strip().lower()
    base = str(getattr(llm, "baseUrl", "") or "").strip()
    if not base:
        return None
    try:
        parts = urlsplit(base)
    except Exception:
        return None
    host = (parts.hostname or "").lower()
    path = parts.path or ""
    if provider == "opencode-go" or (host.endswith("opencode.ai") and "/go/" in path):
        return _normalized_base(base)
    return None


def _key_fingerprint(secret: str | None) -> str:
    if not secret:
        return "nokey"
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:12]


def _http_get_json(url: str, secret: str | None, timeout: float) -> tuple[int, dict[str, Any] | None, str]:
    headers = {
        "Authorization": f"Bearer {secret or ''}",
        "Accept": "application/json",
        "User-Agent": CLIENT_USER_AGENT,
    }
    try:
        with httpx.Client(timeout=timeout, trust_env=False, follow_redirects=False) as client:
            resp = client.get(url, headers=headers)
    except httpx.TimeoutException:
        return 0, None, f"Vendor request to {url} timed out after {timeout:g}s."
    except httpx.HTTPError as exc:
        return 0, None, _redact(f"Vendor request to {url} failed: {type(exc).__name__}: {exc}", secret)
    if resp.status_code >= 400:
        detail = _redact(resp.text[:500] or resp.reason_phrase, secret)
        return resp.status_code, None, f"HTTP {resp.status_code}: {detail}"
    try:
        body = resp.json()
    except Exception:
        return resp.status_code, None, "Vendor response was not JSON."
    if not isinstance(body, dict):
        return resp.status_code, None, "Vendor response was not a JSON object."
    return resp.status_code, body, ""


def _parse_windows(body: dict[str, Any]) -> dict[str, Any]:
    usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
    labels = {
        "rolling": "5-hour window",
        "weekly": "Weekly window",
        "monthly": "Monthly window",
    }
    windows: dict[str, Any] = {}
    for key in ("rolling", "weekly", "monthly"):
        item = usage.get(key)
        if not isinstance(item, dict):
            continue
        used = _finite_float(item.get("percent"))
        if used is None:
            used = 0.0
        used = max(0.0, min(100.0, used))
        windows[key] = {
            "key": key,
            "label": labels[key],
            "status": str(item.get("status") or "unknown"),
            "usedPercent": round(used, 2),
            "remainingPercent": round(max(0.0, 100.0 - used), 2),
            "resetsAt": item.get("resetsAt"),
        }
    return windows


def _compact_model_info(model: dict[str, Any]) -> dict[str, Any]:
    cost = model.get("cost") if isinstance(model.get("cost"), dict) else {}
    text = cost.get("text") if isinstance(cost.get("text"), dict) else {}
    input_info = text.get("input") if isinstance(text.get("input"), dict) else {}
    output_info = text.get("output") if isinstance(text.get("output"), dict) else {}
    cache_info = input_info.get("cache") if isinstance(input_info.get("cache"), dict) else {}
    go = model.get("go") if isinstance(model.get("go"), dict) else {}
    monthly = go.get("monthly_usage") if isinstance(go.get("monthly_usage"), dict) else {}
    pricing: dict[str, Any] = {}
    input_price = _finite_float(input_info.get("price"))
    output_price = _finite_float(output_info.get("price"))
    cache_read = _finite_float(cache_info.get("read"))
    if input_price is not None:
        pricing["inputPerMillion"] = input_price
    if output_price is not None:
        pricing["outputPerMillion"] = output_price
    if cache_read is not None:
        pricing["cachedReadPerMillion"] = cache_read
    if isinstance(cost.get("multipliers"), list) and cost["multipliers"]:
        pricing["multipliers"] = cost["multipliers"][:4]
    info: dict[str, Any] = {
        "id": model.get("id"),
        "name": model.get("name") or model.get("id"),
        "pricing": pricing,
    }
    if monthly:
        info["monthlyAllowanceUsd"] = {
            k: _finite_float(v) for k, v in monthly.items() if _finite_float(v) is not None
        }
    return info


def _fetch_model_info(base: str, model_id: str, secret: str | None, timeout: float) -> dict[str, Any] | None:
    key = f"{base}|{model_id}|{_key_fingerprint(secret)}"
    now = time.monotonic()
    with _vendor_lock:
        cached = _vendor_models_cache.get(key)
        if cached and now - cached[0] < VENDOR_MODELS_TTL_SECONDS:
            return copy.deepcopy(cached[1])
    status, body, error = _http_get_json(base + "/models", secret, timeout)
    info = None
    if status < 400 and isinstance(body, dict):
        models = body.get("data") if isinstance(body.get("data"), list) else []
        exact = next((m for m in models if isinstance(m, dict) and str(m.get("id")) == str(model_id)), None)
        if exact is None:
            exact = next((m for m in models if isinstance(m, dict)
                          and str(model_id).lower() in (str(m.get("id")).lower(), str(m.get("canonical_id")).lower())), None)
        if exact is not None:
            info = _compact_model_info(exact)
    with _vendor_lock:
        _vendor_models_cache[key] = (time.monotonic(), copy.deepcopy(info))
    return info


def fetch_vendor_usage(config: Any, *, force: bool = False) -> dict[str, Any]:
    """Return exact vendor-reported quota windows for OpenCode Go, or an unsupported notice.

    Never raises; network/auth errors are returned in the ``error`` field with secrets redacted.
    The Go usage result is cached briefly (30s) to keep frequent UI polling cheap.
    """
    llm = getattr(config, "llm", config)
    provider = str(getattr(llm, "provider", "") or "")
    model = str(getattr(llm, "model", "") or "")
    base = opencode_go_base(config)
    fetched_at = _utc_now()
    if not base:
        return {
            "provider": provider, "model": model,
            "supported": False, "ok": False, "error": None,
            "reason": (
                "Exact vendor usage/quota API is not available for this provider. "
                "Recorded token counts and estimated cost are shown from this harness's calls."
            ),
            "windows": {}, "modelInfo": None, "fetchedAt": fetched_at, "cached": False,
            "source": "local_estimate_only",
        }
    secret = config.llm_api_key() if hasattr(config, "llm_api_key") else None
    if not secret:
        return {
            "provider": provider, "model": model, "supported": True, "ok": False,
            "error": "LLM API key is not configured, so vendor usage cannot be read.",
            "reason": None, "windows": {}, "modelInfo": None,
            "fetchedAt": fetched_at, "cached": False, "source": "opencode_go_usage_api",
        }
    cache_key = f"{base}|{model}|{_key_fingerprint(secret)}"
    now = time.monotonic()
    if not force:
        with _vendor_lock:
            cached = _vendor_cache.get(cache_key)
            if cached and now - cached[0] < VENDOR_USAGE_TTL_SECONDS:
                out = copy.deepcopy(cached[1])
                out["cached"] = True
                return out
    timeout = max(2.0, min(float(getattr(llm, "timeoutSeconds", 10.0) or 10.0), 15.0))
    status, body, error = _http_get_json(base + "/usage", secret, timeout)
    if status >= 400 or body is None:
        out = {
            "provider": provider, "model": model, "supported": True, "ok": False,
            "error": error or f"Vendor usage request failed (HTTP {status}).",
            "reason": None, "windows": {}, "modelInfo": None,
            "fetchedAt": fetched_at, "cached": False, "source": "opencode_go_usage_api",
        }
        with _vendor_lock:
            _vendor_cache[cache_key] = (time.monotonic(), copy.deepcopy(out))
        return out
    windows = _parse_windows(body)
    if not windows:
        out = {
            "provider": provider, "model": model, "supported": True, "ok": False,
            "error": "Vendor usage response did not include expected quota windows.",
            "reason": None, "windows": {}, "modelInfo": None,
            "fetchedAt": fetched_at, "cached": False, "source": "opencode_go_usage_api",
        }
    else:
        model_info = _fetch_model_info(base, model, secret, timeout)
        out = {
            "provider": provider, "model": model, "supported": True, "ok": True,
            "error": None, "reason": None, "windows": windows, "modelInfo": model_info,
            "fetchedAt": fetched_at, "cached": False, "source": "opencode_go_usage_api",
            "note": (
                "Quota windows are read live from the OpenCode Go usage API. Percent is the "
                "share of the allowance already used; remainingPercent is 100 - percent."
            ),
        }
    with _vendor_lock:
        _vendor_cache[cache_key] = (time.monotonic(), copy.deepcopy(out))
    return out
