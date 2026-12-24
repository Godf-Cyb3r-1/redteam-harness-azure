"""Live HTTP fetching + raw observation parsers for agentic reconnaissance.

The fetch layer supports arbitrary HTTP methods, request bodies, headers and redirect
handling chosen by the live LLM agents. Technical limits kept here are a per-request
timeout, a fixed redirect cap and a response/body size cap; there is no request budget
or rate limit. This module never turns observations into findings — findings come from
the LLM agents.
"""
from __future__ import annotations

import http.cookies
import json
import re
import threading
import time
from html.parser import HTMLParser
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

import httpx

DEFAULT_TIMEOUT_SECONDS = 5.0
MAX_REDIRECTS = 3
MAX_RESPONSE_BYTES = 262144
MAX_REQUEST_BODY_BYTES = 262144
USER_AGENT = "RedTeamHarness/0.1 (agentic-redteam)"
_METHOD_RE = re.compile(r"^[A-Z][A-Z0-9!#$%&'*+.^_`|~-]{0,19}$")

SENSITIVE_PATH_RE = re.compile(
    r"(admin|login|signin|backup|config|secret|internal|private|debug|database|\.git|\.env|\.svn|"
    r"dump|sql\b|console|dashboard|manage|staging|upload|token|apikey|api[-_/]|wp-admin|"
    r"phpmyadmin|server-status|actuator|swagger|graphql)",
    re.I,
)
SESSION_COOKIE_RE = re.compile(r"(sess|sid|token|auth|jwt|remember|login|csrf|xsrf)", re.I)
DEFAULT_SENSITIVE_CATEGORIES = ("web", "api")


# --------------------------------------------------------------------------- HTML parsing
class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self._title_parts: list[str] = []
        self.title = ""
        self.generator = ""
        self.forms: list[dict[str, Any]] = []
        self.scripts: list[str] = []
        self.metas: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        a = {k.lower(): (v or "") for k, v in attrs}
        if t == "title":
            self._in_title = True
        elif t == "meta":
            name = (a.get("name") or a.get("property") or "").lower()
            content = a.get("content", "")
            if name:
                self.metas.append({"name": name, "content": content})
                if name == "generator" and not self.generator:
                    self.generator = content.strip()
        elif t == "form":
            self.forms.append({
                "action": (a.get("action") or "").strip(),
                "method": (a.get("method") or "GET").strip().upper(),
            })
        elif t == "script" and a.get("src"):
            self.scripts.append(a["src"].strip())

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False
            self.title = " ".join("".join(self._title_parts).split())[:300]

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)


def parse_html(body: str) -> dict[str, Any]:
    parser = PageParser()
    try:
        parser.feed(body or "")
        parser.close()
    except Exception:
        pass  # malformed HTML never aborts a probe
    return {
        "title": parser.title,
        "generator": parser.generator,
        "forms": parser.forms[:40],
        "scripts": parser.scripts[:60],
        "metas": parser.metas[:40],
    }


# --------------------------------------------------------------------------- cookie / robots / security.txt parsing
def _parse_set_cookie_header(raw: str) -> list[dict[str, Any]]:
    jar = http.cookies.SimpleCookie()
    try:
        jar.load(raw)
    except Exception:
        return []
    out = []
    for name, morsel in jar.items():
        samesite = (morsel["samesite"] or "").strip().lower() or None
        out.append({
            "name": name,
            "secure": bool(morsel["secure"]),
            "httpOnly": bool(morsel["httponly"]),
            "sameSite": samesite,
            "path": morsel["path"] or None,
            "domain": morsel["domain"] or None,
            "sessionLike": bool(SESSION_COOKIE_RE.search(name)),
        })
    return out


def parse_cookies(raw_headers: list[str]) -> list[dict[str, Any]]:
    seen: dict[tuple[str, str | None], dict[str, Any]] = {}
    for raw in raw_headers:
        for c in _parse_set_cookie_header(raw):
            seen[(c["name"], c["path"])] = c
    return list(seen.values())


def parse_robots(text: str, url: str) -> dict[str, Any]:
    disallow: list[str] = []
    allow: list[str] = []
    sitemaps: list[str] = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if not value:
            continue
        if key == "disallow":
            if value not in disallow:
                disallow.append(value)
        elif key == "allow":
            if value not in allow:
                allow.append(value)
        elif key == "sitemap":
            if value not in sitemaps:
                sitemaps.append(value)
    sensitive: list[str] = []
    for p in disallow + allow:
        if p == "/" or len(p) < 2:
            continue
        if SENSITIVE_PATH_RE.search(p) and p not in sensitive:
            sensitive.append(p)
    return {
        "url": url,
        "present": True,
        "disallow": disallow[:200],
        "allow": allow[:200],
        "sitemaps": sitemaps[:50],
        "sensitivePaths": sensitive[:25],
        "excerpt": (text or "")[:1200],
    }


def parse_security_txt(text: str) -> dict[str, Any]:
    fields: dict[str, list[str]] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        k = key.strip().lower()
        v = value.strip()
        if k in {"contact", "policy", "acknowledgments", "canonical", "expires", "preferred-languages", "hiring"} and v:
            fields.setdefault(k, []).append(v[:300])
    return {"fields": fields, "contacts": fields.get("contact", [])[:5]}


# --------------------------------------------------------------------------- fetch
def _action_safe_result(result: dict[str, Any], *, body_snippet: int = 2400) -> dict[str, Any]:
    headers = {k: v for k, v in (result.get("headers") or {}).items() if k != "set-cookie"}
    return {
        "ok": result.get("ok"),
        "error": result.get("error"),
        "errorCode": result.get("errorCode"),
        "method": result.get("method"),
        "url": result.get("url"),
        "finalUrl": result.get("finalUrl"),
        "statusCode": result.get("statusCode"),
        "durationMs": result.get("durationMs"),
        "bytes": result.get("bytes"),
        "truncated": result.get("truncated", False),
        "redirects": result.get("redirects", []),
        "headers": headers,
        "cookies": result.get("cookies", []),
        "bodySnippet": (result.get("body") or "")[:body_snippet],
    }


def _valid_http_url(url: str) -> bool:
    try:
        p = urlsplit(str(url or ""))
    except Exception:
        return False
    return p.scheme.lower() in ("http", "https") and bool(p.hostname)


def _body_content_type(body: bytes) -> str:
    text = body.lstrip()[:1]
    if text in (b"{", b"["):
        try:
            json.loads(body.decode("utf-8", errors="replace"))
            return "application/json"
        except Exception:
            pass
    try:
        raw = body.decode("utf-8", errors="replace")
    except Exception:
        return "application/octet-stream"
    if "=" in raw and "\n" not in raw and " " not in raw.split("=", 1)[0]:
        return "application/x-www-form-urlencoded"
    return "text/plain; charset=utf-8"


def _sanitize_headers(headers: dict[str, Any] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not isinstance(headers, dict):
        return out
    for key, value in list(headers.items())[:40]:
        k = str(key or "").strip()
        v = str(value if value is not None else "")
        if not k or any(ch in k for ch in "\r\n:") or any(ch in v for ch in "\r\n"):
            continue
        out[k[:80]] = v[:2000]
    return out


def fetch_http(
    url: str,
    *,
    method: str = "GET",
    body: str = "",
    headers: dict[str, Any] | None = None,
    stop_event: threading.Event | None = None,
    on_request: Callable[[str, str], None] | None = None,
    follow_redirects: bool = True,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Perform one HTTP request (with optional redirect following) and return observations.

    The caller decides the method, URL, body and headers. Network failures are returned in
    the structured result rather than raised; the engine records them in the trace.
    """
    started = time.monotonic()
    initial_method = str(method or "GET").strip().upper()
    result: dict[str, Any] = {
        "ok": False, "error": None, "errorCode": None, "method": initial_method, "url": url,
        "finalUrl": url, "statusCode": None, "headers": {}, "cookies": [], "body": "",
        "bytes": 0, "truncated": False, "redirects": [], "hops": 0,
    }
    if not _METHOD_RE.match(initial_method):
        result.update({"errorCode": "invalid_method",
                       "error": f"invalid HTTP method token: {initial_method[:40]!r}"})
        result["durationMs"] = 0
        return result
    if not _valid_http_url(url):
        result.update({"errorCode": "invalid_url", "error": "url must be an absolute http(s) URL"})
        result["durationMs"] = 0
        return result
    clean_headers = _sanitize_headers(headers)
    raw_body = "" if body is None else str(body)
    body_bytes = raw_body.encode("utf-8") if raw_body else b""
    if len(body_bytes) > MAX_REQUEST_BODY_BYTES:
        result.update({"errorCode": "request_too_large",
                       "error": f"request body exceeds {MAX_REQUEST_BODY_BYTES} bytes"})
        result["durationMs"] = 0
        return result
    if body_bytes and not any(k.lower() == "content-type" for k in clean_headers):
        clean_headers["Content-Type"] = _body_content_type(body_bytes)

    current = url
    current_method = initial_method
    current_body = body_bytes
    last_good: dict[str, Any] | None = None
    try:
        with httpx.Client(
            follow_redirects=False,
            timeout=httpx.Timeout(float(timeout)),
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.5",
                "Accept-Encoding": "identity",
            },
            trust_env=True,
        ) as client:
            max_hops = MAX_REDIRECTS + 1 if follow_redirects else 1
            for _ in range(max_hops):
                if stop_event is not None and stop_event.is_set():
                    result.update({"errorCode": "stopped", "error": "stop requested before request was sent"})
                    last_good = None
                    break
                if on_request is not None:
                    on_request(current, current_method)
                result["hops"] += 1
                sent_body = current_body if current_method not in ("GET", "HEAD") else (current_body or None)
                hop_headers = dict(clean_headers)
                try:
                    with client.stream(current_method, current, content=sent_body,
                                       headers=hop_headers or None) as resp:
                        status = resp.status_code
                        headers_out = {k.lower(): v for k, v in resp.headers.items()}
                        raw_cookies = resp.headers.get_list("set-cookie")
                        chunks: list[bytes] = []
                        total = 0
                        truncated = False
                        if current_method != "HEAD":
                            for chunk in resp.iter_bytes():
                                if not chunk:
                                    continue
                                total += len(chunk)
                                if total > MAX_RESPONSE_BYTES:
                                    keep = max(0, len(chunk) - (total - MAX_RESPONSE_BYTES))
                                    chunks.append(chunk[:keep])
                                    total = MAX_RESPONSE_BYTES
                                    truncated = True
                                    break
                                chunks.append(chunk)
                        body_out = b"".join(chunks)
                        try:
                            body_text = body_out.decode("utf-8", errors="replace")
                        except Exception:
                            body_text = ""
                    cookies = parse_cookies(raw_cookies)
                except httpx.TimeoutException:
                    result.update({"errorCode": "timeout", "error": f"request timed out after {timeout:g}s"})
                    last_good = None
                    break
                except httpx.HTTPError as exc:
                    result.update({"errorCode": "network_error", "error": f"{type(exc).__name__}: {exc}"[:400]})
                    last_good = None
                    break
                except Exception as exc:  # a probe failure never crashes the run
                    result.update({"errorCode": "probe_error", "error": f"{type(exc).__name__}: {exc}"[:400]})
                    last_good = None
                    break
                last_good = {
                    "url": url, "finalUrl": current, "statusCode": status, "headers": headers_out,
                    "cookies": cookies, "body": body_text, "bytes": len(body_out) if current_method != "HEAD" else 0,
                    "truncated": truncated, "redirects": list(result["redirects"]), "hops": result["hops"],
                    "finalMethod": current_method,
                }
                if follow_redirects and status in (301, 302, 303, 307, 308):
                    location = headers_out.get("location")
                    if location:
                        next_url = urljoin(current, location)
                        if len(result["redirects"]) >= MAX_REDIRECTS:
                            result.update({**last_good, "ok": True, "errorCode": "redirect_limit",
                                           "error": f"redirect limit of {MAX_REDIRECTS} reached"})
                            last_good = None
                            break
                        result["redirects"].append({"from": current, "to": next_url, "status": status})
                        if status == 303 or (status in (301, 302) and current_method == "POST"):
                            current_method = "GET"
                            current_body = b""
                            for ctype in list(hop_headers):
                                if ctype.lower() == "content-type":
                                    hop_headers.pop(ctype, None)
                            clean_headers = {k: v for k, v in clean_headers.items() if k.lower() != "content-type"}
                        current = next_url
                        continue
                break
    finally:
        result["durationMs"] = int((time.monotonic() - started) * 1000)
    if last_good is not None:
        result.update({**last_good, "ok": True})
    result["cookies"] = result.get("cookies") or []
    result["redirects"] = result.get("redirects") or []
    return result


def action_result(result: dict[str, Any]) -> dict[str, Any]:
    return _action_safe_result(result)


# --------------------------------------------------------------------------- technology fingerprinting
_COOKIE_TECH = {
    "PHPSESSID": ("PHP", "language"),
    "JSESSIONID": ("Java", "platform"),
    "ASP.NET_SessionId": ("ASP.NET", "framework"),
    "ASPSESSIONID": ("Classic ASP", "framework"),
    "csrftoken": ("Django", "framework"),
    "sessionid": ("Django", "framework"),
    "connect.sid": ("Express / Node.js", "framework"),
    "laravel_session": ("Laravel", "framework"),
    "XSRF-TOKEN": ("Laravel", "framework"),
    "rack.session": ("Ruby Rack", "framework"),
    "AWSALB": ("AWS Application Load Balancer", "infrastructure"),
}


def _split_product_version(text: str) -> tuple[str, str]:
    s = text.strip()
    m = re.match(r"^([A-Za-z][A-Za-z0-9_.+-]*)(?:/([A-Za-z0-9_.+-]+))?", s)
    if not m:
        return (s[:60], "")
    return (m.group(1), m.group(2) or "")


def detect_technologies(headers: dict[str, str], parsed: dict[str, Any], cookies: list[dict[str, Any]]) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(name: str, version: str = "", category: str = "technology", evidence: str = "") -> None:
        name = name.strip()
        if not name:
            return
        key = (name.lower(), version)
        if key in seen:
            return
        seen.add(key)
        found.append({"name": name[:80], "version": version[:40], "category": category, "evidence": evidence[:160]})

    server = headers.get("server", "")
    if server:
        for idx, part in enumerate(server.split(",")):
            name, version = _split_product_version(part.strip().split(" ")[0] if " " in part.strip() and "/" not in part.split(" ")[0] else part.strip())
            add(name, version, "server", f"Server: {server[:140]}")
            if idx >= 3:
                break
    powered = headers.get("x-powered-by", "")
    if powered:
        for part in powered.split(","):
            name, version = _split_product_version(part.strip())
            clean = re.sub(r"^ASP\.NET$", "ASP.NET", name)
            add(clean, version, "framework", f"X-Powered-By: {powered[:140]}")
    via = headers.get("via", "")
    if via:
        add("Reverse proxy / CDN", "", "infrastructure", f"Via: {via[:140]}")
    if headers.get("x-aspnet-version") or headers.get("x-aspnetmvc-version"):
        add("ASP.NET", headers.get("x-aspnet-version", headers.get("x-aspnetmvc-version", "")), "framework", "X-AspNet-Version")
    if headers.get("cf-ray"):
        add("Cloudflare", "", "infrastructure", "CF-Ray header")
    gen = parsed.get("generator", "")
    if gen:
        m = re.match(r"^([A-Za-z][A-Za-z0-9 _.-]*?)(?:\s+v?([0-9][0-9A-Za-z.\-]*))?$", gen.strip())
        if m:
            add(m.group(1).strip(), m.group(2) or "", "cms", f"meta generator: {gen[:140]}")
        else:
            add(gen, "", "cms", "meta generator")
    for c in cookies:
        hit = _COOKIE_TECH.get(c["name"])
        if hit:
            add(hit[0], "", hit[1], f"cookie: {c['name']}")
    blob = " ".join(parsed.get("scripts", [])) + " " + (parsed.get("title", "") or "")
    markers = [
        (r"/_next/", "Next.js", "frontend"), (r"react(?:-dom)?[.\-/]", "React", "frontend"),
        (r"vue(?:\.runtime)?[.\-/]", "Vue.js", "frontend"), (r"angular[.\-/]", "Angular", "frontend"),
        (r"jquery[.\-/]", "jQuery", "frontend"), (r"wp-content|wp-includes", "WordPress", "cms"),
        (r"bootstrap[.\-/]", "Bootstrap", "frontend"), (r"drupal", "Drupal", "cms"),
        (r"joomla", "Joomla", "cms"),
    ]
    for pattern, name, cat in markers:
        if re.search(pattern, blob, re.I):
            add(name, "", cat, "page asset reference")
    return found[:20]


def _csp_directives(csp: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in (csp or "").split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        out[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return out


def _weak_csp_sources(csp: str) -> tuple[str | None, list[str]]:
    directives = _csp_directives(csp)
    for name in ("script-src", "script-src-elem", "default-src"):
        if name in directives:
            sources = directives[name]
            weak = [s for s in sources if s in ("'unsafe-inline'", "'unsafe-eval'", "*", "http:", "https:", "data:")]
            if weak:
                return name, weak
            return None, []
    return None, []


def _has_frame_ancestors(csp: str) -> bool:
    return "frame-ancestors" in _csp_directives(csp)
