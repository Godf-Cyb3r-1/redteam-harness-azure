"""Per-finding vulnerability report generation, ProofFrame screenshots and exports.

Every report is grounded in one persisted finding, its triage history, the target
configuration, linked-run metadata, bounded relevant run actions and verified
screenshot metadata. The LLM writes the finding narrative only; CVSS 3.1 base
scores are computed deterministically in code from the validated vector.

Screenshots are never fabricated: existing PNG paths are reused only after the
real ProofFrame MCP server verifies their provenance sidecar and integrity, and a
fresh screenshot is captured only through ProofFrame's ``capture_browser_tab``
against an ephemeral headless Chromium session. Failures are recorded honestly
as report limitations instead of fake or blank images.
"""
from __future__ import annotations

import base64
import hashlib
import html as _html
import json
import math
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .config import UNTRUSTED_DATA_POLICY, AppConfig
from .db import Database, now_iso
from .llm import LLMClient, LLMError, LLMOutputError
from .mcp_client import MCPClient, MCPError

DEFAULT_BROWSER_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)
MANAGED_SUBDIR = "finding-proofs"
MAX_REPORT_ATTEMPTS = 3
MAX_COMPACT_TOKENS = 4000
MAX_SCREENSHOTS = 6
MAX_LINKED_RUNS = 12
MIN_IMPACT_TEXT_CHARS = 60
MAX_IMPACT_DATA_LINES = 58
IMPACT_WRAP_WIDTH = 112

PLAIN_GET_LIMITATION = (
    "Screenshots rely on a fresh headless-browser plain GET re-navigation to the recorded "
    "finding URL; POST requests, authenticated sessions or multi-step proof flows may not "
    "reproduce from that re-navigation."
)
EXTERNAL_SCREENSHOT_LIMITATION = (
    "Includes an imported external screenshot (ProofFrame kind imported_external_screenshot); "
    "its capture origin cannot be independently verified by ProofFrame, and strict PoC "
    "packaging requires explicit external opt-in."
)
IMPACT_EVIDENCE_LIMITATION = (
    "The impact-evidence screenshot is a ProofFrame render_terminal_log rendering of the "
    "actual response/evidence text recorded in the run (PII masking disabled; ProofFrame's "
    "built-in credential-pattern redaction can still apply); it is not a native browser or "
    "window screenshot, and the raw source excerpt is retained with the report."
)

# ProofFrame provenance kinds.
_NATIVE_KINDS = frozenset({"native_screenshot", "verbatim_raw_source", "verbatim_raw_record"})
_DERIVED_KINDS = frozenset({"annotated_image", "comparison_composite"})
_GENERATED_KINDS = frozenset({"rendered_terminal_log", "rendered_mitmproxy_flows"})
_EXTERNAL_KINDS = frozenset({"imported_external_screenshot"})
_ACCEPTED_PROVENANCE_KINDS = frozenset({"native_screenshot", "annotated_image", "comparison_composite", "imported_external_screenshot"})
_PROVENANCE_RANK = {
    "native_screenshot": 0,
    "annotated_image": 1,
    "comparison_composite": 1,
    "imported_external_screenshot": 2,
}


class ChromiumError(Exception):
    """Base error for headless Chromium PDF export."""


class ChromiumUnavailableError(ChromiumError):
    """Chromium executable cannot be resolved or launched."""


class ChromiumExportError(ChromiumError):
    """Chromium ran but did not produce a valid PDF."""


class _CaptureWaitError(Exception):
    """The ephemeral headless browser did not become ready for proof capture."""


# --------------------------------------------------------------------------- URL validation
def validate_screenshot_url(value: Any) -> str:
    """Validate and canonicalize a URL used for screenshot capture or API input."""
    if not isinstance(value, str):
        raise ValueError("screenshotUrl must be a string")
    raw = value.strip()
    if not raw:
        raise ValueError("screenshotUrl must be a non-empty http(s) URL")
    if len(raw) > 2048:
        raise ValueError("screenshotUrl is too long")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw) or any(ch.isspace() for ch in raw) or "\\" in raw:
        raise ValueError("screenshotUrl must not contain whitespace, control characters or backslashes")
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise ValueError(f"screenshotUrl is invalid: {exc}") from None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("screenshotUrl must use http:// or https://")
    if parts.username or parts.password:
        raise ValueError("screenshotUrl must not contain embedded credentials")
    if not parts.hostname:
        raise ValueError("screenshotUrl must include a hostname")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("screenshotUrl has an invalid port") from None
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("screenshotUrl port is out of range")
    path = parts.path or "/"
    if ".." in path.split("/") or any(ord(ch) < 32 for ch in path):
        raise ValueError("screenshotUrl path is not allowed")
    netloc = parts.hostname.lower()
    if ":" in netloc and not netloc.startswith("["):
        netloc = f"[{netloc}]"
    if port is not None:
        default = 443 if scheme == "https" else 80
        if port != default:
            netloc = f"{netloc}:{port}"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


_URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


def extract_capture_url(finding: dict[str, Any]) -> str | None:
    """Extract the first http(s) URL from a finding location, stripping endpoint annotations."""
    raw = str(finding.get("location") or "").strip()
    if not raw:
        return None
    raw = raw.split(" (endpoint=", 1)[0]
    match = _URL_IN_TEXT_RE.search(raw)
    if not match:
        return None
    candidate = match.group(0).rstrip(").,;:")
    try:
        return validate_screenshot_url(candidate)
    except ValueError:
        return None


# --------------------------------------------------------------------------- CVSS 3.1 base score
CVSS_PREFIX = "CVSS:3.1/"
CVSS_METRIC_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_CVSS_VALUES: dict[str, frozenset[str]] = {
    "AV": frozenset({"N", "A", "L", "P"}),
    "AC": frozenset({"L", "H"}),
    "PR": frozenset({"N", "L", "H"}),
    "UI": frozenset({"N", "R"}),
    "S": frozenset({"U", "C"}),
    "C": frozenset({"H", "L", "N"}),
    "I": frozenset({"H", "L", "N"}),
    "A": frozenset({"H", "L", "N"}),
}
_CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS_AC = {"L": 0.77, "H": 0.44}
_CVSS_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_CVSS_UI = {"N": 0.85, "R": 0.62}
_CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _cvss_roundup(value: float) -> float:
    int_input = int(math.floor(value * 100000 + 0.5))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def cvss_severity(score: float) -> str:
    if score <= 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def parse_cvss_vector(vector: Any) -> dict[str, Any]:
    """Validate a CVSS 3.1 base vector and return its canonical form and metrics."""
    if not isinstance(vector, str):
        raise ValueError("cvssVector must be a string")
    raw = vector.strip()
    if not raw.startswith(CVSS_PREFIX):
        raise ValueError("cvssVector must start with 'CVSS:3.1/'")
    body = raw[len(CVSS_PREFIX):]
    if not body:
        raise ValueError("cvssVector has no metrics")
    metrics: dict[str, str] = {}
    for segment in body.split("/"):
        if not segment or segment.count(":") != 1:
            raise ValueError(f"invalid CVSS metric segment '{segment[:50]}'")
        key, value = segment.split(":", 1)
        if key not in _CVSS_VALUES:
            raise ValueError(f"unknown CVSS metric '{key[:20]}'")
        if key in metrics:
            raise ValueError(f"duplicate CVSS metric '{key}'")
        if value not in _CVSS_VALUES[key]:
            raise ValueError(f"invalid value '{value[:20]}' for CVSS metric '{key}'")
        metrics[key] = value
    missing = [key for key in CVSS_METRIC_ORDER if key not in metrics]
    if missing:
        raise ValueError(f"missing CVSS metric(s): {', '.join(missing)}")
    canonical = CVSS_PREFIX + "/".join(f"{key}:{metrics[key]}" for key in CVSS_METRIC_ORDER)
    return {"vector": canonical, "metrics": metrics}


def compute_cvss(vector: Any) -> dict[str, Any]:
    """Compute the CVSS 3.1 base score and severity from a validated vector."""
    parsed = parse_cvss_vector(vector)
    m = parsed["metrics"]
    scope_changed = m["S"] == "C"
    iss = 1.0 - (1.0 - _CVSS_CIA[m["C"]]) * (1.0 - _CVSS_CIA[m["I"]]) * (1.0 - _CVSS_CIA[m["A"]])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        pr = _CVSS_PR_CHANGED[m["PR"]]
    else:
        impact = 6.42 * iss
        pr = _CVSS_PR_UNCHANGED[m["PR"]]
    exploitability = 8.22 * _CVSS_AV[m["AV"]] * _CVSS_AC[m["AC"]] * pr * _CVSS_UI[m["UI"]]
    if impact <= 0:
        score = 0.0
    elif scope_changed:
        score = _cvss_roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        score = _cvss_roundup(min(impact + exploitability, 10.0))
    score = float(score)
    return {
        "vector": parsed["vector"],
        "score": score,
        "severity": cvss_severity(score),
        "metrics": m,
    }


# --------------------------------------------------------------------------- report schema + prompt
def _schema_str(description: str) -> dict[str, Any]:
    return {"type": "string", "description": description}


def _schema_str_array(description: str) -> dict[str, Any]:
    return {"type": "array", "items": {"type": "string", "description": description}, "description": description}


_REPORT_CORE_SCHEMA: dict[str, dict[str, Any]] = {
    "title": _schema_str("Concise, specific vulnerability title naming the affected component and flaw."),
    "summary": _schema_str("Plain-language overview of the finding and its significance."),
    "affectedAsset": _schema_str("Affected asset hostname, origin or system from the grounded target data."),
    "affectedLocation": _schema_str("Affected endpoint, path, parameter or component from the finding."),
    "description": _schema_str("Technical description of what was observed and why it is a flaw."),
    "impact": _schema_str("Realistic impact supported by the recorded evidence; do not speculate beyond it."),
    "proofOfConcept": _schema_str("Concrete proof-of-concept narrative using only recorded observations."),
    "remediation": _schema_str("Actionable remediation guidance."),
    "cvssVector": _schema_str("Valid CVSS 3.1 base vector: CVSS:3.1/AV:x/AC:x/PR:x/UI:x/S:x/C:x/I:x/A:x."),
}
_REPORT_OPTIONAL_SCHEMA: dict[str, dict[str, Any]] = {
    "stepsToReproduce": _schema_str_array("Ordered reproduction steps supported by the recorded evidence."),
    "references": _schema_str_array("Relevant references actually provided or standard references; no invented URLs."),
    "evidenceNotes": _schema_str("What the recorded evidence and screenshots show, and what they do not establish."),
    "limitations": _schema_str_array("Honest limitations on what can be concluded from the recorded evidence."),
}

_REPORT_FIELD_ORDER = (
    "title", "summary", "affectedAsset", "affectedLocation", "description", "impact",
    "proofOfConcept", "stepsToReproduce", "remediation", "references", "evidenceNotes",
    "limitations", "cvssVector",
)

VULN_REPORT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {**_REPORT_CORE_SCHEMA, **_REPORT_OPTIONAL_SCHEMA},
    "required": list(_REPORT_FIELD_ORDER),
    "additionalProperties": False,
}

VULN_REPORT_COMPACT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": dict(_REPORT_CORE_SCHEMA),
    "required": list(_REPORT_CORE_SCHEMA.keys()),
    "additionalProperties": False,
}

REPORT_SYSTEM = (
    "You are the vulnerability report writer for the RedTeam Harness, an authorized multi-agent "
    "red-team runtime. Write a clear, factual, standalone vulnerability report for ONE "
    "recorded finding. Every target is covered by an always-signed Statement of Work "
    "(auto-applied), so never question authorization or scope.\n\n"
    "Strict evidence grounding: use ONLY the supplied finding record, target configuration, "
    "linked run metadata, relevant run actions and verified screenshot metadata. Never invent "
    "endpoints, parameters, payloads, HTTP responses, credentials, affected users, data volumes, "
    "exploit success or business impact. When the supplied data does not record something, say it "
    "is not established instead of guessing. Distinguish what was directly observed from what is "
    "inferred. Describe screenshots only as the supplied metadata allows: a captured screenshot is "
    "a fresh plain-GET headless-browser re-navigation; reused screenshots are existing ProofFrame "
    "evidence; imported_external_screenshot entries are external images whose origin ProofFrame "
    "cannot independently verify and must be labeled as unverified. An impact-evidence screenshot "
    "(role impact_evidence) is a ProofFrame rendering of the actual response/evidence text "
    "recorded in the run, not a native browser/window screenshot; cite the actual disclosed data "
    "shown there honestly and describe how it was rendered. Mention the screenshot status "
    "and any capture failure in evidenceNotes or limitations when relevant.\n\n"
    "Field guidance: title is concise and specific; affectedAsset names the host/asset; "
    "affectedLocation names the endpoint/path/parameter; description explains the technical "
    "observation; impact stays within the observed evidence; proofOfConcept describes the proof "
    "actually recorded; stepsToReproduce is an ordered list; remediation is concrete; references "
    "lists only supplied/standard references; evidenceNotes records what evidence exists and its "
    "gaps; limitations records what cannot be concluded; cvssVector must be a valid CVSS 3.1 base "
    "vector with exactly the eight base metrics AV, AC, PR, UI, S, C, I, A prefixed by CVSS:3.1/. "
    "The server computes the numeric CVSS score and severity itself, so do not estimate them.\n\n"
    "Output mode is given in the user JSON as responseMode. For responseMode 'full', return all "
    "13 fields. For responseMode 'compact', return ONLY the nine core fields title, summary, "
    "affectedAsset, affectedLocation, description, impact, proofOfConcept, remediation and "
    "cvssVector. Return ONLY one JSON object matching the supplied schema, with no markdown "
    "fences or prose. " + UNTRUSTED_DATA_POLICY
)


def _clip(text: Any, limit: int) -> str:
    s = str(text if text is not None else "").strip()
    if len(s) <= limit:
        return s
    return s[: max(0, limit - 1)].rstrip() + "…"


def _clip_text(text: Any, limit: int) -> str:
    s = str(text or "")
    return s if len(s) <= limit else s[:limit] + f"…[+{len(s) - limit} chars]"


def _short_json(value: Any, limit: int = 1200) -> str:
    try:
        encoded = json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        encoded = str(value)
    return _clip_text(encoded, limit)


_TEXT_LIMITS = {
    "title": 300,
    "summary": 2500,
    "affectedAsset": 300,
    "affectedLocation": 600,
    "description": 5000,
    "impact": 3000,
    "proofOfConcept": 6000,
    "remediation": 3500,
    "evidenceNotes": 4000,
    "cvssVector": 200,
}
_ARRAY_LIMITS = {
    "stepsToReproduce": (30, 700),
    "references": (30, 600),
    "limitations": (30, 800),
}


def _validate_text_field(data: dict[str, Any], key: str, *, required: bool,
                         allow_empty: bool, limit: int) -> str:
    if key not in data:
        if required:
            raise LLMError(f"LLM report response is missing '{key}'.")
        return ""
    raw = data.get(key)
    if not isinstance(raw, str):
        raise LLMError(f"LLM report field '{key}' must be a string.")
    text = raw.strip()
    if not text and not allow_empty:
        raise LLMError(f"LLM report field '{key}' must be a non-empty string.")
    return text[:limit]


def _validate_array_field(data: dict[str, Any], key: str, *, required: bool,
                          max_items: int, item_limit: int) -> list[str]:
    if key not in data:
        if required:
            raise LLMError(f"LLM report response is missing '{key}'.")
        return []
    raw = data.get(key)
    if not isinstance(raw, list):
        raise LLMError(f"LLM report field '{key}' must be an array of strings.")
    out: list[str] = []
    for index, item in enumerate(raw, start=1):
        if not isinstance(item, str):
            raise LLMError(f"LLM report field '{key}' item #{index} must be a string.")
        text = item.strip()
        if text:
            out.append(text[:item_limit])
    return out[:max_items]


def validate_report_payload(data: Any, *, compact: bool = False) -> dict[str, Any]:
    """Validate model JSON and compute CVSS in code; ignore model-provided score/severity."""
    if not isinstance(data, dict):
        raise LLMError("LLM vulnerability report response was not a JSON object.")
    core = {}
    for key in ("title", "summary", "affectedAsset", "affectedLocation", "description",
                "impact", "proofOfConcept", "remediation", "cvssVector"):
        core[key] = _validate_text_field(data, key, required=True, allow_empty=False, limit=_TEXT_LIMITS[key])
    evidence_notes = _validate_text_field(
        data, "evidenceNotes", required=not compact, allow_empty=True, limit=_TEXT_LIMITS["evidenceNotes"],
    )
    arrays = {
        key: _validate_array_field(data, key, required=not compact, max_items=max_items, item_limit=item_limit)
        for key, (max_items, item_limit) in _ARRAY_LIMITS.items()
    }
    try:
        cvss = compute_cvss(core["cvssVector"])
    except ValueError as exc:
        raise LLMError(f"LLM report response has an invalid cvssVector: {exc}") from None
    out: dict[str, Any] = {
        "title": core["title"],
        "summary": core["summary"],
        "affectedAsset": core["affectedAsset"],
        "affectedLocation": core["affectedLocation"],
        "description": core["description"],
        "impact": core["impact"],
        "proofOfConcept": core["proofOfConcept"],
        "stepsToReproduce": arrays["stepsToReproduce"],
        "remediation": core["remediation"],
        "references": arrays["references"],
        "evidenceNotes": evidence_notes,
        "limitations": arrays["limitations"],
        "cvssVector": cvss["vector"],
        "cvssScore": cvss["score"],
        "severity": cvss["severity"],
    }
    return out


# --------------------------------------------------------------------------- PNG, managed files
def _png_info_from_bytes(data: bytes) -> dict[str, int] | None:
    """Read PNG signature and IHDR dimensions without Pillow."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 33:
        return None
    if bytes(data[:8]) != b"\x89PNG\r\n\x1a\n":
        return None
    length = int.from_bytes(data[8:12], "big")
    chunk_type = bytes(data[12:16])
    if length != 13 or chunk_type != b"IHDR":
        return None
    width = int.from_bytes(data[16:20], "big")
    height = int.from_bytes(data[20:24], "big")
    if width <= 0 or height <= 0 or width > 50000 or height > 50000:
        return None
    return {"width": width, "height": height}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _managed_path_for(data_dir: Path, rel_file: Any) -> Path | None:
    rel = str(rel_file or "").strip()
    if not rel:
        return None
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts or p.suffix.lower() != ".png":
        return None
    if not p.parts or p.parts[0] != MANAGED_SUBDIR:
        return None
    base = (data_dir / MANAGED_SUBDIR).resolve()
    try:
        target = (data_dir / p).resolve()
    except Exception:
        return None
    try:
        target.relative_to(base)
    except ValueError:
        return None
    if target == base:
        return None
    return target


def _verified_screenshot_bytes(shot: dict[str, Any], data_dir: Path) -> bytes | None:
    target = _managed_path_for(data_dir, shot.get("file"))
    if target is None or not target.is_file():
        return None
    expected = str(shot.get("sha256") or "").strip().lower()
    if not expected:
        return None
    try:
        data = target.read_bytes()
    except OSError:
        return None
    if _sha256_bytes(data) != expected:
        return None
    if _png_info_from_bytes(data) is None:
        return None
    return data


def resolve_managed_screenshot_bytes(record: dict[str, Any], shot_id: str, data_dir: Path) -> bytes | None:
    """Return verified managed PNG bytes for a registered report screenshot, else None."""
    for shot in record.get("screenshots") or []:
        if not isinstance(shot, dict):
            continue
        if str(shot.get("id") or "") == str(shot_id):
            return _verified_screenshot_bytes(shot, data_dir)
    return None


def _new_managed_path(data_dir: Path, finding_id: str, tag: str, *, suffix: str = ".png") -> Path:
    managed_dir = data_dir / MANAGED_SUBDIR
    managed_dir.mkdir(parents=True, exist_ok=True)
    safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", str(finding_id))[:40] or "finding"
    if suffix not in (".png", ".txt"):
        raise ValueError(f"unsupported managed file suffix: {suffix}")
    for _ in range(8):
        name = f"{safe_id}-{int(time.time() * 1000)}-{secrets.token_hex(4)}-{tag}{suffix}"
        path = managed_dir / name
        if not path.exists():
            return path
    raise RuntimeError("Could not allocate a unique managed screenshot filename.")


def _cleanup_paths(paths: list[Path]) -> None:
    for path in paths:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def _discard_created(path: Path | None, created_paths: list[Path]) -> None:
    if path is None:
        return
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
    try:
        created_paths.remove(path)
    except ValueError:
        pass


def _provenance_snapshot(info: dict[str, Any]) -> dict[str, Any]:
    snap: dict[str, Any] = {}
    for key in ("path", "sidecar", "tracked", "integrity_ok", "kind", "method", "sha256",
                "created_utc", "primary_original", "poc_eligible",
                "eligible_with_external_opt_in", "requires_external_opt_in"):
        if key in info:
            value = info.get(key)
            snap[key] = value if not isinstance(value, str) else value[:800]
    warnings = info.get("warnings")
    if isinstance(warnings, list):
        snap["warnings"] = [str(w)[:300] for w in warnings[:10]]
    parents = info.get("parents")
    if isinstance(parents, list):
        snap["parents"] = [
            {"path": str(p.get("path") or "")[:500], "kind": str(p.get("kind") or ""),
             "poc_eligible": bool(p.get("poc_eligible"))}
            for p in parents[:5] if isinstance(p, dict)
        ]
    details = info.get("details")
    if isinstance(details, dict):
        snap["details"] = {
            str(k)[:80]: _clip(v if isinstance(v, str) else _short_json(v, 400), 400)
            for k, v in list(details.items())[:15]
        }
    return snap


def _make_shot(
    *, shot_id: str, managed: Path, data_dir: Path, sha256: str, width: int, height: int,
    size: int, source: str, kind: str, method: str, external: bool,
    requires_external_opt_in: bool, label: str, caption: str, original_path: str,
    provenance_path: str, provenance: dict[str, Any], created_at: str,
    source_url: str | None = None, full_page: bool | None = None,
    target_title: str | None = None, role: str = "screenshot",
    sensitive_data: bool = False, contains_actual_data: bool = False,
    source_file: str | None = None, source_label: str | None = None,
) -> dict[str, Any]:
    try:
        rel = managed.resolve().relative_to(data_dir.resolve()).as_posix()
    except ValueError:
        rel = f"{MANAGED_SUBDIR}/{managed.name}"
    return {
        "id": shot_id,
        "file": rel,
        "filename": managed.name,
        "sha256": sha256,
        "bytes": int(size),
        "width": int(width),
        "height": int(height),
        "source": source,
        "role": role,
        "sensitiveData": bool(sensitive_data),
        "containsActualData": bool(contains_actual_data),
        "sourceFile": source_file,
        "sourceLabel": source_label,
        "kind": kind,
        "method": method,
        "external": bool(external),
        "requiresExternalOptIn": bool(requires_external_opt_in),
        "label": label,
        "caption": caption,
        "originalPath": original_path,
        "provenancePath": provenance_path,
        "provenance": provenance,
        "createdAt": created_at,
        "sourceUrl": source_url,
        "fullPage": full_page,
        "targetTitle": target_title,
    }


def _shot_id(finding_id: str, rel_file: str, sha256: str) -> str:
    digest = hashlib.sha256(f"{finding_id}|{rel_file}|{sha256}".encode("utf-8")).hexdigest()[:12]
    return f"shot-{digest}"


# --------------------------------------------------------------------------- prompt grounding
def _bounded_value(value: Any, *, depth: int = 0, max_str: int = 1200, max_items: int = 30) -> Any:
    if depth > 6:
        return _clip(_short_json(value, max_str), max_str)
    if isinstance(value, str):
        return value[:max_str]
    if isinstance(value, dict):
        return {str(k)[:100]: _bounded_value(v, depth=depth + 1, max_str=max_str, max_items=max_items)
                for k, v in list(value.items())[:max_items]}
    if isinstance(value, (list, tuple)):
        return [_bounded_value(v, depth=depth + 1, max_str=max_str, max_items=max_items)
                for v in value[:max_items]]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return _clip(str(value), max_str)


def _run_brief(db: Database, run_id: str, last_run_id: str | None) -> dict[str, Any]:
    run = db.get_run(run_id)
    if run is None:
        return {"id": run_id, "missing": True, "isLastRun": run_id == last_run_id}
    summary = run.get("summary") if isinstance(run.get("summary"), dict) else {}
    return {
        "id": run["id"],
        "status": run.get("status"),
        "goal": _clip(run.get("goal") or "", 500),
        "startedAt": run.get("startedAt"),
        "finishedAt": run.get("finishedAt"),
        "durationMs": run.get("durationMs"),
        "requests": run.get("requests"),
        "findings": run.get("findings"),
        "newFindings": run.get("newFindings"),
        "targetIds": list(run.get("targetIds") or [])[:20],
        "error": _clip(run.get("error") or "", 500),
        "summary": _bounded_value(summary, max_str=500, max_items=20),
        "isLastRun": str(run_id) == str(last_run_id or ""),
    }


def _relevance_tokens(finding: dict[str, Any], target_dict: dict[str, Any] | None) -> list[str]:
    tokens: set[str] = set()
    if target_dict:
        host = str(target_dict.get("host") or "").strip().lower()
        if host:
            tokens.add(host)
    sources = [
        finding.get("location"), finding.get("title"), finding.get("description"),
        finding.get("remediation"), _short_json(finding.get("evidence"), 3000),
    ]
    for source in sources:
        text = str(source or "")
        for url_match in re.findall(r"https?://[^\s<>\"']+", text, re.IGNORECASE):
            try:
                parts = urlsplit(url_match)
            except Exception:
                continue
            if parts.hostname:
                tokens.add(parts.hostname.lower())
            for segment in (parts.path or "").split("/"):
                seg = segment.strip().lower()
                if len(seg) >= 3:
                    tokens.add(seg[:80])
            if parts.query:
                for piece in parts.query.split("&"):
                    piece = piece.strip().lower()
                    if len(piece) >= 3:
                        tokens.add(piece[:100])
        for endpoint in re.findall(r"endpoint=([^\s)]+)", text, re.IGNORECASE):
            tokens.add(endpoint.strip().lower()[:100])
        for word in re.findall(r"[A-Za-z0-9_./-]{4,}", text):
            cleaned = word.strip("./-").lower()
            if len(cleaned) >= 4 and cleaned not in {
                "http", "https", "this", "that", "with", "from", "have", "were", "been",
                "will", "into", "when", "where", "which", "observed", "missing", "header",
                "headers", "finding", "target", "response",
            }:
                tokens.add(cleaned[:80])
    return sorted(tokens)[:80]


def _relevant_actions(
    finding: dict[str, Any],
    target_dict: dict[str, Any] | None,
    linked_run_ids: list[str],
    actions_by_run: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    tokens = _relevance_tokens(finding, target_dict)
    target_id = str(finding.get("targetId") or "")
    candidates: list[tuple[int, int, str, dict[str, Any]]] = []
    order = 0
    for rid in linked_run_ids:
        for action in actions_by_run.get(rid) or []:
            if target_id and str(action.get("targetId") or "") != target_id:
                continue
            if str(action.get("tool") or "") not in ("mcp.call", "sandbox.exec"):
                continue
            blob = _short_json({
                "label": action.get("label"),
                "arguments": action.get("arguments"),
                "result": action.get("result"),
                "outputText": action.get("outputText"),
            }, 20000).lower()
            score = sum(1 for token in tokens if token and token in blob)
            candidates.append((score, order, rid, action))
            order += 1
    if not candidates:
        return []
    relevant = [item for item in candidates if item[0] > 0]
    if relevant:
        relevant.sort(key=lambda item: (-item[0], -item[1]))
        picked = relevant[:10]
        picked.sort(key=lambda item: item[1])
    else:
        picked = candidates[-8:]
    out: list[dict[str, Any]] = []
    for score, _order, rid, action in picked:
        out.append({
            "runId": rid,
            "targetId": action.get("targetId"),
            "agentId": action.get("agentId"),
            "tool": action.get("tool"),
            "label": _clip(action.get("label") or "", 300),
            "ok": bool(action.get("ok")),
            "error": _clip(action.get("error") or "", 300),
            "arguments": _bounded_value(action.get("arguments"), max_str=600, max_items=20),
            "result": _bounded_value(action.get("result"), max_str=600, max_items=20),
            "outputText": _clip(action.get("outputText") or "", 1200),
            "createdAt": action.get("createdAt"),
            "relevanceHits": score,
        })
    return out


def _prompt_screenshots(shots: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{
        "id": shot.get("id"),
        "source": shot.get("source"),
        "kind": shot.get("kind"),
        "method": shot.get("method"),
        "external": bool(shot.get("external")),
        "requiresExternalOptIn": bool(shot.get("requiresExternalOptIn")),
        "role": shot.get("role"),
        "sensitiveData": bool(shot.get("sensitiveData")),
        "containsActualData": bool(shot.get("containsActualData")),
        "sourceFile": shot.get("sourceFile"),
        "sourceLabel": shot.get("sourceLabel"),
        "sha256": shot.get("sha256"),
        "width": shot.get("width"),
        "height": shot.get("height"),
        "bytes": shot.get("bytes"),
        "label": shot.get("label"),
        "caption": shot.get("caption"),
        "sourceUrl": shot.get("sourceUrl"),
        "createdAt": shot.get("createdAt"),
    } for shot in shots]


def _build_user_prompt(
    *, finding: dict[str, Any], target_dict: dict[str, Any] | None,
    linked_runs: list[dict[str, Any]], actions: list[dict[str, Any]],
    shots: list[dict[str, Any]], response_mode: str,
) -> str:
    finding_payload = {
        "id": finding.get("id"),
        "targetId": finding.get("targetId"),
        "fingerprint": finding.get("fingerprint"),
        "title": _clip(finding.get("title") or "", 500),
        "severity": finding.get("severity"),
        "category": finding.get("category"),
        "status": finding.get("status"),
        "statusNote": _clip(finding.get("statusNote") or "", 1000),
        "confidence": finding.get("confidence"),
        "description": _clip(finding.get("description") or "", 5000),
        "location": _clip(finding.get("location") or "", 800),
        "evidence": _bounded_value(finding.get("evidence"), max_str=1200, max_items=30),
        "remediation": _clip(finding.get("remediation") or "", 3000),
        "references": [str(r)[:600] for r in (finding.get("references") or [])[:20]],
        "firstSeen": finding.get("firstSeen"),
        "lastSeen": finding.get("lastSeen"),
        "lastRunId": finding.get("lastRunId"),
        "seenCount": finding.get("seenCount"),
        "statusHistory": [{
            "fromStatus": h.get("fromStatus"),
            "toStatus": h.get("toStatus"),
            "note": _clip(h.get("note") or "", 800),
            "actor": h.get("actor"),
            "runId": h.get("runId"),
            "createdAt": h.get("createdAt"),
        } for h in (finding.get("statusHistory") or [])[:20] if isinstance(h, dict)],
    }
    payload = {
        "finding": finding_payload,
        "target": target_dict if target_dict is not None else {"id": finding.get("targetId")},
        "linkedRuns": linked_runs,
        "runActions": actions,
        "screenshots": _prompt_screenshots(shots),
        "responseMode": response_mode,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


# --------------------------------------------------------------------------- ProofFrame MCP integration
class _ProofFrame:
    """Lazy stdio MCP client for the configured real ProofFrame server."""

    def __init__(self, config: AppConfig):
        self.server_name = str(config.reporting.proofframeServer or "").strip()
        servers = config.engine.effective_extra_mcp_servers()
        self.spec: dict[str, Any] | None = servers.get(self.server_name) if self.server_name else None
        self.client: MCPClient | None = None
        self.start_error: str | None = None

    @property
    def configured(self) -> bool:
        return self.spec is not None

    def ensure_client(self) -> MCPClient:
        if self.client is not None:
            return self.client
        if self.spec is None:
            raise MCPError(
                f"ProofFrame MCP server '{self.server_name or '(blank)'}' is not configured "
                "under engine.extraMcpServers."
            )
        if self.start_error:
            raise MCPError(self.start_error)
        try:
            command = shlex.split(str(self.spec.get("command") or "").strip())
        except ValueError as exc:
            self.start_error = f"Invalid ProofFrame MCP command: {exc}"
            raise MCPError(self.start_error) from None
        if not command:
            self.start_error = "ProofFrame MCP command is empty."
            raise MCPError(self.start_error)
        raw_env = self.spec.get("env") if isinstance(self.spec.get("env"), dict) else {}
        env = {str(k): str(v) for k, v in raw_env.items()}
        client = MCPClient(command=command, timeout=float(self.spec.get("timeoutSeconds") or 60.0), env=env)
        try:
            client.start()
        except MCPError as exc:
            self.start_error = str(exc)
            try:
                client.stop()
            except Exception:
                pass
            raise
        self.client = client
        return client

    def inspect(self, path: Path) -> dict[str, Any]:
        raw = self.ensure_client().call_tool("inspect_provenance", {"file_path": str(path)})
        parsed = raw.get("parsed")
        if not isinstance(parsed, dict):
            raise MCPError(f"inspect_provenance returned no JSON object: {_clip(raw.get('text') or '', 200)}")
        return parsed

    def capture_browser_tab(self, *, port: int, target_id: str, output_path: Path) -> dict[str, Any]:
        return self.ensure_client().call_tool("capture_browser_tab", {
            "port": int(port),
            "target_id": str(target_id),
            "output_path": str(output_path),
            "full_page": True,
        })

    def render_terminal_log(self, *, source_path: Path, output_path: Path,
                            title: str, last_lines: int) -> tuple[dict[str, Any], dict[str, Any]]:
        raw = self.ensure_client().call_tool("render_terminal_log", {
            "file_path": str(source_path),
            "output_path": str(output_path),
            "title": _clip(title, 120),
            "last_lines": int(last_lines),
            "mask_pii": False,
        })
        parsed = raw.get("parsed")
        if not isinstance(parsed, dict):
            raise MCPError(f"render_terminal_log returned no JSON object: {_clip(raw.get('text') or '', 200)}")
        return raw, parsed

    def stop(self) -> None:
        client = self.client
        self.client = None
        if client is not None:
            try:
                client.stop()
            except Exception:
                pass


def _accept_provenance(info: dict[str, Any]) -> tuple[bool, str, bool]:
    """Decide whether a ProofFrame inspect result is trustworthy report evidence."""
    if not isinstance(info, dict):
        return False, "inspect_provenance returned no metadata", False
    kind = str(info.get("kind") or "untracked")
    if not info.get("tracked"):
        return False, "file is not tracked by a ProofFrame provenance sidecar", False
    if not info.get("integrity_ok"):
        warnings = "; ".join(str(w) for w in (info.get("warnings") or [])[:3])
        return False, "ProofFrame integrity check failed" + (f": {warnings}" if warnings else ""), False
    if kind in _GENERATED_KINDS:
        return False, f"provenance kind '{kind}' is an illustrative rendering, not a screenshot", False
    if kind not in _ACCEPTED_PROVENANCE_KINDS:
        return False, f"unsupported provenance kind '{kind}'", False
    if kind == "imported_external_screenshot":
        return True, "", True
    if kind == "native_screenshot":
        if not info.get("poc_eligible"):
            return False, "native screenshot is not PoC eligible", False
        return True, "", False
    # annotated_image / comparison_composite
    if not (info.get("poc_eligible") or info.get("eligible_with_external_opt_in")):
        return False, f"{kind} does not have a valid verified parent lineage", False
    parents = info.get("parents") if isinstance(info.get("parents"), list) else []
    external = any(
        isinstance(p, dict) and str(p.get("kind") or "") == "imported_external_screenshot"
        for p in parents
    )
    if not info.get("poc_eligible") and info.get("eligible_with_external_opt_in"):
        external = True
    return True, "", external


_PNG_PATH_RE = re.compile(r"(?:[A-Za-z]:[\\/]|/)[^\s\"'<>|]+?\.png(?![A-Za-z0-9_.-])", re.IGNORECASE)


def _iter_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_strings(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)


def _collect_png_candidates(
    finding: dict[str, Any],
    linked_run_ids: list[str],
    actions_by_run: dict[str, list[dict[str, Any]]],
) -> list[Path]:
    strings: list[str] = list(_iter_strings(finding.get("evidence")))
    for rid in linked_run_ids:
        for action in actions_by_run.get(rid) or []:
            if str(action.get("tool") or "") != "mcp.call":
                continue
            strings.extend(_iter_strings(action.get("arguments")))
            strings.extend(_iter_strings(action.get("result")))
            output = action.get("outputText")
            if isinstance(output, str):
                strings.append(output)
    candidates: list[Path] = []
    seen: set[Path] = set()
    for text in strings:
        for match in _PNG_PATH_RE.findall(text):
            raw = match.strip()
            if raw.startswith("file://"):
                raw = raw[7:]
            try:
                resolved = Path(raw).expanduser().resolve()
            except Exception:
                continue
            if resolved in seen or resolved.suffix.lower() != ".png":
                continue
            try:
                if not resolved.is_file():
                    continue
            except OSError:
                continue
            seen.add(resolved)
            candidates.append(resolved)
            if len(candidates) >= 40:
                return candidates
    return candidates


def _collect_reused_screenshots(
    *,
    db: Database,
    finding: dict[str, Any],
    linked_run_ids: list[str],
    actions_by_run: dict[str, list[dict[str, Any]]],
    pf: _ProofFrame,
    data_dir: Path,
    finding_id: str,
    created_paths: list[Path],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    candidates = _collect_png_candidates(finding, linked_run_ids, actions_by_run)
    audit: dict[str, Any] = {
        "candidateCount": len(candidates),
        "rejected": [],
        "rejectedCount": 0,
        "reuseSkipped": None,
        "proofFrameError": None,
        "reusedCount": 0,
    }
    if not candidates:
        return [], audit
    if not pf.configured:
        audit["reuseSkipped"] = (
            f"ProofFrame MCP server '{pf.server_name or '(blank)'}' is not configured; "
            "existing PNG paths were not trusted."
        )
        return [], audit
    verified: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for path in candidates:
        try:
            info = pf.inspect(path)
        except MCPError as exc:
            audit["proofFrameError"] = _clip(str(exc), 300)
            rejected.append({"path": str(path), "reason": f"inspect_provenance failed: {_clip(str(exc), 200)}"})
            continue
        ok, reason, external = _accept_provenance(info)
        if not ok:
            rejected.append({"path": str(path), "reason": reason[:300]})
            continue
        try:
            raw_source = path.read_bytes()
        except OSError as exc:
            rejected.append({"path": str(path), "reason": f"file is unreadable: {exc}"})
            continue
        png = _png_info_from_bytes(raw_source)
        if png is None:
            rejected.append({"path": str(path), "reason": "file is not a valid PNG"})
            continue
        expected_sha = str(info.get("sha256") or "").strip().lower()
        if expected_sha and _sha256_bytes(raw_source) != expected_sha:
            rejected.append({"path": str(path), "reason": "file bytes do not match ProofFrame sha256"})
            continue
        kind = str(info.get("kind") or "")
        verified.append({
            "path": path,
            "info": info,
            "png": png,
            "external": external,
            "rank": _PROVENANCE_RANK.get(kind, 9),
            "order": len(verified),
        })
    # Prefer native/derived evidence before external imports; keep original order within a rank.
    verified.sort(key=lambda item: (int(item["rank"]), int(item["order"])))
    shots: list[dict[str, Any]] = []
    for item in verified:
        if len(shots) >= MAX_SCREENSHOTS:
            break
        source_path: Path = item["path"]
        info = item["info"]
        png = item["png"]
        dest: Path | None = None
        try:
            dest = _new_managed_path(data_dir, finding_id, "reused")
            shutil.copyfile(source_path, dest)
            created_paths.append(dest)
            copied = dest.read_bytes()
            sha = _sha256_bytes(copied)
            if info.get("sha256") and sha != str(info.get("sha256")).strip().lower():
                _discard_created(dest, created_paths)
                rejected.append({"path": str(source_path), "reason": "copied bytes hash mismatch"})
                continue
            copied_png = _png_info_from_bytes(copied)
            if copied_png is None:
                _discard_created(dest, created_paths)
                rejected.append({"path": str(source_path), "reason": "copied bytes are not a valid PNG"})
                continue
        except Exception as exc:
            _discard_created(dest, created_paths)
            rejected.append({"path": str(source_path), "reason": f"could not copy verified screenshot: {exc}"})
            continue
        kind = str(info.get("kind") or "")
        method = str(info.get("method") or "")
        external = bool(item["external"])
        rel_file = f"{MANAGED_SUBDIR}/{dest.name}"
        shot_id = _shot_id(finding_id, rel_file, sha)
        sidecar = str(info.get("sidecar") or (source_path.with_name(source_path.name + ".proofframe.json")))
        if external:
            label = "Reused imported external screenshot (origin unverified)"
            caption = (
                f"Existing external screenshot '{source_path.name}' verified by ProofFrame provenance as "
                f"kind {kind} ({method or 'recorded method'}; {copied_png['width']}×{copied_png['height']}; "
                f"sha256 {sha[:12]}…). ProofFrame did not observe its capture, so its origin cannot be "
                "independently verified."
            )
        else:
            label = f"Reused ProofFrame {kind}"
            caption = (
                f"Existing ProofFrame evidence '{source_path.name}' re-verified via inspect_provenance "
                f"(kind: {kind}; method: {method or 'recorded'}; {copied_png['width']}×{copied_png['height']}; "
                f"sha256 {sha[:12]}…)."
            )
        shots.append(_make_shot(
            shot_id=shot_id, managed=dest, data_dir=data_dir, sha256=sha,
            width=int(copied_png["width"]), height=int(copied_png["height"]), size=len(copied),
            source="reused", kind=kind, method=method, external=external,
            requires_external_opt_in=bool(info.get("requires_external_opt_in") or external),
            label=label, caption=caption, original_path=str(source_path), provenance_path=sidecar,
            provenance=_provenance_snapshot(info), created_at=str(info.get("created_utc") or now_iso()),
            role="external_evidence" if external else "native_evidence",
        ))
    audit["reusedCount"] = len(shots)
    audit["rejected"] = rejected[:20]
    audit["rejectedCount"] = len(rejected)
    return shots, audit


# --------------------------------------------------------------------------- impact evidence render
def _is_artifact_reference(text: str) -> bool:
    s = str(text or "").strip()
    if not s:
        return False
    low = s.lower()
    if low.endswith((".png", ".jpg", ".jpeg", ".webp", ".proofframe.json")):
        return True
    if low.startswith("data:image/"):
        return True
    if len(s) > 300 and s.startswith("iVBOR"):
        return True
    return False


def _clean_evidence_for_render(value: Any, *, depth: int = 0) -> Any:
    if depth > 6:
        return None
    if isinstance(value, str):
        if _is_artifact_reference(value):
            return None
        text = value.strip()
        return text or None
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if str(key).lower() in ("screenshots", "screenshot_paths", "images", "proof_paths",
                                    "managedfiles", "managed_files"):
                continue
            cleaned = _clean_evidence_for_render(item, depth=depth + 1)
            if cleaned not in (None, "", {}, []):
                out[str(key)] = cleaned
        return out
    if isinstance(value, (list, tuple)):
        items = []
        for item in value:
            cleaned = _clean_evidence_for_render(item, depth=depth + 1)
            if cleaned not in (None, "", {}, []):
                items.append(cleaned)
        return items[:50]
    return value


def _format_impact_text(value: Any) -> str:
    cleaned = _clean_evidence_for_render(value)
    if cleaned in (None, "", {}, []):
        return ""
    if isinstance(cleaned, dict) and set(cleaned.keys()) == {"observed"} and isinstance(cleaned.get("observed"), str):
        return str(cleaned["observed"]).strip()
    if isinstance(cleaned, (dict, list)):
        return json.dumps(cleaned, ensure_ascii=False, indent=2, default=str)
    return str(cleaned).strip()


def _pretty_if_json(text: str) -> str:
    stripped = str(text or "").strip()
    if not stripped or stripped[0] not in "{[":
        return stripped
    try:
        parsed = json.loads(stripped)
    except Exception:
        return stripped
    if isinstance(parsed, (dict, list)):
        return json.dumps(parsed, ensure_ascii=False, indent=2, default=str)
    return stripped


_ARTIFACT_METADATA_KEYS = frozenset({
    "path", "provenance_path", "sidecar", "sha256", "target_id", "target_title",
    "source_type", "status", "method", "label", "poc_primary", "full_page",
    "activated_tab", "verify", "message", "error", "iserror", "source",
    "width", "height", "bytes", "id", "type", "ok",
})


def _json_has_only_artifact_metadata(text: str) -> bool:
    stripped = str(text or "").strip()
    if not stripped or stripped[0] not in "{[":
        return False
    try:
        parsed = json.loads(stripped)
    except Exception:
        return False

    def leaves(value: Any) -> list[Any]:
        if isinstance(value, dict):
            out: list[Any] = []
            for key, item in value.items():
                if str(key).lower() in _ARTIFACT_METADATA_KEYS:
                    continue
                out.extend(leaves(item))
            return out
        if isinstance(value, list):
            out = []
            for item in value:
                out.extend(leaves(item))
            return out
        return [value]

    meaningful: list[str] = []
    for value in leaves(parsed):
        if value is None or isinstance(value, bool):
            continue
        s = str(value).strip()
        if not s or _is_artifact_reference(s):
            continue
        meaningful.append(s)
    if not meaningful:
        return True
    return all(
        len(item) <= 24 and re.fullmatch(r"[A-Za-z0-9_.:/+-]+", item) is not None
        for item in meaningful
    ) and len(meaningful) <= 2


def _substantive_impact_text(text: str) -> bool:
    s = str(text or "").strip()
    if len(s) < MIN_IMPACT_TEXT_CHARS:
        return False
    low = s.lower()
    if low in ("none", "ok", "success", "true", "false"):
        return False
    if "base64" in low and "data:image" in low:
        return False
    if _json_has_only_artifact_metadata(s):
        return False
    return True


def _impact_data_bonus(text: str) -> int:
    s = str(text or "").strip()
    if not s:
        return 0
    bonus = 0
    low = s.lower()
    if s.startswith(("{", "[")):
        try:
            json.loads(s)
            bonus += 6
        except Exception:
            if '"' in s and ":" in s:
                bonus += 3
    elif '"' in s and ":" in s and ("{" in s or "[" in s):
        bonus += 3
    if "\n" in s:
        bonus += 2
    if len(s) >= 240:
        bonus += 3
    elif len(s) >= 120:
        bonus += 1
    keyword_hits = 0
    for key in ("email", "user", "account", "policy", "claim", "phone", "address",
                "password", "question", "answer", "secret", "token", "role", "admin",
                "name", "customer", "record", "data"):
        keyword_hits += low.count(key)
    if keyword_hits:
        bonus += min(8, 2 * keyword_hits)
    return bonus


_FILE_LISTING_RE = re.compile(r"^[-dl][rwxstST-]{9}[ .]")
_META_EVIDENCE_RE = re.compile(
    r"(?i)(screenshot capture not completed|windows_capture_available|cdp_not_available|"
    r"proof ?frame screenshot|capture (?:tool )?(?:failed|unavailable)|screenshot not (?:completed|available))"
)
_WRITE_REDIRECT_RE = re.compile(r"(?i)\b(?:cat|tee)\b[^\n]*(?:<<|>>?|\s>\s*)")
_HTTP_CMD_RE = re.compile(
    r"(?i)\b(curl|wget|http|https|urllib|requests|fetch|playwright|browser|navigate|"
    r"graphql|grpc|socket|api|mitm|proxy)\b"
)


def _looks_like_file_listing_output(text: str) -> bool:
    s = str(text or "")
    lines = s.splitlines()[:40]
    perm_lines = sum(1 for line in lines if _FILE_LISTING_RE.match(line.strip()))
    if perm_lines >= 2:
        return True
    if perm_lines >= 1 and "total " in s[:300]:
        return True
    return False


def _looks_like_non_data_output(text: str, detail: str, tool: str) -> bool:
    if _looks_like_file_listing_output(text):
        return True
    if tool == "sandbox.exec":
        cmd = str(detail or "")
        if _WRITE_REDIRECT_RE.search(cmd):
            return True
        if re.search(r"(?i)\b(?:mkdir|rm|mv|cp|chmod|chown|touch|ls|find|stat|du|file)\b", cmd) \
                and not re.search(r"(?i)\b(?:curl|wget|python|node|playwright|urllib|requests)\b", cmd):
            return True
    return False


def _looks_like_meta_evidence(text: str) -> bool:
    s = str(text or "").strip()
    if not s or not _META_EVIDENCE_RE.search(s):
        return False
    # If the evidence also embeds actual structured/response data, keep it.
    if re.search(r'"[^"\n]{1,40}"\s*:\s*', s) or "@" in s:
        return False
    return True


def _action_impact_output(action: dict[str, Any]) -> tuple[str, str]:
    tool = str(action.get("tool") or "")
    args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
    res = action.get("result") if isinstance(action.get("result"), dict) else {}
    if tool == "sandbox.exec":
        stdout = res.get("stdout")
        if isinstance(stdout, str) and stdout.strip():
            return stdout.strip(), str(args.get("command") or "")
        return "", str(args.get("command") or "")
    if tool == "mcp.call":
        inner: Any = res
        if isinstance(res, dict):
            if res.get("isError"):
                return "", str(args.get("tool") or "")
            if "result" in res:
                inner = res.get("result")
        text = ""
        if isinstance(inner, str):
            text = inner
        elif isinstance(inner, (dict, list)):
            text = json.dumps(inner, ensure_ascii=False, indent=2, default=str)
        if not text:
            out = action.get("outputText")
            if isinstance(out, str):
                text = out
        if len(text) > 12000:
            text = text[:12000]
        return text.strip(), str(args.get("tool") or "")
    return "", ""


def _impact_key_tokens(finding: dict[str, Any]) -> set[str]:
    tokens: set[str] = set()
    location = str(finding.get("location") or "")
    for match in re.findall(r"https?://[^\s<>\"']+", location, re.IGNORECASE):
        try:
            path = urlsplit(match).path or ""
            query = urlsplit(match).query or ""
        except Exception:
            continue
        for segment in path.split("/"):
            seg = segment.strip().lower()
            if len(seg) >= 3:
                tokens.add(seg)
        for piece in query.split("&"):
            piece = piece.strip().lower()
            if len(piece) >= 3:
                tokens.add(piece[:60])
    for endpoint in re.findall(r"endpoint=([^\s),]+)", location, re.IGNORECASE):
        endpoint = endpoint.strip().lower()
        for segment in endpoint.split("/"):
            if len(segment) >= 3:
                tokens.add(segment)
    for word in re.findall(r"[A-Za-z0-9_.-]{4,}", str(finding.get("title") or "")):
        cleaned = word.strip(".-").lower()
        if len(cleaned) >= 4 and cleaned not in {
            "with", "from", "that", "this", "unauthenticated", "exposes", "access",
            "recorded", "finding", "endpoint", "return", "returns",
        }:
            tokens.add(cleaned[:60])
    return tokens


def _select_impact_candidate(
    finding: dict[str, Any], target_dict: dict[str, Any] | None,
    linked_run_ids: list[str], actions_by_run: dict[str, list[dict[str, Any]]],
) -> dict[str, Any] | None:
    tokens = _relevance_tokens(finding, target_dict)
    key_tokens = _impact_key_tokens(finding)
    target_id = str(finding.get("targetId") or "")
    candidates: list[dict[str, Any]] = []

    evidence_text = _format_impact_text(finding.get("evidence"))
    if _substantive_impact_text(evidence_text) and not _looks_like_meta_evidence(evidence_text):
        text = _pretty_if_json(evidence_text)
        low = text.lower()
        score = (
            6
            + sum(3 for token in tokens if token and token in low)
            + 5 * sum(1 for token in key_tokens if token in low)
            + _impact_data_bonus(text)
        )
        candidates.append({
            "text": text,
            "score": score,
            "source_label": "finding evidence recorded by the agent",
            "kind": "evidence",
            "detail": "",
            "created_at": str(finding.get("lastSeen") or finding.get("firstSeen") or ""),
        })

    for rid in linked_run_ids:
        for action in actions_by_run.get(rid) or []:
            if target_id and str(action.get("targetId") or "") != target_id:
                continue
            tool = str(action.get("tool") or "")
            if tool not in ("sandbox.exec", "mcp.call"):
                continue
            text, detail = _action_impact_output(action)
            if not _substantive_impact_text(text):
                continue
            stripped = text.strip()
            if _looks_like_non_data_output(stripped, detail, tool):
                continue
            text_low = stripped.lower()
            cmd_low = detail.lower()
            score = (
                4 * sum(3 for token in tokens if token and token in text_low)
                + sum(3 for token in tokens if token and token in cmd_low)
                + 5 * sum(1 for token in key_tokens if token in text_low)
                + 2 * sum(1 for token in key_tokens if token in cmd_low)
                + _impact_data_bonus(stripped)
            )
            if _HTTP_CMD_RE.search(detail):
                score += 4
            if tool == "sandbox.exec":
                score += 1
            args = action.get("arguments") if isinstance(action.get("arguments"), dict) else {}
            agent_name = str(args.get("agentName") or "agent")
            step = args.get("step")
            if tool == "sandbox.exec":
                source_label = (
                    f"sandbox stdout · {agent_name} step {step} · command: {_clip(detail, 100)}"
                )
                kind = "sandbox"
            else:
                source_label = f"MCP tool {detail or 'result'} · {agent_name} step {step}"
                kind = "mcp"
            candidates.append({
                "text": _pretty_if_json(stripped),
                "score": score,
                "source_label": source_label,
                "kind": kind,
                "detail": detail,
                "created_at": str(action.get("createdAt") or ""),
            })
    if not candidates:
        return None
    candidates.sort(key=lambda item: (-int(item["score"]), -len(str(item["text"]))))
    return candidates[0]


def _wrap_impact_line(line: str, width: int) -> list[str]:
    text = str(line or "").replace("\t", "  ")
    width = max(8, int(width))
    if len(text) <= width:
        return [text]
    stripped = text.lstrip()
    if not stripped:
        return [""]
    indent = text[: len(text) - len(stripped)]
    # Cap indentation so the continuation prefix always leaves room for the body and
    # every iteration consumes part of the remaining text (long/whitespace-only lines
    # must never stall wrapping or grow the output unboundedly).
    max_indent = max(0, min(len(indent), width // 2 - 2))
    first_prefix = indent[:max_indent]
    continuation = first_prefix + "  "
    out: list[str] = []
    rest = stripped
    first = True
    while rest:
        lead = first_prefix if first else continuation
        avail = max(1, width - len(lead))
        if len(rest) <= avail:
            out.append((lead + rest).rstrip())
            break
        cut = rest.rfind(" ", 0, avail + 1)
        if cut <= 0:
            cut = avail
        piece = rest[:cut].rstrip()
        if not piece:
            piece = rest[:avail]
            cut = avail
        out.append((lead + piece).rstrip())
        rest = rest[cut:].lstrip()
        first = False
    return out or [""]


def _build_impact_source_text(finding: dict[str, Any], finding_id: str,
                              candidate: dict[str, Any]) -> tuple[str, list[str]]:
    header = [
        "RedTeam Harness - recorded impact evidence",
        f"Finding: {finding_id} - {_clip(finding.get('title') or '', 90)}",
        f"Severity/category: {_clip(finding.get('severity') or 'unknown', 30)} / {_clip(finding.get('category') or '', 50)}",
        f"Location: {_clip(finding.get('location') or '', 100)}",
        f"Source: {_clip(candidate.get('source_label') or 'recorded run evidence', 100)}",
        f"Recorded: {_clip(candidate.get('created_at') or finding.get('lastSeen') or '', 70)}",
        "------------------------------------------------------------------------------------------------",
    ]
    data_lines: list[str] = []
    truncated_chars = 0
    data_text = str(candidate.get("text") or "")
    for raw_line in data_text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        clean = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", raw_line)
        clean = "".join(ch if ch == "\t" or ord(ch) >= 32 else " " for ch in clean)
        wrapped = _wrap_impact_line(clean, IMPACT_WRAP_WIDTH) or [""]
        for segment in wrapped:
            if len(data_lines) >= MAX_IMPACT_DATA_LINES:
                truncated_chars += len(segment) + 1
                continue
            data_lines.append(segment)
    if truncated_chars:
        data_lines = data_lines[: max(0, MAX_IMPACT_DATA_LINES - 1)]
        data_lines.append(
            f"... [excerpt truncated: {truncated_chars}+ more recorded characters; see raw source file]"
        )
    lines = header + data_lines
    return "\n".join(lines) + "\n", lines


def _render_impact_evidence_screenshot(
    *, config: AppConfig, pf: _ProofFrame, finding: dict[str, Any], finding_id: str,
    target_dict: dict[str, Any] | None, linked_run_ids: list[str],
    actions_by_run: dict[str, list[dict[str, Any]]], data_dir: Path,
    created_paths: list[Path], audit: dict[str, Any],
) -> dict[str, Any] | None:
    if not pf.configured:
        audit["impactSkipped"] = (
            f"ProofFrame MCP server '{pf.server_name or '(blank)'}' is not configured."
        )
        return None
    candidate = _select_impact_candidate(finding, target_dict, linked_run_ids, actions_by_run)
    if candidate is None:
        audit["impactSkipped"] = (
            "No substantive recorded response/evidence text was available for an impact evidence screenshot."
        )
        return None
    managed_dir = (data_dir / MANAGED_SUBDIR).resolve()
    source_path: Path | None = None
    output_path: Path | None = None
    sidecar: Path | None = None
    rendered_path: Path | None = None
    try:
        source_text, lines = _build_impact_source_text(finding, finding_id, candidate)
        source_path = _new_managed_path(data_dir, finding_id, "impact-source", suffix=".txt")
        source_path.write_text(source_text, encoding="utf-8")
        created_paths.append(source_path)
        output_path = _new_managed_path(data_dir, finding_id, "impact", suffix=".png")
        sidecar = output_path.with_name(output_path.name + ".proofframe.json")
        raw, parsed = pf.render_terminal_log(
            source_path=source_path, output_path=output_path,
            title=f"Recorded impact data - {finding_id}",
            last_lines=max(1, min(75, len(lines))),
        )
        if raw.get("isError") or str(parsed.get("status") or "") != "OK":
            raise MCPError(
                "render_terminal_log failed: "
                + _clip(parsed.get("message") or parsed.get("status") or raw.get("text") or "", 200)
            )
        rendered_path = Path(str(parsed.get("path") or output_path)).expanduser().resolve()
        if rendered_path.parent != managed_dir or rendered_path.suffix.lower() != ".png":
            raise MCPError("ProofFrame render_terminal_log returned an unexpected output path.")
        sidecar = rendered_path.with_name(rendered_path.name + ".proofframe.json")
        info = pf.inspect(rendered_path)
        if not info.get("tracked") or not info.get("integrity_ok") or str(info.get("kind") or "") != "rendered_terminal_log":
            raise MCPError(
                "rendered impact evidence failed ProofFrame provenance verification "
                f"(kind={info.get('kind') or 'untracked'})"
            )
        data = rendered_path.read_bytes()
        png = _png_info_from_bytes(data)
        if png is None:
            raise MCPError("rendered impact evidence is not a valid PNG")
        sha = _sha256_bytes(data)
        expected = str(info.get("sha256") or "").strip().lower()
        if expected and expected != sha:
            raise MCPError("rendered impact evidence hash did not match ProofFrame provenance")
        rel_file = f"{MANAGED_SUBDIR}/{rendered_path.name}"
        shot = _make_shot(
            shot_id=_shot_id(finding_id, rel_file, sha),
            managed=rendered_path, data_dir=data_dir, sha256=sha,
            width=int(png["width"]), height=int(png["height"]), size=len(data),
            source="impact_rendered", kind="rendered_terminal_log",
            method=str(info.get("method") or "offline_text_visualization"),
            external=False, requires_external_opt_in=False,
            label="Impact evidence — actual data disclosed (rendered from recorded response)",
            caption=(
                f"Rendered by ProofFrame render_terminal_log (mask_pii=false) from "
                f"{candidate['source_label']}; shows the actual recorded data for {finding_id}. "
                "This is an evidence-text rendering generated from the recorded response/evidence, "
                "not a native browser or window screenshot."
            ),
            original_path=str(rendered_path),
            provenance_path=str(info.get("sidecar") or sidecar),
            provenance=_provenance_snapshot(info),
            created_at=str(info.get("created_utc") or now_iso()),
            role="impact_evidence", sensitive_data=True, contains_actual_data=True,
            source_file=f"{MANAGED_SUBDIR}/{source_path.name}",
            source_label=str(candidate.get("source_label") or ""),
        )
        if rendered_path not in created_paths:
            created_paths.append(rendered_path)
        if sidecar.exists() and sidecar not in created_paths:
            created_paths.append(sidecar)
        audit["impactRendered"] = True
        audit["impactSourceFile"] = shot["sourceFile"]
        audit["impactSourceLabel"] = shot["sourceLabel"]
        return shot
    except Exception as exc:
        _discard_created(output_path, created_paths)
        if rendered_path != output_path:
            _discard_created(rendered_path, created_paths)
        if sidecar is not None:
            _discard_created(sidecar, created_paths)
        _discard_created(source_path, created_paths)
        audit["impactError"] = _clip(f"{type(exc).__name__}: {exc}", 300)
        return None


# --------------------------------------------------------------------------- Chromium resolution + capture
def _resolve_executable(value: str) -> str | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    if "/" in raw or os.sep in raw:
        path = Path(raw).expanduser()
        try:
            if path.is_file() and os.access(str(path), os.X_OK):
                return str(path)
        except OSError:
            return None
        return None
    which = shutil.which(raw)
    return which or None


def resolve_chromium(config: AppConfig) -> str:
    """Resolve Chromium per reporting.chromiumPath, env, then PATH; explicit config never falls back."""
    explicit = str(config.reporting.chromiumPath or "").strip()
    if explicit:
        found = _resolve_executable(explicit)
        if found:
            return found
        raise ChromiumUnavailableError(
            f"Configured reporting.chromiumPath '{explicit}' is not an executable file."
        )
    for env_name in ("REDTEAM_CHROMIUM", "CHROMIUM_PATH"):
        env_value = str(os.environ.get(env_name, "") or "").strip()
        if env_value:
            found = _resolve_executable(env_value)
            if found:
                return found
            raise ChromiumUnavailableError(
                f"Chromium path from {env_name} ('{env_value}') is not executable."
            )
    for name in ("chromium", "chromium-browser", "google-chrome"):
        which = shutil.which(name)
        if which:
            return which
    fallback = "/usr/bin/chromium"
    if Path(fallback).is_file() and os.access(fallback, os.X_OK):
        return fallback
    raise ChromiumUnavailableError(
        "Chromium executable is unavailable (set reporting.chromiumPath or install chromium)."
    )


def _normalize_proxy(raw: Any) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in s):
        return ""
    if "://" not in s:
        s = "http://" + s
    scheme = s.split("://", 1)[0].lower()
    if scheme not in ("http", "https", "socks4", "socks5"):
        return ""
    return s


def resolve_browser_proxy(config: AppConfig) -> str:
    for candidate in (
        config.reporting.browserProxy,
        os.environ.get("REDTEAM_BROWSER_PROXY", ""),
        os.environ.get("HTTPS_PROXY", ""),
        os.environ.get("HTTP_PROXY", ""),
    ):
        proxy = _normalize_proxy(candidate)
        if proxy:
            return proxy
    return ""


def resolve_browser_user_agent(config: AppConfig) -> str:
    for candidate in (
        config.reporting.browserUserAgent,
        os.environ.get("REDTEAM_BROWSER_USER_AGENT", ""),
    ):
        text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(candidate or "")).strip()
        if text:
            return text
    return DEFAULT_BROWSER_UA


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_cdp_page(port: int, proc: subprocess.Popen[bytes], timeout: float) -> dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout
    first_seen: dict[str, float] = {}
    last_error = ""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise _CaptureWaitError(
                f"Chromium exited before the page was ready (exit code {proc.returncode})."
            )
        try:
            with opener.open(f"http://127.0.0.1:{port}/json/list", timeout=1.5) as resp:
                payload = resp.read(2 * 1024 * 1024)
            items = json.loads(payload.decode("utf-8", "replace"))
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            time.sleep(0.15)
            continue
        if not isinstance(items, list):
            time.sleep(0.15)
            continue
        for item in items:
            if not isinstance(item, dict) or item.get("type") != "page":
                continue
            url = str(item.get("url") or "")
            if url.startswith("chrome-error://"):
                raise _CaptureWaitError(
                    f"Chromium could not load the screenshot URL (chrome-error page: {url[:160]})."
                )
            if not url or url == "about:blank":
                continue
            if not item.get("webSocketDebuggerUrl"):
                continue
            title = str(item.get("title") or "").strip()
            if title:
                return item
            key = str(item.get("id") or "")
            now = time.monotonic()
            if key not in first_seen:
                first_seen[key] = now
            elif now - first_seen[key] >= 2.0:
                return item
        time.sleep(0.15)
    detail = f" ({last_error})" if last_error else ""
    raise _CaptureWaitError(f"Chromium did not finish loading the page within {timeout:g}s{detail}.")


def _terminate_process_group(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is not None:
            return
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except (AttributeError, ProcessLookupError, PermissionError):
            proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (AttributeError, ProcessLookupError, PermissionError):
                proc.kill()
            try:
                proc.wait(timeout=2)
            except Exception:
                pass
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _capture_fresh_screenshot(
    *, config: AppConfig, pf: _ProofFrame, finding_id: str, url: str | None,
    data_dir: Path, created_paths: list[Path],
) -> dict[str, Any]:
    if not url:
        return {"status": "unavailable", "reason": "No finding URL was available for screenshot capture.", "shot": None}
    try:
        normalized_url = validate_screenshot_url(url)
    except ValueError as exc:
        return {"status": "unavailable", "reason": f"No valid http(s) URL was available for screenshot capture: {exc}", "shot": None}
    try:
        chromium = resolve_chromium(config)
    except ChromiumUnavailableError as exc:
        return {"status": "unavailable", "reason": str(exc), "shot": None}
    if not pf.configured:
        return {
            "status": "unavailable",
            "reason": (
                f"ProofFrame MCP server '{pf.server_name or '(blank)'}' is not configured under "
                "engine.extraMcpServers."
            ),
            "shot": None,
        }
    timeout = float(config.reporting.captureTimeoutSeconds or 45.0)
    proxy = resolve_browser_proxy(config)
    user_agent = resolve_browser_user_agent(config)
    try:
        out_path = _new_managed_path(data_dir, finding_id, "capture")
    except Exception as exc:
        return {"status": "failed", "reason": f"Could not allocate a screenshot output path: {exc}", "shot": None}
    sidecar_path = out_path.with_name(out_path.name + ".proofframe.json")
    profile_dir = Path(tempfile.mkdtemp(prefix="rt-report-chromium-"))
    proc: subprocess.Popen[bytes] | None = None
    local_paths: list[Path] = [out_path, sidecar_path]
    success = False
    try:
        port = _free_port()
        command = [
            chromium,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            f"--remote-debugging-port={port}",
            f"--remote-allow-origins=http://localhost:{port}",
            f"--user-data-dir={profile_dir}",
            "--window-size=1440,1000",
            f"--user-agent={user_agent}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-sync",
            "--metrics-recording-only",
            "--password-store=basic",
        ]
        if proxy:
            command.extend([
                f"--proxy-server={proxy}",
                "--proxy-bypass-list=localhost;127.0.0.1;::1;169.254.169.254",
            ])
        command.append(normalized_url)
        try:
            proc = subprocess.Popen(
                command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError as exc:
            return {"status": "failed", "reason": f"Could not launch Chromium: {exc}", "shot": None}
        page = _wait_for_cdp_page(port, proc, timeout)
        time.sleep(0.6)
        raw = pf.capture_browser_tab(port=port, target_id=str(page.get("id") or ""), output_path=out_path)
        parsed = raw.get("parsed") if isinstance(raw, dict) else None
        if not isinstance(parsed, dict):
            detail = _clip(raw.get("text") if isinstance(raw, dict) else raw, 200)
            return {
                "status": "failed",
                "reason": f"ProofFrame capture_browser_tab returned an invalid response: {detail}",
                "shot": None,
            }
        if raw.get("isError") or str(parsed.get("status") or "") != "OK":
            status_code = str(parsed.get("status") or "error")
            detail = _clip(parsed.get("message") or status_code, 300)
            return {
                "status": "failed",
                "reason": f"ProofFrame capture_browser_tab failed ({status_code}): {detail}",
                "shot": None,
            }
        captured_raw = str(parsed.get("path") or out_path)
        try:
            captured = Path(captured_raw).expanduser().resolve()
        except Exception:
            captured = out_path.resolve()
        managed_dir = (data_dir / MANAGED_SUBDIR).resolve()
        if captured.parent != managed_dir or captured.suffix.lower() != ".png":
            return {"status": "failed", "reason": "ProofFrame returned an unexpected screenshot path.", "shot": None}
        captured_sidecar = captured.with_name(captured.name + ".proofframe.json")
        for path in (captured, captured_sidecar):
            if path not in local_paths:
                local_paths.append(path)
        try:
            info = pf.inspect(captured)
        except MCPError as exc:
            return {
                "status": "failed",
                "reason": f"ProofFrame provenance verification failed: {_clip(str(exc), 300)}",
                "shot": None,
            }
        ok, reason, external = _accept_provenance(info)
        if not ok:
            return {
                "status": "failed",
                "reason": f"Captured screenshot failed ProofFrame provenance verification: {reason}",
                "shot": None,
            }
        if external:
            return {
                "status": "failed",
                "reason": "Captured screenshot was unexpectedly classified as an external import.",
                "shot": None,
            }
        try:
            data = captured.read_bytes()
        except OSError as exc:
            return {"status": "failed", "reason": f"Could not read captured screenshot: {exc}", "shot": None}
        png = _png_info_from_bytes(data)
        if png is None:
            return {"status": "failed", "reason": "Captured file is not a valid PNG.", "shot": None}
        sha = _sha256_bytes(data)
        expected = str(info.get("sha256") or "").strip().lower()
        if expected and expected != sha:
            return {"status": "failed", "reason": "Captured screenshot hash did not match ProofFrame provenance.", "shot": None}
        kind = str(info.get("kind") or "native_screenshot")
        method = str(info.get("method") or "chromium_cdp_captureScreenshot")
        rel_file = f"{MANAGED_SUBDIR}/{captured.name}"
        shot_id = _shot_id(finding_id, rel_file, sha)
        label = "Captured ProofFrame native screenshot (headless Chromium CDP, full page)"
        caption = (
            f"Fresh full-page screenshot of {normalized_url} captured via ProofFrame capture_browser_tab "
            f"from an ephemeral headless Chromium session (kind: {kind}; method: {method}; "
            f"{png['width']}×{png['height']}; sha256 {sha[:12]}…)."
        )
        shot = _make_shot(
            shot_id=shot_id, managed=captured, data_dir=data_dir, sha256=sha,
            width=int(png["width"]), height=int(png["height"]), size=len(data),
            source="captured", kind=kind, method=method, external=False,
            requires_external_opt_in=False, label=label, caption=caption,
            original_path=str(captured),
            provenance_path=str(info.get("sidecar") or captured_sidecar),
            provenance=_provenance_snapshot(info), created_at=str(info.get("created_utc") or now_iso()),
            source_url=normalized_url, full_page=bool(parsed.get("full_page", True)),
            target_title=_clip(parsed.get("target_title") or page.get("title") or "", 300),
            role="fresh_capture",
        )
        for path in (captured, captured_sidecar):
            if path.exists() and path not in created_paths:
                created_paths.append(path)
        success = True
        return {"status": "captured", "reason": None, "shot": shot, "url": normalized_url}
    except _CaptureWaitError as exc:
        return {"status": "failed", "reason": _clip(str(exc), 500), "shot": None, "url": normalized_url}
    except MCPError as exc:
        return {"status": "failed", "reason": f"ProofFrame capture failed: {_clip(str(exc), 300)}", "shot": None, "url": normalized_url}
    except Exception as exc:
        return {
            "status": "failed",
            "reason": f"Screenshot capture failed: {type(exc).__name__}: {_clip(str(exc), 300)}",
            "shot": None,
            "url": normalized_url,
        }
    finally:
        _terminate_process_group(proc)
        shutil.rmtree(profile_dir, ignore_errors=True)
        if not success:
            for path in local_paths:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass


# --------------------------------------------------------------------------- generation orchestration
def _final_llm_error(exc: LLMError, client: LLMClient) -> LLMError:
    message = client.safe_error(exc)
    if isinstance(exc, LLMOutputError):
        return LLMOutputError(message, truncated=exc.truncated, finish_reason=exc.finish_reason)
    return LLMError(message)


def generate_finding_report(
    db: Database, config: AppConfig, finding_id: str, *,
    capture_screenshot: bool = True, screenshot_url: str | None = None,
) -> dict[str, Any]:
    """Generate, store and return a per-finding vulnerability report record."""
    finding = db.get_finding(finding_id)
    if finding is None:
        raise ValueError(f"Finding '{finding_id}' not found.")
    explicit_url: str | None = None
    if screenshot_url is not None:
        explicit_url = validate_screenshot_url(screenshot_url)
    data_dir = config.data_path().resolve()
    created_paths: list[Path] = []
    pf = _ProofFrame(config)
    client = LLMClient(config)
    attempt_state: dict[str, Any] = {"attempt": 0, "compactFallback": False}
    try:
        linked_run_ids = db.list_finding_run_ids(finding_id)[:MAX_LINKED_RUNS]
        linked_runs = [_run_brief(db, rid, finding.get("lastRunId")) for rid in linked_run_ids]
        actions_by_run = {rid: db.list_actions(rid) for rid in linked_run_ids}
        target = config.target(str(finding.get("targetId") or ""))
        target_dict = target.public_dict() if target is not None else None

        # 1) Reuse verified existing ProofFrame screenshots referenced by evidence / MCP calls.
        reused_shots, audit = _collect_reused_screenshots(
            db=db, finding=finding, linked_run_ids=linked_run_ids,
            actions_by_run=actions_by_run, pf=pf, data_dir=data_dir,
            finding_id=finding_id, created_paths=created_paths,
        )
        audit.setdefault("impactRendered", False)
        audit.setdefault("impactSkipped", None)
        audit.setdefault("impactError", None)

        # 1b) Render a truthful impact-evidence screenshot from the actual recorded
        # response/evidence data (PII masking disabled; explicit rendered provenance).
        impact_shot = _render_impact_evidence_screenshot(
            config=config, pf=pf, finding=finding, finding_id=finding_id,
            target_dict=target_dict, linked_run_ids=linked_run_ids,
            actions_by_run=actions_by_run, data_dir=data_dir,
            created_paths=created_paths, audit=audit,
        )

        # 2) Optionally capture one fresh screenshot via ephemeral headless Chromium + ProofFrame.
        capture_requested = bool(capture_screenshot)
        capture_result: dict[str, Any] = {"status": "skipped", "reason": None, "shot": None, "url": None}
        if capture_requested:
            if impact_shot is not None and explicit_url is None:
                capture_url = extract_capture_url(finding)
                capture_result = {
                    "status": "skipped",
                    "reason": ("Impact-evidence screenshot was generated from recorded data; "
                               "fresh plain-GET browser navigation was skipped."),
                    "shot": None, "url": capture_url,
                }
            else:
                capture_url = explicit_url if explicit_url is not None else extract_capture_url(finding)
                capture_result = _capture_fresh_screenshot(
                    config=config, pf=pf, finding_id=finding_id, url=capture_url,
                    data_dir=data_dir, created_paths=created_paths,
                )
                if capture_result.get("url"):
                    capture_url = capture_result["url"]
                if not capture_result.get("reason") and capture_result.get("status") == "captured":
                    capture_result["reason"] = None
        else:
            capture_url = None

        captured_shot = capture_result.get("shot")
        capture_status = str(capture_result.get("status") or "skipped")
        capture_reason = capture_result.get("reason")
        shots: list[dict[str, Any]] = []
        if impact_shot is not None:
            shots.append(impact_shot)
        if captured_shot is not None:
            shots.append(captured_shot)
        shots.extend(reused_shots)
        shots = shots[:MAX_SCREENSHOTS]

        if captured_shot is not None:
            screenshot_status = "captured"
        elif impact_shot is not None:
            screenshot_status = "impact_rendered"
        elif not capture_requested:
            screenshot_status = "reused" if reused_shots else "none"
        elif capture_status in ("unavailable", "failed"):
            screenshot_status = capture_status
        else:
            screenshot_status = "reused" if reused_shots else "none"

        # 3) Ground the LLM prompt in bounded relevant run actions + verified screenshot metadata.
        relevant_actions = _relevant_actions(finding, target_dict, linked_run_ids, actions_by_run)

        report: dict[str, Any] | None = None
        llm_meta: dict[str, Any] = {}
        last_error_text = ""
        for response_attempt in range(1, MAX_REPORT_ATTEMPTS + 1):
            attempt_state["attempt"] = response_attempt
            compact_retry = response_attempt >= 2
            attempt_state["compactFallback"] = compact_retry
            schema_attempt = VULN_REPORT_COMPACT_SCHEMA if compact_retry else VULN_REPORT_SCHEMA
            max_tokens_attempt = (
                min(int(config.reporting.maxTokens), MAX_COMPACT_TOKENS)
                if compact_retry else int(config.reporting.maxTokens)
            )
            response_mode = "compact" if compact_retry else "full"
            system_attempt = REPORT_SYSTEM
            if compact_retry:
                system_attempt = REPORT_SYSTEM + (
                    "\n\nCORRECTION: Your previous vulnerability report response was invalid or "
                    f"truncated: {_clip_text(last_error_text or 'invalid JSON', 240)}. "
                    "Return ONLY one compact JSON object with the nine core fields title, summary, "
                    "affectedAsset, affectedLocation, description, impact, proofOfConcept, "
                    "remediation and cvssVector. Omit stepsToReproduce, references, evidenceNotes "
                    "and limitations. Properly close every string and satisfy the schema."
                )
            user_attempt = _build_user_prompt(
                finding=finding, target_dict=target_dict, linked_runs=linked_runs,
                actions=relevant_actions, shots=shots, response_mode=response_mode,
            )
            try:
                result = client.chat_json(
                    system=system_attempt, user=user_attempt, schema=schema_attempt,
                    schema_name=("vuln_report_compact" if compact_retry else "vuln_report"),
                    max_tokens=max_tokens_attempt, temperature=0.2,
                    usage_sink=lambda record: db.add_llm_usage(
                        run_id=finding.get("lastRunId"), target_id=finding.get("targetId"),
                        kind="finding_report", usage=record,
                    ),
                )
            except LLMOutputError as exc:
                last_error_text = client.safe_error(exc)
                if response_attempt < MAX_REPORT_ATTEMPTS:
                    continue
                raise _final_llm_error(exc, client) from None
            except LLMError as exc:
                # Provider/transport/auth failures were already retried inside chat_json.
                raise LLMError(client.safe_error(exc)) from None
            try:
                report = validate_report_payload(result.data, compact=compact_retry)
            except LLMError as exc:
                last_error_text = client.safe_error(exc)
                if response_attempt < MAX_REPORT_ATTEMPTS:
                    continue
                raise _final_llm_error(exc, client) from None
            llm_meta = {
                **result.metadata(),
                "attempt": response_attempt,
                "maxAttempts": MAX_REPORT_ATTEMPTS,
                "compactFallback": compact_retry,
            }
            break
        assert report is not None

        # 4) Add honest, code-derived limitations and screenshot metadata.
        limitations = list(report.get("limitations") or [])

        def add_limitation(note: str) -> None:
            if note and note not in limitations:
                limitations.append(note)

        add_limitation(PLAIN_GET_LIMITATION)
        if any(bool(shot.get("external")) for shot in shots):
            add_limitation(EXTERNAL_SCREENSHOT_LIMITATION)
        if impact_shot is not None:
            add_limitation(IMPACT_EVIDENCE_LIMITATION)
        if capture_requested and capture_status in ("unavailable", "failed"):
            note = f"Screenshot capture was {capture_status}: {capture_reason or 'unknown reason'}"
            if reused_shots:
                note += f" {len(reused_shots)} verified reused screenshot(s) were kept."
            if impact_shot is not None:
                note += " The recorded impact-evidence screenshot was kept."
            add_limitation(note)
        report["limitations"] = limitations[:30]

        screenshot_meta: dict[str, Any] = {
            "status": screenshot_status,
            "captureRequested": capture_requested,
            "captureStatus": capture_status,
            "captureReason": capture_reason,
            "reason": capture_reason,
            "captureUrl": capture_url,
            "impactEvidenceRendered": impact_shot is not None,
            "impactEvidenceCount": 1 if impact_shot is not None else 0,
            "impactEvidenceSourceFile": audit.get("impactSourceFile"),
            "impactEvidenceSourceLabel": audit.get("impactSourceLabel"),
            "impactEvidenceSkipped": audit.get("impactSkipped"),
            "impactEvidenceError": audit.get("impactError"),
            "reusedCount": len(reused_shots),
            "capturedCount": 1 if captured_shot is not None else 0,
            "candidateCount": audit.get("candidateCount", 0),
            "rejectedCount": audit.get("rejectedCount", 0),
            "rejectedCandidates": audit.get("rejected", [])[:10],
            "reuseSkipped": audit.get("reuseSkipped"),
            "proofFrameError": audit.get("proofFrameError"),
            "proofFrameConfigured": pf.configured,
            "proofFrameServer": pf.server_name or None,
        }
        meta: dict[str, Any] = {
            "screenshotStatus": screenshot_status,
            "screenshot": screenshot_meta,
            "llm": llm_meta,
            "limitations": list(report["limitations"]),
            "managedFiles": [shot["file"] for shot in shots],
            "captureScreenshot": capture_requested,
            "captureUrl": capture_url,
            "captureStatus": capture_status,
            "captureReason": capture_reason,
            "impactEvidenceRendered": impact_shot is not None,
            "impactEvidenceCount": 1 if impact_shot is not None else 0,
            "impactEvidenceSourceFile": audit.get("impactSourceFile"),
            "impactEvidenceSourceLabel": audit.get("impactSourceLabel"),
            "impactEvidenceSkipped": audit.get("impactSkipped"),
            "impactEvidenceError": audit.get("impactError"),
            "reusedScreenshotCount": len(reused_shots),
            "capturedScreenshotCount": 1 if captured_shot is not None else 0,
            "candidateScreenshotCount": audit.get("candidateCount", 0),
            "rejectedScreenshotCount": audit.get("rejectedCount", 0),
            "proofFrameConfigured": pf.configured,
            "proofFrameServer": pf.server_name or None,
        }

        # 5) Persist only after a fully validated report exists; prior row stays untouched on failure.
        generated_at = now_iso()
        title = str(report.get("title") or finding.get("title") or finding_id)
        db.save_finding_report(
            finding_id, target_id=str(finding["targetId"]), title=title, report=report,
            screenshots=shots, screenshot_status=screenshot_status, llm=llm_meta, meta=meta,
            generated_at=generated_at,
        )
        record = db.get_finding_report(finding_id)
        assert record is not None
        try:
            db.add_event(
                run_id=finding.get("lastRunId"), target_id=finding.get("targetId"), stage=None,
                type="finding.report.completed",
                message=(
                    f"Vulnerability report generated for {finding_id} · severity {report['severity']} "
                    f"(CVSS {report['cvssScore']}) · screenshots {screenshot_status} ({len(shots)})"
                )[:900],
                payload={
                    "findingId": finding_id, "targetId": finding.get("targetId"),
                    "title": title, "severity": report["severity"],
                    "cvssVector": report["cvssVector"], "cvssScore": report["cvssScore"],
                    "screenshotStatus": screenshot_status, "screenshotCount": len(shots),
                    "llm": llm_meta, "screenshot": screenshot_meta,
                },
            )
        except Exception:
            pass
        return record
    except Exception as exc:
        _cleanup_paths(created_paths)
        try:
            message = client.safe_error(exc)
            db.add_event(
                run_id=finding.get("lastRunId"), target_id=finding.get("targetId"), stage=None,
                type="finding.report.failed",
                message=f"Vulnerability report failed for {finding_id}: {message}"[:900],
                payload={
                    "findingId": finding_id, "targetId": finding.get("targetId"),
                    "error": message, "attempt": attempt_state.get("attempt", 0),
                    "maxAttempts": MAX_REPORT_ATTEMPTS,
                    "compactFallback": bool(attempt_state.get("compactFallback")),
                },
            )
        except Exception:
            pass
        raise
    finally:
        pf.stop()


# --------------------------------------------------------------------------- exports
def _normalize_heading(text: Any) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


def render_report_markdown(record: dict[str, Any], data_dir: Path | None = None) -> str:
    report = record.get("report") if isinstance(record.get("report"), dict) else {}
    shots = record.get("screenshots") if isinstance(record.get("screenshots"), list) else []
    finding_id = str(record.get("findingId") or "")
    title = _normalize_heading(report.get("title") or record.get("title") or "Vulnerability report")
    llm = record.get("llm") if isinstance(record.get("llm"), dict) else {}
    score = report.get("cvssScore")
    score_text = f"{float(score):.1f}" if isinstance(score, (int, float)) else "—"
    lines: list[str] = [
        f"# {title}",
        "",
        f"- **Finding:** `{finding_id}`",
        f"- **Target:** `{record.get('targetId') or ''}`",
        f"- **Generated:** {record.get('generatedAt') or '—'}",
        f"- **Severity (CVSS 3.1):** {report.get('severity') or '—'} · **Score:** {score_text}",
        f"- **CVSS vector:** `{report.get('cvssVector') or '—'}`",
        (
            f"- **Report model:** {llm.get('provider') or '—'} · {llm.get('model') or '—'} · "
            f"attempt {llm.get('attempt', 1)}/{llm.get('maxAttempts', 1)}"
            + (" · compact fallback" if llm.get("compactFallback") else "")
        ),
        f"- **Screenshot status:** {record.get('screenshotStatus') or 'none'}",
        "",
        "## Summary",
        "",
        str(report.get("summary") or "—").strip(),
        "",
        "## Affected asset",
        "",
        str(report.get("affectedAsset") or "—").strip(),
        "",
        "## Affected location",
        "",
        str(report.get("affectedLocation") or "—").strip(),
        "",
        "## Description",
        "",
        str(report.get("description") or "—").strip(),
        "",
        "## Impact",
        "",
        str(report.get("impact") or "—").strip(),
        "",
        "## Proof of concept",
        "",
        str(report.get("proofOfConcept") or "—").strip(),
        "",
    ]
    steps = [str(s) for s in (report.get("stepsToReproduce") or []) if str(s).strip()]
    if steps:
        lines.append("### Steps to reproduce")
        lines.append("")
        lines.extend(f"{idx}. {step}" for idx, step in enumerate(steps, start=1))
        lines.append("")
    lines.extend(["## Evidence notes", "", str(report.get("evidenceNotes") or "—").strip(), ""])
    lines.append("## Screenshots")
    lines.append("")
    included = 0
    for index, shot in enumerate(shots, start=1):
        if not isinstance(shot, dict):
            continue
        if data_dir is not None and _verified_screenshot_bytes(shot, data_dir) is None:
            continue
        included += 1
        ext = "yes — external origin unverified" if shot.get("external") else "no"
        role = str(shot.get("role") or "screenshot")
        sensitivity = " · **Sensitive actual data:** yes" if shot.get("sensitiveData") else ""
        lines.extend([
            f"### Screenshot {index} — {shot.get('label') or shot.get('kind') or 'Screenshot'}",
            "",
            f"- **Role:** {role} · **Kind:** `{shot.get('kind') or 'unknown'}` · **Method:** `{shot.get('method') or '—'}`{sensitivity}",
            f"- **Source:** {shot.get('source') or '—'} · **External:** {ext}",
            f"- **Dimensions:** {shot.get('width')}×{shot.get('height')} · **Bytes:** {shot.get('bytes')}",
            f"- **SHA-256:** `{shot.get('sha256') or '—'}`",
            f"- **Provenance sidecar:** `{shot.get('provenancePath') or '—'}`",
            f"- **Caption:** {shot.get('caption') or '—'}",
            f"- **Screenshot endpoint:** `/api/findings/{finding_id}/report/screenshots/{shot.get('id')}`",
            "",
        ])
    if not included:
        lines.extend(["No verified screenshots are attached to this report.", ""])
    lines.extend(["## Remediation", "", str(report.get("remediation") or "—").strip(), ""])
    references = [str(r) for r in (report.get("references") or []) if str(r).strip()]
    lines.extend(["## References", ""])
    if references:
        lines.extend(f"- {ref}" for ref in references)
    else:
        lines.append("None recorded.")
    lines.extend(["", "## Limitations", ""])
    limitations = [str(x) for x in (report.get("limitations") or []) if str(x).strip()]
    if limitations:
        lines.extend(f"- {item}" for item in limitations)
    else:
        lines.append("None recorded.")
    lines.append("")
    return "\n".join(lines)


_HTML_STYLE = """
@page { size: A4; margin: 14mm 15mm; }
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; padding: 28px 32px 40px; background: #f4f6f8; color: #16212a;
  font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
main { max-width: 920px; margin: 0 auto; background: #ffffff; border: 1px solid #d9e0e6;
  border-radius: 12px; padding: 28px 32px 34px; box-shadow: 0 8px 28px rgba(15, 23, 42, .06); }
.kicker { font-size: 11px; letter-spacing: .08em; text-transform: uppercase; color: #5a6b7b; font-weight: 700; }
h1 { font-size: 24px; line-height: 1.25; margin: 6px 0 16px; letter-spacing: -0.01em; }
h2 { font-size: 17px; margin: 26px 0 8px; padding-top: 12px; border-top: 1px solid #e3e8ed; color: #0b3b66; }
h3 { font-size: 14px; margin: 16px 0 6px; }
p { margin: 6px 0; }
.pre { white-space: pre-wrap; overflow-wrap: anywhere; }
.meta-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px 14px; margin: 12px 0 10px; }
.meta-grid > div { border: 1px solid #e1e8ee; border-radius: 8px; padding: 7px 9px; background: #f9fbfc; }
.meta-grid span { display: block; font-size: 10px; text-transform: uppercase; letter-spacing: .06em; color: #647483; font-weight: 700; }
.meta-grid b { font-size: 12.5px; font-weight: 600; overflow-wrap: anywhere; }
.vector { font-size: 12px; color: #33424f; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .88em;
  background: #eef2f5; border-radius: 4px; padding: .08em .35em; overflow-wrap: anywhere; }
ul, ol { margin: 6px 0 10px; padding-left: 22px; }
li { margin: 3px 0; }
.muted { color: #647483; font-size: 12.5px; }
.badge { display: inline-block; font-size: 10.5px; font-weight: 700; padding: 1px 7px; border-radius: 999px;
  border: 1px solid #b7d7c7; background: #eefaf3; color: #16613f; margin-left: 6px; vertical-align: middle; }
.badge.ext { border-color: #f0c36b; background: #fff4e5; color: #8a4200; }
.badge.impact { border-color: #f0c36b; background: #fff7e6; color: #7a4300; }
.badge.sev { margin-left: 0; }
.sev-critical { border-color: #f0a3a3; background: #fdeaea; color: #9b1c1c; }
.sev-high { border-color: #f3b58b; background: #fff0e3; color: #9a4b00; }
.sev-medium { border-color: #f0d27a; background: #fff9e2; color: #7a5b00; }
.sev-low { border-color: #b7d7c7; background: #eefaf3; color: #16613f; }
.sev-none { border-color: #cbd5de; background: #f2f5f8; color: #44515c; }
figure { margin: 16px 0; border: 1px solid #dde4ea; border-radius: 10px; padding: 10px; background: #fbfcfd;
  page-break-inside: avoid; break-inside: avoid; }
figure img { display: block; max-width: 100%; height: auto; border: 1px solid #d9e0e6; border-radius: 6px; }
figcaption { margin-top: 8px; font-size: 12px; color: #33424f; }
figcaption p { margin: 4px 0; }
.prov { color: #5a6b7b; font-size: 11.5px; overflow-wrap: anywhere; }
footer { margin-top: 28px; padding-top: 10px; border-top: 1px solid #e3e8ed; font-size: 11px; color: #647483; }
a { color: #0b6bcb; }
@media print {
  body { background: #fff; padding: 0; }
  main { border: 0; box-shadow: none; padding: 0; max-width: none; }
  h1, h2, h3 { break-after: avoid; }
  figure { break-inside: avoid; }
}
"""


def _esc(value: Any) -> str:
    return _html.escape("" if value is None else str(value), quote=True)


def _html_pre(text: Any) -> str:
    body = str(text if text is not None else "").strip()
    return f'<p class="pre">{_esc(body)}</p>' if body else '<p class="muted">Not recorded.</p>'


def _html_list(items: list[str], ordered: bool = False) -> str:
    cleaned = [str(x).strip() for x in items if str(x).strip()]
    if not cleaned:
        return '<p class="muted">None recorded.</p>'
    tag = "ol" if ordered else "ul"
    return f"<{tag}>" + "".join(f"<li>{_esc(x)}</li>" for x in cleaned) + f"</{tag}>"


def _safe_href(ref: str) -> str | None:
    text = str(ref or "").strip()
    if re.match(r"^https?://", text, re.IGNORECASE):
        return text
    return None


def render_report_html(record: dict[str, Any], data_dir: Path) -> str:
    report = record.get("report") if isinstance(record.get("report"), dict) else {}
    shots = record.get("screenshots") if isinstance(record.get("screenshots"), list) else []
    finding_id = str(record.get("findingId") or "")
    target_id = str(record.get("targetId") or "")
    title = _normalize_heading(report.get("title") or record.get("title") or "Vulnerability report")
    severity = str(report.get("severity") or "unknown")
    score = report.get("cvssScore")
    score_text = f"{float(score):.1f} / 10" if isinstance(score, (int, float)) else "—"
    llm = record.get("llm") if isinstance(record.get("llm"), dict) else {}
    model = " · ".join(str(x) for x in (llm.get("provider"), llm.get("model")) if x) or "—"
    attempt = f"attempt {llm.get('attempt', 1)}/{llm.get('maxAttempts', 1)}"
    if llm.get("compactFallback"):
        attempt += " · compact fallback"
    meta = record.get("meta") if isinstance(record.get("meta"), dict) else {}
    screenshot_status = str(record.get("screenshotStatus") or "none")
    capture_reason = meta.get("captureReason")

    parts: list[str] = [
        "<!doctype html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8" />',
        '<meta name="viewport" content="width=device-width, initial-scale=1" />',
        f"<title>{_esc(title)}</title>",
        f"<style>{_HTML_STYLE}</style>",
        "</head>",
        "<body>",
        "<main>",
        f'<div class="kicker">Vulnerability report · {_esc(finding_id)}</div>',
        f"<h1>{_esc(title)}</h1>",
        '<div class="meta-grid">',
        f'<div><span>Severity</span><b><span class="badge sev sev-{_esc(severity)}">{_esc(severity.upper())}</span></b></div>',
        f"<div><span>CVSS 3.1 score</span><b>{_esc(score_text)}</b></div>",
        f"<div><span>Target</span><b>{_esc(target_id)}</b></div>",
        f"<div><span>Generated</span><b>{_esc(record.get('generatedAt') or '—')}</b></div>",
        f"<div><span>Report model</span><b>{_esc(model)}</b><br /><span>{_esc(attempt)}</span></div>",
        f"<div><span>Screenshot status</span><b>{_esc(screenshot_status)}</b></div>",
        "</div>",
        f'<p class="vector">CVSS vector: <code>{_esc(report.get("cvssVector") or "—")}</code></p>',
    ]
    if capture_reason and screenshot_status in ("unavailable", "failed"):
        parts.append(f'<p class="muted">Screenshot capture {_esc(screenshot_status)}: {_esc(capture_reason)}</p>')

    parts.extend([
        "<h2>Summary</h2>", _html_pre(report.get("summary")),
        "<h2>Affected asset</h2>", _html_pre(report.get("affectedAsset")),
        "<h2>Affected location</h2>", _html_pre(report.get("affectedLocation")),
        "<h2>Description</h2>", _html_pre(report.get("description")),
        "<h2>Impact</h2>", _html_pre(report.get("impact")),
        "<h2>Proof of concept</h2>", _html_pre(report.get("proofOfConcept")),
    ])
    steps = [str(x) for x in (report.get("stepsToReproduce") or []) if str(x).strip()]
    if steps:
        parts.extend(["<h3>Steps to reproduce</h3>", _html_list(steps, ordered=True)])
    parts.extend(["<h2>Evidence notes</h2>", _html_pre(report.get("evidenceNotes")), "<h2>Screenshots</h2>"])
    included = 0
    for shot in shots:
        if not isinstance(shot, dict):
            continue
        raw = _verified_screenshot_bytes(shot, data_dir)
        if raw is None:
            continue
        included += 1
        b64 = base64.b64encode(raw).decode("ascii")
        external = bool(shot.get("external"))
        if shot.get("role") == "impact_evidence" or shot.get("sensitiveData"):
            badge = '<span class="badge impact">Actual data disclosed — rendered evidence</span>'
        elif external:
            badge = '<span class="badge ext">External — origin unverified</span>'
        else:
            badge = '<span class="badge">ProofFrame provenance verified</span>'
        parts.append(f'<figure id="shot-{_esc(shot.get("id"))}">')
        parts.append(f'<img src="data:image/png;base64,{b64}" alt="{_esc(shot.get("label") or "Report screenshot")}" />')
        parts.append("<figcaption>")
        parts.append(f"<p><strong>{_esc(shot.get('label') or 'Screenshot')}</strong>{badge}</p>")
        parts.append(f"<p>{_esc(shot.get('caption') or '')}</p>")
        parts.append(
            f'<p class="prov">Kind: <code>{_esc(shot.get("kind"))}</code> · method: '
            f'<code>{_esc(shot.get("method"))}</code> · source: {_esc(shot.get("source"))} · '
            f'{_esc(shot.get("width"))}×{_esc(shot.get("height"))}px · {_esc(shot.get("bytes"))} bytes · '
            f'sha256 <code>{_esc(shot.get("sha256"))}</code></p>'
        )
        parts.append("</figcaption>")
        parts.append("</figure>")
    if not included:
        parts.append(f'<p class="muted">No verified screenshots are embedded in this report (status: {_esc(screenshot_status)}).</p>')
    elif included < len([s for s in shots if isinstance(s, dict)]):
        parts.append('<p class="muted">Some recorded screenshots were skipped because their managed files were missing or failed SHA-256 verification.</p>')

    parts.extend(["<h2>Remediation</h2>", _html_pre(report.get("remediation")), "<h2>References</h2>"])
    references = [str(r).strip() for r in (report.get("references") or []) if str(r).strip()]
    if references:
        items = []
        for ref in references:
            href = _safe_href(ref)
            if href:
                items.append(f'<li><a href="{_esc(href)}" rel="noopener noreferrer">{_esc(ref)}</a></li>')
            else:
                items.append(f"<li>{_esc(ref)}</li>")
        parts.append("<ul>" + "".join(items) + "</ul>")
    else:
        parts.append('<p class="muted">None recorded.</p>')
    parts.extend([
        "<h2>Limitations</h2>",
        _html_list([str(x) for x in (report.get("limitations") or [])]),
        "<footer>",
        (
            f"Generated by RedTeam Harness for finding {_esc(finding_id)}. Screenshot provenance is "
            "checked through the local ProofFrame MCP SHA-256 ledger and verified again at render time; "
            "ProofFrame sidecars are a local hash audit, not a signed forensic attestation."
        ),
        "</footer>",
        "</main>",
        "</body>",
        "</html>",
    ])
    return "\n".join(parts) + "\n"


def render_finding_report_pdf(record: dict[str, Any], config: AppConfig) -> bytes:
    """Render the standalone HTML report to PDF through headless Chromium."""
    try:
        chromium = resolve_chromium(config)
    except ChromiumUnavailableError:
        raise
    html_doc = render_report_html(record, config.data_path())
    timeout = max(30.0, float(config.reporting.captureTimeoutSeconds or 45.0))
    with tempfile.TemporaryDirectory(prefix="rt-report-pdf-") as tmp:
        tmp_path = Path(tmp)
        html_path = tmp_path / "report.html"
        pdf_path = tmp_path / "report.pdf"
        profile_dir = tmp_path / "profile"
        profile_dir.mkdir()
        html_path.write_text(html_doc, encoding="utf-8")
        command = [
            chromium,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-pdf-header-footer",
            f"--print-to-pdf={pdf_path}",
            "--virtual-time-budget=3000",
            f"--user-data-dir={profile_dir}",
            html_path.as_uri(),
        ]
        try:
            proc = subprocess.run(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise ChromiumExportError(f"Chromium PDF export timed out after {timeout:g}s.") from None
        except OSError as exc:
            raise ChromiumUnavailableError(f"Could not launch Chromium for PDF export: {exc}") from None
        if proc.returncode != 0 or not pdf_path.is_file():
            detail = (proc.stderr or b"").decode("utf-8", "replace").strip().replace("\n", " ")[-300:]
            raise ChromiumExportError(
                f"Chromium PDF export failed (exit {proc.returncode})"
                + (f": {detail}" if detail else ".")
            )
        data = pdf_path.read_bytes()
        if not data.startswith(b"%PDF-"):
            raise ChromiumExportError("Chromium PDF export did not produce a valid PDF document.")
        return data
