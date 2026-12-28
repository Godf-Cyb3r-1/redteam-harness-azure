"""Common normalized intelligence record schema and validation.

All external intelligence is untrusted reference data. No record can itself be a
confirmed finding; confirmation remains exclusively with the execution verifier.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit

RECORD_TYPES = (
    "disclosed_report",
    "negative_report",
    "vulnerability_class",
    "testing_technique",
    "feature_pattern",
    "bypass_technique",
    "cve",
    "technology",
    "payload_reference",
    "program_history",
    "attack_surface_reference",
    "protection",
    "verification_method",
)

NEGATIVE_STATUSES = ("informative", "na", "duplicate", "spam", "rejected", "invalid")

STATUS_LABELS = {
    "valid": "valid", "resolved": "valid", "informative": "informative",
    "na": "na", "not-applicable": "na", "n/a": "na", "duplicate": "duplicate",
    "spam": "spam", "rejected": "rejected", "invalid": "invalid",
}

EVIDENCE_TYPES = (
    "public_disclosure", "report_index", "program_rejection_observation",
    "derived_aggregate", "third_party_reference", "cve_registry",
    "vendor_check_reference", "attack_surface_dataset", "heuristic_guess",
    "normalized_import", "negative_outcome_feedback",
)

REQUIRED_FIELDS = (
    "id", "record_type", "provider", "source_id", "source_url", "title",
    "published_at", "ingested_at", "license", "usage", "confidence",
    "evidence_type", "source_status", "last_verified_at", "content_hash",
    "untrusted", "data",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_status(raw: Any) -> str:
    s = str(raw or "").strip().lower().replace("_", "-")
    if not s:
        return "unknown"
    return STATUS_LABELS.get(s, s[:40])


def slugify(value: Any, max_len: int = 80) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(value or "").lower()).strip("-")
    return (s or "unknown")[:max_len]


def safe_url(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        u = urlsplit(raw)
        if u.scheme in ("http", "https") and u.hostname and not u.username and not u.password:
            return raw[:1000]
    except Exception:
        pass
    return ""


def intel_record_id(provider: str, record_type: str, source_id: str) -> str:
    digest = hashlib.sha1(f"{provider}|{record_type}|{source_id}".encode("utf-8")).hexdigest()[:16]
    return f"intel:{slugify(provider, 24)}:{slugify(record_type, 32)}:{digest}"


def content_hash(data: Any, text: str = "") -> str:
    raw = json.dumps(data if data is not None else {}, sort_keys=True, ensure_ascii=False, default=str) + "|" + str(text or "")
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def clamp_confidence(value: Any) -> float:
    try:
        v = float(value)
    except Exception:
        v = 0.3
    return round(max(0.0, min(0.95, v)), 3)


@dataclass
class IntelRecord:
    record_type: str
    provider: str
    source_id: str
    title: str
    data: dict[str, Any]
    source_url: str = ""
    published_at: str = ""
    ingested_at: str = ""
    last_verified_at: str = ""
    license: str = ""
    usage: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.3
    evidence_type: str = "normalized_import"
    source_status: str = "unknown"
    content_hash: str = ""
    untrusted: bool = True
    normalized_text: str = ""
    id: str = ""

    def __post_init__(self) -> None:
        self.record_type = str(self.record_type or "disclosed_report")
        self.provider = str(self.provider or "unknown")[:40]
        self.source_id = str(self.source_id or self.title or "unknown")[:240]
        self.title = str(self.title or "")[:300]
        self.source_url = safe_url(self.source_url)
        self.published_at = str(self.published_at or "")[:64]
        self.ingested_at = str(self.ingested_at or utc_now())[:64]
        self.last_verified_at = str(self.last_verified_at or self.ingested_at)[:64]
        self.license = str(self.license or "unknown; attribution required; no redistribution rights assumed")[:1000]
        self.usage = dict(self.usage or {"attribution_required": True, "untrusted": True})
        self.usage.setdefault("attribution_required", True)
        self.usage.setdefault("untrusted", True)
        self.usage.setdefault("payload_replay", "never_automatic")
        self.confidence = clamp_confidence(self.confidence)
        self.evidence_type = str(self.evidence_type or "normalized_import")[:60]
        self.source_status = str(self.source_status or "unknown")[:60]
        self.untrusted = True
        self.normalized_text = str(self.normalized_text or "")[:20000]
        if not self.id:
            self.id = intel_record_id(self.provider, self.record_type, self.source_id)
        if not self.content_hash:
            self.content_hash = content_hash(self.data, self.normalized_text)

    def validate(self) -> list[str]:
        errors: list[str] = []
        if self.record_type not in RECORD_TYPES:
            errors.append(f"unsupported record_type '{self.record_type}'")
        if not self.id:
            errors.append("id is required")
        if not self.provider or not self.source_id:
            errors.append("provider and source_id are required")
        if not 0.0 <= float(self.confidence) <= 1.0:
            errors.append("confidence must be 0..1")
        if not isinstance(self.data, dict):
            errors.append("data must be an object")
        if not self.evidence_type:
            errors.append("evidence_type is required")
        if not self.source_status:
            errors.append("source_status is required")
        if not self.last_verified_at:
            errors.append("last_verified_at is required")
        if self.record_type == "negative_report" and self.source_status not in NEGATIVE_STATUSES:
            errors.append("negative_report must preserve a negative source_status")
        if self.untrusted is not True:
            errors.append("imported intelligence must always be marked untrusted")
        return errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "record_type": self.record_type, "provider": self.provider,
            "source_id": self.source_id, "source_url": self.source_url, "title": self.title,
            "published_at": self.published_at, "ingested_at": self.ingested_at,
            "last_verified_at": self.last_verified_at, "license": self.license,
            "usage": self.usage, "confidence": self.confidence,
            "evidence_type": self.evidence_type, "source_status": self.source_status,
            "content_hash": self.content_hash, "untrusted": True,
            "normalized_text": self.normalized_text, "data": self.data,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "IntelRecord":
        data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
        rec = cls(
            id=str(raw.get("id") or ""),
            record_type=str(raw.get("record_type") or "disclosed_report"),
            provider=str(raw.get("provider") or "unknown"),
            source_id=str(raw.get("source_id") or ""),
            title=str(raw.get("title") or ""),
            source_url=str(raw.get("source_url") or ""),
            published_at=str(raw.get("published_at") or ""),
            ingested_at=str(raw.get("ingested_at") or ""),
            last_verified_at=str(raw.get("last_verified_at") or ""),
            license=str(raw.get("license") or ""),
            usage=raw.get("usage") if isinstance(raw.get("usage"), dict) else {},
            confidence=clamp_confidence(raw.get("confidence", 0.3)),
            evidence_type=str(raw.get("evidence_type") or "normalized_import"),
            source_status=normalize_status(raw.get("source_status")),
            content_hash=str(raw.get("content_hash") or ""),
            untrusted=True,
            normalized_text=str(raw.get("normalized_text") or ""),
            data=data,
        )
        return rec


@dataclass
class IntelPage:
    items: list[dict[str, Any]]
    total: int = 0
    offset: int = 0
    has_more: bool = False
    next_offset: int | None = None
    meta: dict[str, Any] = field(default_factory=dict)
