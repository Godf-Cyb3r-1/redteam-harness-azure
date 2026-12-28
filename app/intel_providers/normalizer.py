"""HexBrain payload -> normalized, sanitized, provenance-preserving records.

External reports are untrusted third-party data: HTML is stripped, markdown links are
flattened, scripts are removed, size is capped, and payload strings are stored as inert
reference text that is never replayed automatically.
"""
from __future__ import annotations

from html.parser import HTMLParser
import json
import re
from typing import Any

from .schemas import (
    IntelRecord, NEGATIVE_STATUSES, content_hash, normalize_status, safe_url, slugify,
    utc_now,
)

# --------------------------------------------------------------------------- licences/usage
REPORT_LICENSE = (
    "HackerOne disclosed report; belongs to its author and program; public disclosure does not "
    "grant redistribution rights; attribute author/program and link the original report URL."
)
REPORT_USAGE = {"attribution_required": True, "redistribution": "not_granted", "untrusted": True,
                "payload_replay": "never_automatic", "reference_only": True}
INDEX_LICENSE = (
    "Derived index/taxonomy from HexBrain and HackerOne public metadata; no standalone licence "
    "granted by HexBrain repository; attribution required; do not redistribute the HexBrain database."
)
INDEX_USAGE = {"attribution_required": True, "redistribution": "unknown", "untrusted": True,
               "payload_replay": "never_automatic", "reference_only": True}
PAYLOAD_LICENSE = "MIT (PayloadsAllTheThings, Copyright (c) 2019 Swissky and contributors)"
PAYLOAD_USAGE = {"attribution_required": True, "redistribution": "allowed_with_mit_notice",
                 "untrusted": True, "payload_replay": "never_automatic", "reference_only": True,
                 "copyright": "Copyright (c) 2019 Swissky and contributors"}
CVE_LICENSE = (
    "Mixed: nuclei-templates checks MIT (ProjectDiscovery); CISA KEV US Government work; "
    "EPSS FIRST data terms; cve.now summaries CC BY 4.0; public CVE metadata."
)
CVE_USAGE = {"attribution_required": True, "redistribution": "mixed_see_license", "untrusted": True,
             "payload_replay": "never_automatic", "reference_only": True,
             "notes": "nuclei-templates MIT; CISA KEV public domain; cve.now CC BY 4.0"}
ATTACK_SURFACE_LICENSE = (
    "ProjectDiscovery Chaos public bug bounty dataset, as received; hostnames are not a scope statement"
)
ATTACK_SURFACE_USAGE = {"attribution_required": True, "redistribution": "as_received", "untrusted": True,
                        "in_scope_guaranteed": False, "reference_only": True, "payload_replay": "never_automatic"}

_PROMPT_INJECTION_RE = re.compile(
    r"(ignore (all )?(previous|prior) instructions|system prompt|you are now|mark (this )?as confirmed|"
    r"execute the following|run this command|curl\s+https?://)", re.I)


class _HTMLText(HTMLParser):
    SKIP = {"script", "style", "noscript", "iframe", "object", "embed", "svg"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in self.SKIP:
            self.skip_depth += 1
        if tag.lower() in ("br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4"):
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in self.SKIP and self.skip_depth:
            self.skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if not self.skip_depth:
            self.parts.append(data)


def sanitize_untrusted_text(value: Any, max_chars: int = 12000) -> str:
    """Strip HTML/active markdown, control chars, tracking images and bound length."""
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, default=str)
    else:
        text = str(value)
    text = text.replace("\x00", "")
    if "<" in text and ">" in text:
        parser = _HTMLText()
        try:
            parser.feed(text)
            parser.close()
            text = "".join(parser.parts)
        except Exception:
            text = re.sub(r"<[^>]{0,500}>", " ", text)
    # markdown images (tracking pixels) -> placeholder; links -> inert text + safe http(s) URL
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", "[image removed]", text)
    def _md_link(m: re.Match[str]) -> str:
        label, url = m.group(1), m.group(2).strip()
        safe = safe_url(url)
        return f"{label} ({safe})" if safe else label
    text = re.sub(r"\[([^\]]{1,200})\]\(([^)\s]{1,500})\)", _md_link, text)
    text = re.sub(r"<[^>]{0,500}>", " ", text)
    text = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n{4,}", "\n\n\n", text).strip()
    if len(text) > max_chars:
        return text[:max_chars] + "\n[truncated]"
    return text


def _clean_list(values: Any, max_items: int = 20, max_chars: int = 300) -> list[str]:
    if not isinstance(values, list):
        return []
    out: list[str] = []
    for v in values[:max_items]:
        s = sanitize_untrusted_text(v, max_chars)
        if s and s not in out:
            out.append(s)
    return out


def _safe_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except Exception:
        return default


def _keywords(text: str, limit: int = 14) -> list[str]:
    stop = {"a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "have", "how", "i",
            "if", "in", "into", "is", "it", "its", "of", "on", "or", "that", "the", "their", "then",
            "there", "this", "to", "was", "were", "what", "when", "which", "who", "will", "with",
            "you", "your", "using", "use", "via", "can", "not", "no", "does", "do", "my", "we"}
    words = re.findall(r"[a-z0-9][a-z0-9_-]{1,30}", str(text or "").lower())
    out: list[str] = []
    for w in words:
        if w in stop or w in out:
            continue
        out.append(w)
        if len(out) >= limit:
            break
    return out


def _negative_caution_tags(title: str, summary: str, text: str, status: str) -> list[str]:
    hay = f"{title} {summary} {text}".lower()
    tags: list[str] = []
    checks = [
        ("duplicate", r"\bduplicate\b|already reported|same (bug|issue|report)"),
        ("informative", r"\binformative\b|no security impact|not a (bug|vulnerability)|security best practice|hardening|defense in depth"),
        ("by_design", r"by design|intended behavior|intended behaviour|expected behavior|expected behaviour|works as designed"),
        ("out_of_scope", r"out of scope|not in scope|out-of-scope"),
        ("requires_unrealistic_user_action", r"self[- ]xss|user must (paste|enter)|victim (must )?(manually )?(paste|enter)|requires social engineering"),
        ("insufficient_impact", r"low impact|no impact|theoretical|without (real|practical) impact|cannot be exploited"),
        ("not_applicable", r"not applicable|n/a|irrelevant|does not apply"),
    ]
    for tag, rx in checks:
        if re.search(rx, hay, re.I):
            tags.append(tag)
    if status in NEGATIVE_STATUSES and not tags:
        tags.append(status)
    return sorted(set(tags))


def _is_workflow_feature(feature: str, vuln_class: str) -> bool:
    hay = f"{feature} {vuln_class}".lower()
    return bool(re.search(r"business logic|race condition|checkout|refund|transfer|approve|invite|workflow|order|payment|coupon|reset|sign[- ]?up", hay))


# --------------------------------------------------------------------------- normalizers
def normalize_report(row: dict[str, Any], *, fetched_at: str | None = None, max_chars: int = 12000,
                     provider: str = "hexbrain", local: bool = False) -> IntelRecord:
    now = fetched_at or utc_now()
    rid = row.get("id")
    source_id = str(row.get("source_id") or f"report:{rid}")
    status = normalize_status(row.get("status") or row.get("substate"))
    guess = bool(row.get("weakness_is_guess"))
    weakness = str(row.get("weakness") or "").strip()
    if guess and not weakness:
        weakness = str(row.get("weakness_guess") or "").strip()
    vuln_class = str(row.get("vuln_class") or "").strip()
    title = sanitize_untrusted_text(row.get("title") or "", 300)
    summary = sanitize_untrusted_text(row.get("summary") or "", min(max_chars, 4000))
    raw_body = row.get("writeup")
    if raw_body is None:
        raw_body = row.get("body")
    body = sanitize_untrusted_text(raw_body or "", max_chars)
    truncated = bool(row.get("writeup_truncated")) or (isinstance(raw_body, str) and len(raw_body) > max_chars)
    program = sanitize_untrusted_text(row.get("program") or row.get("program_name") or "", 200)
    requests_seen = _clean_list(row.get("requests_seen") or row.get("requests") or [], 12, 220)
    url = safe_url(row.get("url")) or (f"https://hackerone.com/reports/{rid}" if rid else "")
    is_negative = status in NEGATIVE_STATUSES
    if is_negative:
        caution = _negative_caution_tags(title, summary, body, status)
        record_type = "negative_report"
        evidence_type = "program_rejection_observation"
        confidence = 0.45 if status != "spam" else 0.3
        source_status = status
    else:
        caution = []
        record_type = "disclosed_report"
        evidence_type = "public_disclosure"
        confidence = 0.65 if body else 0.5
        source_status = status if status != "unknown" else "reported"
    if guess:
        evidence_type = "heuristic_guess"
        confidence = min(confidence, 0.22)
        source_status = "weakness_guess"
    data = {
        "report_id": rid, "program": program, "weakness": weakness, "weakness_is_guess": guess,
        "vulnerability_class": vuln_class, "severity": str(row.get("severity") or "")[:30] or None,
        "bounty_usd": row.get("bounty_usd", row.get("bounty")),
        "votes": int(row.get("votes") or 0), "status": status, "original_status": status,
        "url": url, "asset_type": sanitize_untrusted_text(row.get("asset_type") or "", 80),
        "asset": sanitize_untrusted_text(row.get("asset") or "", 300),
        "cve_ids": _clean_list(row.get("cve_ids") or [], 20, 40),
        "has_writeup": bool(body), "summary": summary, "writeup_excerpt": body,
        "writeup_truncated": truncated, "requests_seen": requests_seen,
        "caution_tags": caution, "negative": is_negative,
        "prompt_injection_suspected": bool(_PROMPT_INJECTION_RE.search(f"{title}\n{body}")),
        "source_dataset": "local_import" if local else "hexbrain_api",
    }
    if rid is not None:
        data["source_id"] = str(rid)
    pub = str(row.get("disclosed_at") or row.get("published_at") or row.get("submitted_at") or "")[:64]
    return IntelRecord(
        record_type=record_type, provider=provider, source_id=source_id, title=title, data=data,
        source_url=url, published_at=pub, ingested_at=now, last_verified_at=now,
        license=REPORT_LICENSE, usage=dict(REPORT_USAGE), confidence=confidence,
        evidence_type=evidence_type, source_status=source_status,
        normalized_text=" ".join(x for x in [title, program, weakness, vuln_class, summary, body] if x),
    )


def normalize_class(row: dict[str, Any], *, provider: str = "hexbrain", fetched_at: str | None = None) -> IntelRecord:
    now = fetched_at or utc_now()
    cid = str(row.get("id") or row.get("name") or "unknown")
    name = sanitize_untrusted_text(row.get("name") or cid, 200)
    weaknesses = []
    for w in row.get("weaknesses") or []:
        if isinstance(w, dict):
            weaknesses.append({"name": sanitize_untrusted_text(w.get("name") or "", 180),
                               "reports": int(w.get("reports") or 0)})
        else:
            weaknesses.append({"name": sanitize_untrusted_text(w, 180), "reports": 0})
    data = {"class_id": str(row.get("id") or ""), "name": name,
            "reports": int(row.get("reports") or row.get("total_reports") or 0),
            "bounties_usd": row.get("bounties_usd"), "weaknesses": weaknesses[:80]}
    return IntelRecord(
        record_type="vulnerability_class", provider=provider, source_id=f"class:{cid}", title=name,
        data=data, source_url="https://hexbrainai.com/browse", published_at="", ingested_at=now,
        last_verified_at=now, license=INDEX_LICENSE, usage=dict(INDEX_USAGE), confidence=0.6,
        evidence_type="derived_aggregate", source_status="taxonomy",
        normalized_text=f"{name} {cid} " + " ".join(w["name"] for w in weaknesses),
    )


def normalize_playbook(data: dict[str, Any], *, requested_topic: str = "", provider: str = "hexbrain",
                       fetched_at: str | None = None, max_chars: int = 12000) -> list[IntelRecord]:
    now = fetched_at or utc_now()
    topic = sanitize_untrusted_text(data.get("topic") or requested_topic or "unknown", 200)
    records: list[IntelRecord] = []
    examples = data.get("examples") if isinstance(data.get("examples"), list) else []
    for ex in examples:
        if not isinstance(ex, dict):
            continue
        rid = ex.get("id")
        excerpt = sanitize_untrusted_text(ex.get("writeup_excerpt") or "", min(max_chars, 5000))
        summary = sanitize_untrusted_text(ex.get("summary") or "", 1200)
        title = sanitize_untrusted_text(ex.get("title") or "", 300)
        vuln_class = sanitize_untrusted_text(ex.get("vuln_class") or topic, 200)
        req = _clean_list(ex.get("requests_seen") or [], 12, 220)
        url = safe_url(ex.get("url")) or (f"https://hackerone.com/reports/{rid}" if rid else "")
        edata = {
            "topic": topic, "vulnerability_class": vuln_class, "example_report_id": rid,
            "example_url": url, "title": title, "program": sanitize_untrusted_text(ex.get("program") or "", 200),
            "weakness": sanitize_untrusted_text(ex.get("weakness") or "", 200),
            "severity": ex.get("severity"), "bounty_usd": ex.get("bounty_usd"), "votes": ex.get("votes"),
            "status": normalize_status(ex.get("status") or "reported"), "summary": summary,
            "requests_seen": req, "writeup_excerpt": excerpt,
            "writeup_truncated": bool(ex.get("writeup_truncated")),
            "often_chained_with": data.get("often_chained_with") or [],
            "most_reported_programs": data.get("most_reported_programs") or [],
            "prompt_injection_suspected": bool(_PROMPT_INJECTION_RE.search(f"{title}\n{summary}\n{excerpt}")),
        }
        records.append(IntelRecord(
            record_type="testing_technique", provider=provider,
            source_id=f"technique:{slugify(topic)}:{rid}", title=f"{topic} technique from report #{rid}",
            data=edata, source_url=url, published_at="", ingested_at=now, last_verified_at=now,
            license=REPORT_LICENSE, usage=dict(REPORT_USAGE), confidence=0.55,
            evidence_type="public_disclosure", source_status="documented_playbook",
            normalized_text=" ".join([topic, vuln_class, title, summary, excerpt]),
        ))
    if not records:
        edata = {"topic": topic, "vulnerability_class": topic, "examples": [],
                 "note": sanitize_untrusted_text(data.get("note") or "no example write-ups returned", 300)}
        records.append(IntelRecord(
            record_type="testing_technique", provider=provider, source_id=f"technique:{slugify(topic)}",
            title=f"{topic} playbook (index only)", data=edata,
            source_url="https://hexbrainai.com/browse", ingested_at=now, last_verified_at=now,
            license=INDEX_LICENSE, usage=dict(INDEX_USAGE), confidence=0.35,
            evidence_type="derived_aggregate", source_status="index_only", normalized_text=topic,
        ))
    return records


def normalize_feature_plan(data: dict[str, Any], *, requested_feature: str = "", provider: str = "hexbrain",
                           fetched_at: str | None = None, max_chars: int = 12000) -> list[IntelRecord]:
    now = fetched_at or utc_now()
    feature = sanitize_untrusted_text(data.get("feature") or requested_feature or "unknown feature", 240)
    records: list[IntelRecord] = []
    classes = data.get("classes") if isinstance(data.get("classes"), list) else []
    for cls in classes:
        if not isinstance(cls, dict):
            continue
        vclass = sanitize_untrusted_text(cls.get("vuln_class") or cls.get("name") or "", 200)
        if not vclass:
            continue
        reports = int(cls.get("reports") or 0)
        examples = []
        for ex in (cls.get("examples") or [])[:5]:
            if isinstance(ex, dict):
                examples.append({"report_id": ex.get("id"), "title": sanitize_untrusted_text(ex.get("title") or "", 260),
                                 "url": safe_url(ex.get("url")), "program": sanitize_untrusted_text(ex.get("program") or "", 160),
                                 "what_was_done": sanitize_untrusted_text(ex.get("what_was_done") or "", min(max_chars, 1200))})
        pdata = {
            "feature": feature, "feature_keywords": _keywords(feature), "vulnerability_class": vclass,
            "reports": reports, "share_percent": cls.get("share"), "vs_usual": cls.get("vs_usual"),
            "weaknesses": cls.get("weaknesses") or [], "payload_topics": cls.get("payload_topics") or [],
            "examples": examples, "total_reports_for_feature": data.get("total_reports", reports),
            "workflow_pattern": _is_workflow_feature(feature, vclass),
            "note": sanitize_untrusted_text(data.get("note") or "", 500),
        }
        conf = 0.5 + (0.08 if reports >= 3 else 0.0) + (0.04 if _safe_float(cls.get("vs_usual")) >= 1.5 else 0.0)
        records.append(IntelRecord(
            record_type="feature_pattern", provider=provider,
            source_id=f"feature:{slugify(feature)}:{slugify(vclass)}",
            title=f"{vclass} pattern for feature: {feature}", data=pdata,
            source_url="https://hexbrainai.com/browse", published_at="", ingested_at=now,
            last_verified_at=now, license=INDEX_LICENSE, usage=dict(INDEX_USAGE), confidence=conf,
            evidence_type="derived_aggregate", source_status="aggregated_disclosures",
            normalized_text=" ".join([feature, vclass] + _keywords(feature) + [pdata["note"]]),
        ))
    return records


def normalize_bypasses(data: dict[str, Any], *, requested_protection: str = "", provider: str = "hexbrain",
                       fetched_at: str | None = None, max_chars: int = 12000) -> list[IntelRecord]:
    now = fetched_at or utc_now()
    protection = sanitize_untrusted_text(data.get("protection") or requested_protection or "any", 120)
    records: list[IntelRecord] = []
    for res in data.get("results") or []:
        if not isinstance(res, dict):
            continue
        rid = res.get("id")
        passages = []
        for p in (res.get("passages") or [])[:4]:
            if isinstance(p, dict):
                passages.append({"heading": sanitize_untrusted_text(p.get("heading") or "", 200),
                                 "text": sanitize_untrusted_text(p.get("text") or "", min(max_chars, 3000))})
        got_past = _clean_list(res.get("got_past") or [], 10, 100)
        payloads_ref = _clean_list(res.get("payloads") or [], 5, 1000)
        title = sanitize_untrusted_text(res.get("title") or "", 300)
        url = safe_url(res.get("url")) or (f"https://hackerone.com/reports/{rid}" if rid else "")
        bdata = {
            "protection": protection, "got_past": got_past, "source_report_id": rid,
            "source_report_title": title, "program": sanitize_untrusted_text(res.get("program") or "", 180),
            "weakness": sanitize_untrusted_text(res.get("weakness") or "", 180),
            "vulnerability_class": sanitize_untrusted_text(res.get("vuln_class") or "", 180),
            "severity": res.get("severity"), "bounty_usd": res.get("bounty_usd"), "votes": res.get("votes"),
            "url": url, "matched_terms": _clean_list(res.get("matched_terms") or [], 14, 80),
            "passages": passages, "payloads_reference": payloads_ref,
            "bypasses_earlier_report": _clean_list(
                [f"#{x.get('id')} {sanitize_untrusted_text(x.get('title') or '', 160)}"
                 for x in (res.get("bypasses_earlier_report") or []) if isinstance(x, dict)], 8, 200),
            "later_bypassed_by": _clean_list(
                [f"#{x.get('id')}" for x in (res.get("later_bypassed_by") or []) if isinstance(x, dict)], 8, 60),
            "prompt_injection_suspected": bool(_PROMPT_INJECTION_RE.search(title + " " + " ".join(p["text"] for p in passages))),
        }
        records.append(IntelRecord(
            record_type="bypass_technique", provider=provider,
            source_id=f"bypass:{slugify(protection)}:{rid}", title=f"Bypass of {protection}: {title}",
            data=bdata, source_url=url, published_at="", ingested_at=now, last_verified_at=now,
            license=REPORT_LICENSE, usage=dict(REPORT_USAGE), confidence=0.52,
            evidence_type="public_disclosure", source_status="documented_bypass",
            normalized_text=" ".join([protection, " ".join(got_past), title] + [p["text"] for p in passages]),
        ))
    return records


def normalize_payloads(data: dict[str, Any], *, provider: str = "hexbrain",
                       fetched_at: str | None = None, max_chars: int = 12000) -> list[IntelRecord]:
    now = fetched_at or utc_now()
    scope = sanitize_untrusted_text(data.get("scope") or "", 160)
    records: list[IntelRecord] = []
    for res in data.get("results") or []:
        if not isinstance(res, dict):
            continue
        topic = sanitize_untrusted_text(res.get("topic") or scope or "payloads", 160)
        section = sanitize_untrusted_text(res.get("section") or "", 220)
        text = sanitize_untrusted_text(res.get("text") or "", min(max_chars, 6000))
        payloads_ref = _clean_list(res.get("payloads") or [], 10, 1500)
        url = safe_url(res.get("source_url")) or ""
        source_id = f"payload:{slugify(topic)}:{slugify(section)}:{content_hash({'t': text})[:10]}"
        pdata = {"topic": topic, "section": section, "text": text, "payloads_reference": payloads_ref,
                 "source_url": url, "reference_only": True,
                 "prompt_injection_suspected": bool(_PROMPT_INJECTION_RE.search(text))}
        records.append(IntelRecord(
            record_type="payload_reference", provider=provider, source_id=source_id,
            title=f"Payload reference: {topic} / {section}", data=pdata, source_url=url,
            published_at="", ingested_at=now, last_verified_at=now, license=PAYLOAD_LICENSE,
            usage=dict(PAYLOAD_USAGE), confidence=0.5, evidence_type="third_party_reference",
            source_status="reference_material", normalized_text=f"{topic} {section} {text}",
        ))
    return records


def _normalize_cve_entry(c: dict[str, Any], *, tech_name: str = "", tech_version: str = "",
                         provider: str = "hexbrain", now: str = "") -> IntelRecord | None:
    cid = str(c.get("id") or "").strip().upper()
    if not re.match(r"^CVE-\d{4}-\d{3,}$", cid):
        return None
    has_check = bool(c.get("has_check", bool(c.get("how_to_confirm") or c.get("run"))))
    fit = str(c.get("version_fit") or "unknown")[:60]
    kev = bool(c.get("exploited_in_the_wild", c.get("kev")))
    cdata = {
        "cve_id": cid, "name": sanitize_untrusted_text(c.get("name") or "", 300),
        "severity": c.get("severity"), "cvss": c.get("cvss"),
        "product": sanitize_untrusted_text(c.get("product") or tech_name or "", 240),
        "technology_name": sanitize_untrusted_text(tech_name, 160),
        "technology_version": str(tech_version or "")[:60],
        "exposed_in_wild": kev, "used_by_ransomware": bool(c.get("used_by_ransomware")),
        "exploit_likelihood_percent": c.get("exploit_likelihood_percent"),
        "version_fit": fit, "has_check": has_check,
        "check_verified": bool(c.get("check_verified")),
        "how_to_confirm": sanitize_untrusted_text(c.get("how_to_confirm") or "", 1600),
        "run_reference": sanitize_untrusted_text(c.get("run") or "", 300),
        "check_template": sanitize_untrusted_text(c.get("check_template") or "", 6000),
        "references": _clean_list(c.get("references") or [], 12, 400),
        "url": safe_url(c.get("url")),
        "version_match_is_not_proof": True,
    }
    conf = 0.6
    if has_check and bool(c.get("check_verified")):
        conf = 0.72
    elif kev:
        conf = 0.68
    elif not has_check:
        conf = 0.42
    if fit == "unlikely":
        conf = max(0.2, conf - 0.25)
    return IntelRecord(
        record_type="cve", provider=provider, source_id=f"cve:{cid}", title=f"{cid} {cdata['name']}".strip(),
        data=cdata, source_url=cdata["url"] or f"https://nvd.nist.gov/vuln/detail/{cid}",
        published_at="", ingested_at=now, last_verified_at=now, license=CVE_LICENSE,
        usage=dict(CVE_USAGE), confidence=conf, evidence_type="vendor_check_reference",
        source_status="cve_check" if has_check else "cve_registry",
        normalized_text=" ".join([cid, cdata["name"], cdata["product"], cdata["how_to_confirm"]]),
    )


def normalize_cves(data: dict[str, Any], *, provider: str = "hexbrain",
                   fetched_at: str | None = None) -> list[IntelRecord]:
    now = fetched_at or utc_now()
    records: list[IntelRecord] = []
    seen_cve: set[str] = set()
    for group in data.get("results") or []:
        if not isinstance(group, dict):
            continue
        tech = sanitize_untrusted_text(group.get("technology") or group.get("name") or "", 180)
        name = sanitize_untrusted_text(group.get("name") or tech, 120)
        version = str(group.get("version") or "")[:60]
        if tech:
            tdata = {"name": name, "queried_technology": tech, "version": version,
                     "found": int(group.get("found") or 0),
                     "skipped_as_unaffected": int(group.get("skipped_as_unaffected") or 0),
                     "registered_for_product": int(group.get("registered_for_product") or 0),
                     "note": sanitize_untrusted_text(group.get("note") or "", 400)}
            records.append(IntelRecord(
                record_type="technology", provider=provider,
                source_id=f"technology:{slugify(name)}:{slugify(version) if version else 'any'}",
                title=f"{name} {version}".strip(), data=tdata,
                source_url="https://hexbrainai.com/cves", ingested_at=now, last_verified_at=now,
                license=INDEX_LICENSE, usage=dict(CVE_USAGE), confidence=0.5,
                evidence_type="derived_aggregate", source_status="technology_query",
                normalized_text=f"{name} {version} {tech}",
            ))
        for c in (group.get("cves") or []) + (group.get("without_check") or []):
            if not isinstance(c, dict):
                continue
            rec = _normalize_cve_entry(c, tech_name=name or tech, tech_version=version, provider=provider, now=now)
            if rec and rec.source_id not in seen_cve:
                records.append(rec); seen_cve.add(rec.source_id)
    return records


def normalize_cve_full(data: dict[str, Any], *, provider: str = "hexbrain",
                       fetched_at: str | None = None) -> list[IntelRecord]:
    now = fetched_at or utc_now()
    rec = _normalize_cve_entry(data, tech_name="", provider=provider, now=now)
    return [rec] if rec else []


def normalize_program_history(data: dict[str, Any], *, provider: str = "hexbrain",
                              fetched_at: str | None = None, max_chars: int = 12000) -> list[IntelRecord]:
    now = fetched_at or utc_now()
    program = sanitize_untrusted_text(data.get("program") or "unknown", 180)
    def shape_items(items: Any) -> list[dict[str, Any]]:
        out = []
        for x in (items if isinstance(items, list) else [])[:20]:
            if isinstance(x, dict):
                out.append({k: (sanitize_untrusted_text(v, 260) if isinstance(v, str) else v)
                            for k, v in x.items() if k in ("id", "title", "url", "program", "weakness", "vuln_class",
                                                           "severity", "bounty_usd", "votes", "status")})
        return out
    pdata = {
        "program": program, "total_reports": int(data.get("total_reports") or 0),
        "bounties_usd": data.get("bounties_usd"), "by_class": data.get("by_class") or [],
        "closed_as": data.get("closed_as") or [], "often_rejected": data.get("often_rejected") or [],
        "known_subdomains": int(data.get("known_subdomains") or 0),
        "more_than_usual": _clean_list(data.get("more_than_usual") or [], 20, 120),
        "rarely_disclosed_here": _clean_list(data.get("rarely_disclosed_here") or [], 20, 120),
        "most_upvoted": shape_items(data.get("most_upvoted")), "best_paid": shape_items(data.get("best_paid")),
        "other_matches": _clean_list(data.get("other_matches") or [], 12, 120),
        "caution_note": "Program rejection history is aggregate historical context, not proof for another target.",
    }
    return [IntelRecord(
        record_type="program_history", provider=provider, source_id=f"program:{slugify(program)}",
        title=f"Program history: {program}", data=pdata, source_url="https://hexbrainai.com/browse",
        published_at="", ingested_at=now, last_verified_at=now, license=INDEX_LICENSE,
        usage=dict(INDEX_USAGE), confidence=0.5, evidence_type="derived_aggregate",
        source_status="aggregated_disclosures",
        normalized_text=json.dumps({"program": program, "by_class": pdata["by_class"],
                                    "often_rejected": pdata["often_rejected"]}, ensure_ascii=False)[:4000],
    )]


def normalize_attack_surface(data: dict[str, Any], *, provider: str = "hexbrain",
                             fetched_at: str | None = None) -> list[IntelRecord]:
    now = fetched_at or utc_now()
    program = sanitize_untrusted_text(data.get("program") or "unknown", 160)
    hosts = [sanitize_untrusted_text(h, 260).lower() for h in (data.get("hosts") or [])[:300]
             if re.match(r"^[a-z0-9_*][a-z0-9_.*-]{2,260}$", str(h).strip().lower())]
    sdata = {
        "program": program, "total_subdomains": int(data.get("total_subdomains") or 0),
        "root_domains": data.get("root_domains") or [], "groups": data.get("groups") or [],
        "matched": int(data.get("matched") or len(hosts)), "offset": int(data.get("offset") or 0),
        "has_more": bool(data.get("has_more")), "next_offset": data.get("next_offset"),
        "hosts": hosts, "updated": str(data.get("updated") or "")[:60],
        "in_scope_guaranteed": False,
        "warning": "Hostnames are known to exist from a public dataset; not a statement of program scope.",
    }
    return [IntelRecord(
        record_type="attack_surface_reference", provider=provider,
        source_id=f"surface:{slugify(program)}:{int(data.get('offset') or 0)}",
        title=f"Known subdomains for {program} (not scope)", data=sdata,
        source_url="https://chaos.projectdiscovery.io", published_at="", ingested_at=now,
        last_verified_at=now, license=ATTACK_SURFACE_LICENSE, usage=dict(ATTACK_SURFACE_USAGE),
        confidence=0.38, evidence_type="attack_surface_dataset", source_status="dataset_snapshot",
        normalized_text=f"{program} " + " ".join(hosts[:80]),
    )]


def normalize_tool_result(tool: str, arguments: dict[str, Any] | None, data: Any, *,
                          provider: str = "hexbrain", fetched_at: str | None = None,
                          max_chars: int = 12000) -> list[IntelRecord]:
    """Dispatch one HexBrain tool result into normalized records."""
    args = arguments or {}
    if not isinstance(data, dict):
        return []
    name = str(tool or "").lower()
    if not name.startswith("hexbrain_"):
        name = "hexbrain_" + name
    now = fetched_at or utc_now()
    if name == "hexbrain_list_classes":
        return [normalize_class(c, provider=provider, fetched_at=now) for c in (data.get("classes") or []) if isinstance(c, dict)]
    if name == "hexbrain_search_reports":
        inner = dict(data)
        if not inner.get("reports") and isinstance(inner.get("items"), list):
            inner["reports"] = inner["items"]
        out = []
        for row in (inner.get("reports") or []) + (inner.get("closest_matches") or []):
            if isinstance(row, dict) and (row.get("title") or row.get("id")):
                out.append(normalize_report(row, fetched_at=now, max_chars=max_chars, provider=provider))
        return out
    if name == "hexbrain_get_report":
        return [normalize_report(data, fetched_at=now, max_chars=max_chars, provider=provider)]
    if name == "hexbrain_get_testing_playbook":
        return normalize_playbook(data, requested_topic=str(args.get("topic") or ""), provider=provider,
                                  fetched_at=now, max_chars=max_chars)
    if name == "hexbrain_plan_tests":
        return normalize_feature_plan(data, requested_feature=str(args.get("feature") or ""),
                                      provider=provider, fetched_at=now, max_chars=max_chars)
    if name == "hexbrain_find_bypasses":
        return normalize_bypasses(data, requested_protection=str(args.get("protection") or ""),
                                  provider=provider, fetched_at=now, max_chars=max_chars)
    if name == "hexbrain_find_payloads":
        return normalize_payloads(data, provider=provider, fetched_at=now, max_chars=max_chars)
    if name == "hexbrain_find_cves":
        return normalize_cves(data, provider=provider, fetched_at=now)
    if name == "hexbrain_get_cve":
        return normalize_cve_full(data, provider=provider, fetched_at=now)
    if name == "hexbrain_get_program_history":
        return normalize_program_history(data, provider=provider, fetched_at=now, max_chars=max_chars)
    if name == "hexbrain_get_attack_surface":
        return normalize_attack_surface(data, provider=provider, fetched_at=now)
    return []


def normalize_bundle(data: Any, *, provider: str = "hexbrain", max_chars: int = 12000,
                     max_records: int = 5000) -> list[IntelRecord]:
    """Normalize a local dataset: normalized records, tool result bundle, raw entity lists or dict bundles."""
    records: list[IntelRecord] = []
    now = utc_now()

    def add(rec: IntelRecord | None) -> None:
        if rec is not None and len(records) < max_records:
            records.append(rec)

    def add_item(item: dict[str, Any]) -> None:
        if not isinstance(item, dict):
            return
        if "record_type" in item and "source_id" in item:
            add(IntelRecord.from_dict(item)); return
        if item.get("title") and ("weakness" in item or "vuln_class" in item or "substate" in item) and ("id" in item):
            add(normalize_report(item, fetched_at=now, max_chars=max_chars, provider=provider, local=True)); return
        if "weaknesses" in item and ("name" in item or "id" in item):
            add(normalize_class(item, provider=provider, fetched_at=now)); return
        if item.get("cve_id") or str(item.get("id") or "").upper().startswith("CVE-"):
            add(_normalize_cve_entry(item, provider=provider, now=now)); return
        if item.get("topic") and item.get("text"):
            add(IntelRecord(
                record_type="payload_reference", provider=provider,
                source_id=f"payload:{slugify(item.get('topic'))}:{slugify(item.get('section') or item.get('path') or '')}:{content_hash({'t': item.get('text')})[:10]}",
                title=f"Payload reference: {item.get('topic')}",
                data={"topic": sanitize_untrusted_text(item.get("topic"), 160),
                      "section": sanitize_untrusted_text(item.get("section") or item.get("path") or "", 220),
                      "text": sanitize_untrusted_text(item.get("text"), min(max_chars, 6000)),
                      "payloads_reference": _clean_list(item.get("payloads") or [], 10, 1500),
                      "source_url": safe_url(item.get("source_url") or item.get("url")),
                      "reference_only": True},
                source_url=safe_url(item.get("source_url") or item.get("url")),
                ingested_at=now, last_verified_at=now, license=PAYLOAD_LICENSE,
                usage=dict(PAYLOAD_USAGE), confidence=0.45,
                evidence_type="third_party_reference", source_status="local_import"))
            return
        if item.get("feature") and isinstance(item.get("classes"), list):
            for rec in normalize_feature_plan(item, provider=provider, fetched_at=now, max_chars=max_chars):
                add(rec)
            return
        if item.get("program") and ("total_reports" in item or "by_class" in item):
            for rec in normalize_program_history(item, provider=provider, fetched_at=now, max_chars=max_chars):
                add(rec)
            return
        if item.get("tool") and "data" in item:
            for rec in normalize_tool_result(str(item["tool"]), item.get("arguments") or {}, item.get("data"),
                                             provider=provider, max_chars=max_chars):
                add(rec)

    if isinstance(data, dict) and data.get("tool") and "data" in data:
        for rec in normalize_tool_result(str(data["tool"]), data.get("arguments") or {}, data.get("data"),
                                         provider=provider, max_chars=max_chars):
            add(rec)
        return records[:max_records]
    if isinstance(data, dict) and isinstance(data.get("records"), list):
        for raw in data["records"][:max_records]:
            if isinstance(raw, dict):
                if "record_type" in raw and "source_id" in raw:
                    add(IntelRecord.from_dict(raw))
                else:
                    add_item(raw)
        return records[:max_records]
    if isinstance(data, list):
        for item in data[:max_records]:
            if isinstance(item, dict):
                add_item(item)
        return records[:max_records]
    if isinstance(data, dict):
        for item in data.get("classes") or []:
            if isinstance(item, dict):
                add(normalize_class(item, provider=provider, fetched_at=now))
        for item in (data.get("reports") or []) + (data.get("items") or []):
            if isinstance(item, dict) and item.get("title") and not item.get("classes"):
                add(normalize_report(item, fetched_at=now, max_chars=max_chars, provider=provider, local=True))
        for item in data.get("cves") or []:
            if isinstance(item, dict):
                add(_normalize_cve_entry(item, provider=provider, now=now))
        for item in data.get("programs") or []:
            if isinstance(item, dict):
                for rec in normalize_program_history(item, provider=provider, fetched_at=now, max_chars=max_chars):
                    add(rec)
        for item in data.get("features") or data.get("plans") or []:
            if isinstance(item, dict) and item.get("feature"):
                for rec in normalize_feature_plan(item, provider=provider, fetched_at=now, max_chars=max_chars):
                    add(rec)
        for item in (data.get("techniques") or []) + (data.get("payloads") or []):
            if isinstance(item, dict) and item.get("text"):
                add_item({"topic": item.get("topic") or "unknown", "section": item.get("section") or item.get("path") or "",
                          "text": item.get("text"), "payloads": item.get("payloads") or [],
                          "source_url": item.get("url") or item.get("source_url")})
        for item in (data.get("bypasses") or []):
            if isinstance(item, dict) and item.get("results"):
                for rec in normalize_bypasses(item, provider=provider, fetched_at=now, max_chars=max_chars):
                    add(rec)
    return records[:max_records]
