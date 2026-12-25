"""Per-finding vulnerability reports: CVSS, LLM retries, ProofFrame screenshots and exports."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shlex
import shutil
import sqlite3
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

import pytest

from app import vuln_report as vr
from app.db import Database
from app.llm import LLMOutputError
from conftest import target_payload


# --------------------------------------------------------------------------- helpers
def make_png(width: int = 480, height: int = 320, rgb: tuple[int, int, int] = (24, 96, 168)) -> bytes:
    """Create a valid minimal RGB PNG using only the standard library."""
    def chunk(kind: bytes, payload: bytes) -> bytes:
        return (
            struct.pack(">I", len(payload)) + kind + payload
            + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)
        )
    row = b"\x00" + bytes(rgb) * width
    raw = row * height
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def prooframe_server_path() -> Path | None:
    candidates: list[Path] = []
    env = os.environ.get("PROOFFRAME_SERVER_PY", "").strip()
    if env:
        candidates.append(Path(env))
    candidates.append(Path.home() / "mcp" / "proofframe-mcp" / "server.py")
    candidates.append(Path(__file__).resolve().parents[1] / "mcps" / "proofframe-mcp" / "server.py")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def prooframe_available() -> bool:
    try:
        import PIL  # noqa: F401
    except Exception:
        return False
    return prooframe_server_path() is not None


def chromium_available() -> bool:
    if not prooframe_available():
        return False
    for value in (os.environ.get("REDTEAM_CHROMIUM", ""), "/usr/bin/chromium", shutil.which("chromium") or ""):
        if not value:
            continue
        path = Path(value)
        if path.is_file() and os.access(str(path), os.X_OK):
            return True
    return False


needs_proofframe = pytest.mark.skipif(
    not prooframe_available(),
    reason="real ProofFrame MCP server with Pillow is not available in this environment",
)
needs_chromium = pytest.mark.skipif(
    not chromium_available(),
    reason="real Chromium + ProofFrame MCP are not available in this environment",
)


def prooframe_engine_config() -> dict[str, Any]:
    server = prooframe_server_path()
    assert server is not None
    return {
        "extraMcpServers": {
            "proofframe": {
                "command": shlex.join([sys.executable, str(server)]),
                "timeoutSeconds": 120,
            }
        }
    }


def write_sidecar(png_path: Path, *, kind: str, method: str = "test_capture",
                  parents: list[dict[str, str]] | None = None) -> Path:
    data = png_path.read_bytes()
    doc = {
        "schema": "proofframe.provenance.v1",
        "kind": kind,
        "method": method,
        "artifact": {
            "path": str(png_path.resolve()),
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        },
        "created_utc": "2026-12-22T12:00:00+00:00",
        "parents": parents or [],
        "details": {"source": "unit-test"},
        "disclaimer": "Local hash audit in tests.",
    }
    sidecar = png_path.with_name(png_path.name + ".proofframe.json")
    sidecar.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return sidecar


def make_asset(directory: Path, name: str, *, kind: str = "native_screenshot",
               png: bytes | None = None, parents: list[Path] | None = None,
               method: str = "test_capture") -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_bytes(png if png is not None else make_png())
    parent_refs = [
        {"path": str(p.resolve()), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
        for p in (parents or [])
    ]
    sidecar = write_sidecar(path, kind=kind, method=method, parents=parent_refs)
    return path, sidecar


def seed_finding(
    db: Database,
    *,
    target_id: str = "lab",
    title: str = "Exposed admin interface",
    severity: str = "high",
    description: str = "Admin interface is reachable without authentication.",
    location: str = "https://app.example.test/admin (endpoint=/admin)",
    evidence: dict[str, Any] | None = None,
    references: list[str] | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    finding, _ = db.upsert_finding(
        target_id, "test:finding-1", title=title, severity=severity,
        category="access-control", description=description, location=location,
        evidence=evidence if evidence is not None else {"observed": "HTTP 200 on /admin"},
        remediation="Require authentication for administrative endpoints.",
        references=references if references is not None else ["https://example.test/advisory"],
        run_id=run_id,
    )
    return finding


def setup_case(
    make_app, tmp_path: Path, *, target_url: str = "https://app.example.test/",
    severity: str = "high", config_overrides: dict[str, Any] | None = None,
    title: str = "Exposed admin interface",
    description: str = "Admin interface is reachable without authentication.",
    location: str | None = None, evidence: dict[str, Any] | None = None,
    references: list[str] | None = None,
) -> tuple[Any, Any, Path, Database, dict[str, Any]]:
    client, app, cfg_path = make_app(
        config_overrides=config_overrides or {},
        targets=[target_payload("lab", target_url)],
    )
    db = Database(cfg_path.parent / "data" / "redteam.db")
    finding = seed_finding(
        db, title=title, severity=severity, description=description,
        location=location if location is not None else target_url.rstrip("/") + "/admin (endpoint=/admin)",
        evidence=evidence, references=references,
    )
    return client, app, cfg_path, db, finding


def db_usage_kinds(cfg_path: Path, target_id: str = "lab") -> dict[str, int]:
    conn = sqlite3.connect(str(cfg_path.parent / "data" / "redteam.db"))
    try:
        rows = conn.execute(
            "SELECT kind, COUNT(*) FROM llm_usage WHERE target_id=? GROUP BY kind", (target_id,)
        ).fetchall()
    finally:
        conn.close()
    return {str(kind): int(count) for kind, count in rows}


# --------------------------------------------------------------------------- CVSS 3.1
def test_cvss31_scores_canonicalization_and_severity():
    cases = [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "high"),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1, "low"),
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0, "none"),
    ]
    for vector, expected_score, expected_severity in cases:
        result = vr.compute_cvss(vector)
        assert result["score"] == expected_score, (vector, result)
        assert result["severity"] == expected_severity, (vector, result)
        assert result["vector"] == vector

    # Any metric order is accepted and canonicalized to AV,AC,PR,UI,S,C,I,A.
    shuffled = "CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N"
    canonical = vr.compute_cvss(shuffled)
    assert canonical["vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert canonical["score"] == 9.8 and canonical["severity"] == "critical"

    # Scope-changed PR weights differ from scope-unchanged weights.
    assert vr.compute_cvss("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H")["score"] == 9.9
    assert vr.compute_cvss("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")["score"] == 8.8

    for bad in (
        "",
        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/XX:Y",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:9",
    ):
        with pytest.raises(ValueError):
            vr.compute_cvss(bad)

    assert vr.cvss_severity(0.0) == "none"
    assert vr.cvss_severity(0.1) == "low" and vr.cvss_severity(3.9) == "low"
    assert vr.cvss_severity(4.0) == "medium" and vr.cvss_severity(6.9) == "medium"
    assert vr.cvss_severity(7.0) == "high" and vr.cvss_severity(8.9) == "high"
    assert vr.cvss_severity(9.0) == "critical" and vr.cvss_severity(10.0) == "critical"


def test_validate_report_payload_ignores_model_score_and_defaults_compact():
    common = {
        "title": "T" * 400,
        "summary": "Recorded summary",
        "affectedAsset": "https://app.example.test",
        "affectedLocation": "/admin",
        "description": "Observed admin access.",
        "impact": "Administrative functionality may be exposed.",
        "proofOfConcept": "Recorded evidence shows HTTP 200.",
        "remediation": "Require authentication.",
        "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        # Model-supplied numeric score/severity must be ignored.
        "cvssScore": 0.0,
        "severity": "low",
    }
    full = dict(common)
    full.update({
        "stepsToReproduce": ["Open /admin", "Observe the response"],
        "references": ["https://example.test/advisory"],
        "evidenceNotes": "",
        "limitations": ["Observed once."],
    })
    report = vr.validate_report_payload(full, compact=False)
    assert report["cvssScore"] == 9.8 and report["severity"] == "critical"
    assert report["cvssVector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert len(report["title"]) == 300
    assert report["evidenceNotes"] == ""
    assert set(report.keys()) == {
        "title", "summary", "affectedAsset", "affectedLocation", "description", "impact",
        "proofOfConcept", "stepsToReproduce", "remediation", "references", "evidenceNotes",
        "limitations", "cvssVector", "cvssScore", "severity",
    }

    compact = vr.validate_report_payload(dict(common), compact=True)
    assert compact["stepsToReproduce"] == []
    assert compact["references"] == []
    assert compact["evidenceNotes"] == ""
    assert compact["limitations"] == []
    assert compact["cvssScore"] == 9.8 and compact["severity"] == "critical"

    # Full mode requires all 13 fields; compact defaults the optional ones.
    missing_optional = {k: v for k, v in full.items() if k != "stepsToReproduce"}
    with pytest.raises(vr.LLMError):
        vr.validate_report_payload(missing_optional, compact=False)
    with pytest.raises(vr.LLMError):
        vr.validate_report_payload({k: v for k, v in full.items() if k != "evidenceNotes"}, compact=False)

    for bad in (
        {k: v for k, v in full.items() if k != "title"},
        {**full, "title": "   "},
        {**full, "title": 123},
        {**full, "summary": ""},
        {**full, "stepsToReproduce": "not-a-list"},
        {**full, "stepsToReproduce": ["ok", 5]},
        {**full, "references": {"a": 1}},
        {**full, "limitations": "not-a-list"},
        {**full, "evidenceNotes": 42},
        {**full, "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"},
    ):
        with pytest.raises(vr.LLMError):
            vr.validate_report_payload(bad, compact=False)
    with pytest.raises(vr.LLMError):
        vr.validate_report_payload({**common, "stepsToReproduce": "not-a-list"}, compact=True)
    with pytest.raises(vr.LLMError):
        vr.validate_report_payload(["not", "an", "object"], compact=True)


# --------------------------------------------------------------------------- API lifecycle
def test_report_api_generate_export_usage_and_validation(make_app, fake_llm, tmp_path):
    client, app, cfg_path, db, finding = setup_case(
        make_app, tmp_path, severity="high",
        title='Admin <script>alert("t")</script> panel',
        description="Reachable admin panel <img src=x onerror=alert(1)> without authentication.",
        references=["javascript:alert(1)", "https://example.test/ref?a=1&b=2"],
    )
    fid = finding["id"]
    assert client.get(f"/api/findings/{fid}/report").status_code == 404
    assert client.post("/api/findings/RT-MISSING/report", json={}).status_code == 404
    assert client.get("/api/findings/RT-MISSING/report").status_code == 404

    # Invalid screenshotUrl is rejected with 400 before any LLM work.
    before_calls = len(fake_llm.calls)
    for bad_url in ("javascript:alert(1)", "ftp://example.test/x", "http://user:pass@example.test/", "http://example.test/a b"):
        res = client.post(f"/api/findings/{fid}/report",
                          json={"captureScreenshot": False, "screenshotUrl": bad_url})
        assert res.status_code == 400, res.text
    assert len(fake_llm.calls) == before_calls

    res = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": False})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["available"] is True
    assert body["findingId"] == fid and body["targetId"] == "lab"
    assert body["screenshotStatus"] == "none"
    assert body["screenshots"] == []
    report = body["report"]
    assert report["cvssVector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"
    assert report["cvssScore"] == 8.2 and report["severity"] == "high"  # model's 0.0/low ignored
    assert report["title"] == finding["title"]
    assert any("plain GET" in note for note in report["limitations"])
    llm = body["llm"]
    assert llm["provider"] == "openai-compatible" and llm["model"] == "fake-llm"
    assert llm["attempt"] == 1 and llm["maxAttempts"] == 3 and llm["compactFallback"] is False
    assert body["meta"]["screenshotStatus"] == "none"
    assert body["export"] == {
        "json": f"/api/findings/{fid}/report?format=json",
        "md": f"/api/findings/{fid}/report?format=md",
        "html": f"/api/findings/{fid}/report?format=html",
        "pdf": f"/api/findings/{fid}/report?format=pdf",
    }
    assert db_usage_kinds(cfg_path).get("finding_report") == 1
    events = client.get("/api/events", params={"targetId": "lab", "type": "finding.report.completed"}).json()["events"]
    assert len(events) == 1 and events[0]["failed"] is False

    # JSON GET mirrors the stored record.
    res = client.get(f"/api/findings/{fid}/report?format=json")
    assert res.status_code == 200
    same = res.json()
    assert same["available"] is True and same["generatedAt"] == body["generatedAt"]
    assert same["report"] == report and same["screenshotStatus"] == "none"

    # Markdown export: inline by default, attachment with download=true.
    md = client.get(f"/api/findings/{fid}/report?format=md")
    assert md.status_code == 200
    assert md.headers["content-type"].startswith("text/markdown")
    assert md.headers["content-disposition"] == f'inline; filename="finding-report-{fid}.md"'
    assert "## Summary" in md.text and "## Limitations" in md.text
    assert report["cvssVector"] in md.text and "plain GET" in md.text
    md_dl = client.get(f"/api/findings/{fid}/report?format=md&download=true")
    assert md_dl.headers["content-disposition"] == f'attachment; filename="finding-report-{fid}.md"'

    # HTML export escapes all model/finding text and does not link javascript: references.
    html = client.get(f"/api/findings/{fid}/report?format=html")
    assert html.status_code == 200
    assert html.headers["content-type"].startswith("text/html")
    assert html.headers["content-disposition"] == f'inline; filename="finding-report-{fid}.html"'
    text = html.text
    assert "<!doctype html>" in text and "Vulnerability report" in text
    assert '<script>alert("t")</script>' not in text
    assert "&lt;script&gt;alert(&quot;t&quot;)&lt;/script&gt;" in text
    assert "<img src=x onerror=alert(1)>" not in text
    assert "&lt;img src=x onerror=alert(1)&gt;" in text
    assert 'href="javascript:' not in text
    assert 'href="https://example.test/ref?a=1&amp;b=2"' in text
    assert "No verified screenshots" in text
    assert report["cvssVector"] in text

    # Invalid export format -> 422; unknown screenshot -> 404.
    assert client.get(f"/api/findings/{fid}/report?format=xml").status_code == 422
    assert client.get(f"/api/findings/{fid}/report/screenshots/shot-nope").status_code == 404


def test_report_pdf_unavailable_returns_503(make_app, tmp_path):
    missing_chromium = str(tmp_path / "no-such-chromium")
    client, app, cfg_path, db, finding = setup_case(
        make_app, tmp_path,
        config_overrides={"reporting": {"chromiumPath": missing_chromium}},
    )
    fid = finding["id"]
    res = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": False})
    assert res.status_code == 200, res.text
    pdf = client.get(f"/api/findings/{fid}/report?format=pdf")
    assert pdf.status_code == 503
    assert "chromiumPath" in pdf.json()["detail"]


def test_capture_unavailable_missing_chromium_is_honest(make_app, tmp_path):
    missing_chromium = str(tmp_path / "no-such-chromium")
    client, app, cfg_path, db, finding = setup_case(
        make_app, tmp_path,
        config_overrides={"reporting": {"chromiumPath": missing_chromium}},
    )
    fid = finding["id"]
    res = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": True})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["screenshotStatus"] == "unavailable"
    assert body["screenshots"] == []
    meta = body["meta"]
    assert meta["captureScreenshot"] is True
    assert meta["captureStatus"] == "unavailable"
    assert missing_chromium in meta["captureReason"]
    assert meta["reusedScreenshotCount"] == 0 and meta["capturedScreenshotCount"] == 0
    assert meta["screenshot"]["reason"] == meta["captureReason"]
    assert any(
        note.startswith("Screenshot capture was unavailable:") and missing_chromium in note
        for note in body["report"]["limitations"]
    )
    # The capture failure did not fabricate a managed image.
    managed = cfg_path.parent / "data" / "finding-proofs"
    assert not managed.exists() or not list(managed.glob("*.png"))


# --------------------------------------------------------------------------- LLM retry behavior
def test_generate_report_compact_retry_after_truncated_output(make_app, fake_llm, tmp_path):
    client, app, cfg_path, db, finding = setup_case(make_app, tmp_path, severity="medium")
    fid = finding["id"]
    fake_llm.fail("vuln_report", "truncated_twice")
    res = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": False})
    assert res.status_code == 200, res.text
    body = res.json()
    calls = [c for c in fake_llm.calls if c["kind"] == "vuln_report"]
    assert len(calls) == 3  # 2 truncated requests in first chat_json, then one compact retry
    modes = []
    for call in calls:
        messages = call["payload"]["messages"]
        user = next(json.loads(m["content"]) for m in messages if m["role"] == "user")
        modes.append(user["responseMode"])
    assert modes == ["full", "full", "compact"]
    third_system = calls[2]["payload"]["messages"][0]["content"]
    assert "CORRECTION:" in third_system
    assert "compact" in third_system
    report = body["report"]
    assert body["llm"]["attempt"] == 2 and body["llm"]["maxAttempts"] == 3
    assert body["llm"]["compactFallback"] is True
    assert report["stepsToReproduce"] == []
    assert report["references"] == []
    assert report["evidenceNotes"] == ""
    # Fake compact response omits optional limitations; only the code-derived honest note remains.
    assert report["limitations"] == [vr.PLAIN_GET_LIMITATION]
    expected = vr.compute_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N")
    assert report["cvssScore"] == expected["score"] == 5.4
    assert report["severity"] == "medium"
    assert db_usage_kinds(cfg_path).get("finding_report") == 3


def test_generate_report_persistent_truncation_preserves_prior_and_records_usage(make_app, fake_llm, tmp_path):
    client, app, cfg_path, db, finding = setup_case(make_app, tmp_path, severity="high")
    fid = finding["id"]
    first = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": False})
    assert first.status_code == 200, first.text
    prior = first.json()
    calls_before = len(fake_llm.calls)

    fake_llm.fail("vuln_report", "truncated")
    res = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": False})
    assert res.status_code == 502, res.text
    detail = res.json()["detail"]
    assert "truncated" in detail.lower() or "invalid JSON" in detail or "empty" in detail.lower()
    assert "sk-test-llm-key-123456" not in detail
    calls = [c for c in fake_llm.calls[calls_before:] if c["kind"] == "vuln_report"]
    assert len(calls) == 6  # 3 outer attempts x 2 output attempts inside chat_json

    # Prior stored report is untouched.
    after = client.get(f"/api/findings/{fid}/report?format=json").json()
    assert after["generatedAt"] == prior["generatedAt"]
    assert after["report"] == prior["report"]
    assert after["llm"] == prior["llm"]

    failed_events = client.get(
        "/api/events", params={"targetId": "lab", "type": "finding.report.failed"}
    ).json()["events"]
    assert failed_events and failed_events[0]["failed"] is True
    assert failed_events[0]["payload"]["attempt"] == 3

    # Usage is still recorded for every provider response, including failed attempts.
    assert db_usage_kinds(cfg_path).get("finding_report") == 1 + 6

    # Direct call preserves the structured truncated LLMOutputError.
    from app.config import load_config
    cfg = load_config(cfg_path)
    with pytest.raises(LLMOutputError) as excinfo:
        vr.generate_finding_report(db, cfg, fid, capture_screenshot=False)
    assert excinfo.value.truncated is True
    assert excinfo.value.finish_reason == "length"
    assert "sk-test-llm-key-123456" not in str(excinfo.value)


def test_generate_report_validation_failure_retries_compact_and_preserves_prior(make_app, fake_llm, tmp_path):
    client, app, cfg_path, db, finding = setup_case(make_app, tmp_path, severity="high")
    fid = finding["id"]
    first = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": False})
    assert first.status_code == 200, first.text
    prior = first.json()
    calls_before = len(fake_llm.calls)
    fake_llm.vuln_report_override = {"title": "only a title"}
    res = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": False})
    assert res.status_code == 502, res.text
    calls = [c for c in fake_llm.calls[calls_before:] if c["kind"] == "vuln_report"]
    assert len(calls) == 3
    modes = []
    for call in calls:
        user = next(json.loads(m["content"]) for m in call["payload"]["messages"] if m["role"] == "user")
        modes.append(user["responseMode"])
    assert modes == ["full", "compact", "compact"]
    assert "missing" in res.json()["detail"].lower()
    assert client.get(f"/api/findings/{fid}/report?format=json").json()["generatedAt"] == prior["generatedAt"]


# --------------------------------------------------------------------------- exports/screenshot endpoint (no ProofFrame required)
def test_html_markdown_exports_escape_and_skip_tampered(tmp_path):
    data_dir = tmp_path / "data"
    managed = data_dir / "finding-proofs"
    managed.mkdir(parents=True)
    png = make_png(420, 260)
    managed_path = managed / "RT-TEST-reused.png"
    managed_path.write_bytes(png)
    sha = hashlib.sha256(png).hexdigest()
    record = {
        "findingId": "RT-TEST",
        "targetId": "lab",
        "generatedAt": "2026-12-22T12:00:00.000Z",
        "title": '<script>alert("title")</script>',
        "screenshotStatus": "reused",
        "llm": {"provider": "p", "model": "m", "attempt": 2, "maxAttempts": 3, "compactFallback": True},
        "meta": {"captureReason": None},
        "screenshots": [{
            "id": "shot-1", "file": "finding-proofs/RT-TEST-reused.png", "filename": "RT-TEST-reused.png",
            "sha256": sha, "bytes": len(png), "width": 420, "height": 260,
            "source": "reused", "kind": "native_screenshot", "method": "test_capture",
            "external": False, "requiresExternalOptIn": False,
            "label": "Label <b>native</b>", "caption": "Caption <img src=x onerror=alert(1)>",
            "originalPath": "/orig/native.png", "provenancePath": "/orig/native.png.proofframe.json",
            "provenance": {}, "createdAt": "2026-12-22T12:00:00+00:00",
            "sourceUrl": None, "fullPage": None, "targetTitle": None,
        }],
        "report": {
            "title": '<script>alert("title")</script>',
            "summary": "Summary <script>alert(2)</script>",
            "affectedAsset": "https://app.example.test",
            "affectedLocation": "/admin?x=1&y=2",
            "description": "Description <img src=x onerror=alert(1)>",
            "impact": "Impact <b>bold</b>",
            "proofOfConcept": "PoC\nline two <script>alert(3)</script>",
            "stepsToReproduce": ["Step <1>", "Step & 2"],
            "remediation": "Fix <script>alert(4)</script>",
            "references": ["javascript:alert(1)", "https://example.test/ref?a=1&b=2"],
            "evidenceNotes": "Notes <iframe src=//evil>",
            "limitations": ["Limitation <b>x</b>"],
            "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cvssScore": 9.8,
            "severity": "critical",
        },
    }
    html = vr.render_report_html(record, data_dir)
    assert "<script>" not in html
    assert "<img src=x" not in html
    assert "<iframe" not in html
    assert 'href="javascript:' not in html
    assert "&lt;script&gt;alert(&quot;title&quot;)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "&lt;iframe src=//evil&gt;" in html
    assert 'href="https://example.test/ref?a=1&amp;b=2"' in html
    assert "Label &lt;b&gt;native&lt;/b&gt;" in html
    assert "Caption &lt;img src=x onerror=alert(1)&gt;" in html
    assert "compact fallback" in html and "attempt 2/3" in html
    marker = "data:image/png;base64,"
    assert html.count(marker) == 1
    embedded = html.split(marker, 1)[1].split('"', 1)[0]
    assert base64.b64decode(embedded) == png
    assert "ProofFrame provenance verified" in html

    md = vr.render_report_markdown(record, data_dir)
    assert "## Summary" in md and "## Screenshots" in md
    assert "shot-1" in md and "https://example.test/ref?a=1&b=2" in md
    assert "Caption <img src=x onerror=alert(1)>" in md

    # Tampering the managed file removes it from both exports (hash verification).
    managed_path.write_bytes(png + b"tamper")
    html2 = vr.render_report_html(record, data_dir)
    assert marker not in html2
    assert "No verified screenshots are embedded" in html2
    assert "No verified screenshots are attached" in vr.render_report_markdown(record, data_dir)

    # Missing managed file is likewise skipped.
    managed_path.unlink()
    assert marker not in vr.render_report_html(record, data_dir)


def test_screenshot_endpoint_verifies_registered_file_and_hash(make_app, tmp_path):
    client, app, cfg_path = make_app()
    db = Database(cfg_path.parent / "data" / "redteam.db")
    finding = seed_finding(db)
    fid = finding["id"]
    managed = cfg_path.parent / "data" / "finding-proofs"
    managed.mkdir(parents=True, exist_ok=True)
    png = make_png()
    good = managed / "good.png"
    good.write_bytes(png)
    sha = hashlib.sha256(png).hexdigest()
    secret = cfg_path.parent / "outside.png"
    secret.write_bytes(png)
    non_png = managed / "notpng.png"
    non_png.write_bytes(b"not a png file at all")

    def shot(shot_id: str, file_rel: str, digest: str) -> dict[str, Any]:
        return {"id": shot_id, "file": file_rel, "sha256": digest, "bytes": len(png),
                "width": 480, "height": 320, "source": "reused", "kind": "native_screenshot",
                "method": "t", "external": False, "requiresExternalOptIn": False,
                "label": "L", "caption": "C", "originalPath": "", "provenancePath": "",
                "provenance": {}, "createdAt": "2026-12-22T12:00:00.000Z"}

    db.save_finding_report(
        fid, target_id="lab", title="T",
        report={"title": "T", "cvssScore": 5.0, "severity": "medium"},
        screenshots=[
            shot("shot-good", "finding-proofs/good.png", sha),
            shot("shot-outside", "finding-proofs/../outside.png", sha),
            shot("shot-notpng", "finding-proofs/notpng.png", hashlib.sha256(b"not a png file at all").hexdigest()),
        ],
        screenshot_status="reused", llm={}, meta={},
    )
    res = client.get(f"/api/findings/{fid}/report/screenshots/shot-good")
    assert res.status_code == 200
    assert res.headers["content-type"] == "image/png"
    assert res.content == png
    assert client.get(f"/api/findings/{fid}/report/screenshots/shot-outside").status_code == 404
    assert client.get(f"/api/findings/{fid}/report/screenshots/shot-notpng").status_code == 404
    good.write_bytes(png + b"x")
    assert client.get(f"/api/findings/{fid}/report/screenshots/shot-good").status_code == 404


# --------------------------------------------------------------------------- ProofFrame reuse (VM tests)
@needs_proofframe
def test_proofframe_reuse_verification_ordering_cleanup_and_exports(make_app, fake_llm, tmp_path):
    source_dir = tmp_path / "source-assets"
    native, _ = make_asset(source_dir, "native.png", kind="native_screenshot", method="win_capture")
    annotated, _ = make_asset(source_dir, "annotated.png", kind="annotated_image", parents=[native], method="annotate")
    external, _ = make_asset(source_dir, "external.png", kind="imported_external_screenshot", method="lossless_byte_copy_external")
    rendered, _ = make_asset(source_dir, "rendered.png", kind="rendered_terminal_log", method="render_log")
    untracked = source_dir / "untracked.png"
    untracked.write_bytes(make_png(470, 310, (10, 20, 30)))
    tampered, tampered_sidecar = make_asset(source_dir, "tampered.png", kind="native_screenshot")
    tampered.write_bytes(tampered.read_bytes() + b"x")
    action_native, _ = make_asset(source_dir, "action-native.png", kind="native_screenshot", method="browser_cdp")

    client, app, cfg_path, db, finding = setup_case(
        make_app, tmp_path,
        title='<img src=x onerror=alert(1)> Reused proof',
        description="Description with <script>alert(1)</script>.",
        references=["javascript:alert(1)", "https://example.test/ref?a=1&b=2"],
        evidence={"screenshots": [str(native), str(annotated), str(external), str(rendered),
                                  str(untracked), str(tampered)]},
        config_overrides={
            "engine": prooframe_engine_config(),
            "reporting": {"chromiumPath": str(tmp_path / "missing-chromium")},
        },
    )
    fid = finding["id"]
    # Also link a run whose mcp.call action references another verified native screenshot.
    run_id = "run-20261222-000001-test"
    db.create_run(run_id, goal="screenshot evidence", target_ids=["lab"])
    db.add_action(
        run_id=run_id, target_id="lab", tool="mcp.call", category="mcp",
        label="proofframe capture_browser_tab",
        arguments={"server": "proofframe", "tool": "capture_browser_tab",
                   "arguments": {"output_path": str(action_native)}},
        result={"isError": False, "result": {"status": "OK", "path": str(action_native)}},
        output_text=f"Captured tab to {action_native}", ok=True,
    )
    db.upsert_finding(
        "lab", "test:finding-1", title='<img src=x onerror=alert(1)> Reused proof',
        severity="high", category="access-control",
        description="Description with <script>alert(1)</script>.",
        location=finding["location"],
        evidence=finding["evidence"],
        remediation="Require authentication for administrative endpoints.",
        references=["javascript:alert(1)", "https://example.test/ref?a=1&b=2"],
        run_id=run_id,
    )

    res = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": False})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["screenshotStatus"] == "reused"
    shots = body["screenshots"]
    kinds = [s["kind"] for s in shots]
    # Native kinds first, then derived, then external; rendered/untracked/tampered rejected.
    assert kinds == ["native_screenshot", "native_screenshot", "annotated_image", "imported_external_screenshot"]
    assert shots[-1]["kind"] == "imported_external_screenshot" and shots[-1]["external"] is True
    assert all(s["external"] is False for s in shots if s["kind"] != "imported_external_screenshot")
    assert {s["originalPath"] for s in shots} >= {str(native.resolve()), str(action_native.resolve()), str(annotated.resolve()), str(external.resolve())}
    assert str(rendered.resolve()) not in {s["originalPath"] for s in shots}
    assert str(tampered.resolve()) not in {s["originalPath"] for s in shots}
    meta = body["meta"]
    assert meta["candidateScreenshotCount"] == 7
    assert meta["rejectedScreenshotCount"] == 3  # rendered + untracked + tampered
    assert meta["reusedScreenshotCount"] == 4 and meta["capturedScreenshotCount"] == 0
    rejected_paths = {str(r["path"]) for r in meta["screenshot"]["rejectedCandidates"]}
    assert rejected_paths == {str(rendered.resolve()), str(untracked.resolve()), str(tampered.resolve())}
    assert vr.PLAIN_GET_LIMITATION in body["report"]["limitations"]
    assert vr.EXTERNAL_SCREENSHOT_LIMITATION in body["report"]["limitations"]
    assert meta["managedFiles"] == [s["file"] for s in shots]

    # Reused copies live under dataDir/finding-proofs with no copied sidecars.
    managed_dir = cfg_path.parent / "data" / "finding-proofs"
    assert managed_dir.is_dir()
    assert sorted(p.name for p in managed_dir.glob("*.png")) == sorted(s["filename"] for s in shots)
    assert list(managed_dir.glob("*.proofframe.json")) == []
    for s in shots:
        managed_file = managed_dir / s["filename"]
        assert managed_file.is_file()
        assert hashlib.sha256(managed_file.read_bytes()).hexdigest() == s["sha256"]
        assert s["file"] == f"finding-proofs/{s['filename']}"
        # Original source sidecars and artifacts remain untouched.
        assert Path(s["originalPath"]).is_file()
        assert Path(s["provenancePath"]).is_file()
    assert native.is_file() and external.is_file() and tampered_sidecar.is_file()

    # Exports embed verified screenshots as base64 data URIs and escape all text/captions.
    html = client.get(f"/api/findings/{fid}/report?format=html")
    assert html.status_code == 200
    text = html.text
    assert text.count("data:image/png;base64,") == 4
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text
    assert "<img src=x onerror=alert(1)>" not in text
    assert 'href="javascript:' not in text
    assert "External — origin unverified" in text
    assert "Reused imported external screenshot" in text
    assert "Reused ProofFrame native_screenshot" in text
    assert "Reused ProofFrame annotated_image" in text
    first_b64 = text.split("data:image/png;base64,", 1)[1].split('"', 1)[0]
    assert base64.b64decode(first_b64) == (managed_dir / shots[0]["filename"]).read_bytes()
    md = client.get(f"/api/findings/{fid}/report?format=md")
    assert md.status_code == 200
    assert "Screenshot 1" in md.text and "Screenshot 4" in md.text
    assert "/report/screenshots/shot-" in md.text

    # Screenshot endpoint serves registered bytes; tampering breaks both endpoint and exports.
    good_shot = next(s for s in shots if s["kind"] == "native_screenshot")
    ep = client.get(f"/api/findings/{fid}/report/screenshots/{good_shot['id']}")
    assert ep.status_code == 200 and ep.content == (managed_dir / good_shot["filename"]).read_bytes()
    (managed_dir / good_shot["filename"]).write_bytes(ep.content + b"tampered")
    assert client.get(f"/api/findings/{fid}/report/screenshots/{good_shot['id']}").status_code == 404
    tampered_html = client.get(f"/api/findings/{fid}/report?format=html").text
    assert tampered_html.count("data:image/png;base64,") == 3
    assert "skipped because their managed files were missing" in tampered_html

    # Failed regeneration (persistent truncation) leaves prior report and managed files unchanged.
    files_before = sorted(p.name for p in managed_dir.iterdir())
    prior = client.get(f"/api/findings/{fid}/report?format=json").json()
    fake_llm.fail("vuln_report", "truncated")
    failed = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": False})
    assert failed.status_code == 502
    assert sorted(p.name for p in managed_dir.iterdir()) == files_before
    after = client.get(f"/api/findings/{fid}/report?format=json").json()
    assert after["generatedAt"] == prior["generatedAt"]
    assert after["screenshots"] == prior["screenshots"]
    fake_llm.fail("vuln_report", None)

    # Capture explicitly unavailable (missing Chromium) keeps verified reused screenshots and explains why.
    res2 = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": True})
    assert res2.status_code == 200, res2.text
    body2 = res2.json()
    assert body2["screenshotStatus"] == "unavailable"
    assert len(body2["screenshots"]) == 4
    assert all(s["kind"] != "captured" for s in body2["screenshots"])
    assert body2["meta"]["reusedScreenshotCount"] == 4 and body2["meta"]["capturedScreenshotCount"] == 0
    assert "chromiumPath" in body2["meta"]["captureReason"]
    notes = body2["report"]["limitations"]
    assert any(n.startswith("Screenshot capture was unavailable:") and "4 verified reused screenshot(s) were kept." in n for n in notes)


@needs_chromium
def test_real_chromium_capture_pdf_and_plain_get_limitation(lab_server, make_app, tmp_path):
    candidates = [
        value for value in (
            os.environ.get("REDTEAM_CHROMIUM", ""), "/usr/bin/chromium", shutil.which("chromium") or ""
        ) if value and Path(value).is_file() and os.access(value, os.X_OK)
    ]
    assert candidates, "Chromium executable should be available on this test host"
    chromium = candidates[0]
    client, app, cfg_path, db, finding = setup_case(
        make_app, tmp_path,
        target_url=lab_server.url + "/",
        severity="medium",
        title="Lab admin panel",
        description="Lab root page exposes an admin form.",
        location=lab_server.url + "/ (endpoint=/login)",
        config_overrides={
            "engine": prooframe_engine_config(),
            "reporting": {"chromiumPath": chromium},
        },
    )
    fid = finding["id"]
    res = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": True})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["screenshotStatus"] == "captured"
    shots = body["screenshots"]
    assert len(shots) == 1
    shot = shots[0]
    assert shot["source"] == "captured" and shot["kind"] == "native_screenshot"
    assert shot["external"] is False and shot["requiresExternalOptIn"] is False
    assert shot["sourceUrl"] == lab_server.url + "/"
    assert shot["width"] >= 350 and shot["height"] >= 150
    assert shot["fullPage"] is True
    managed_dir = cfg_path.parent / "data" / "finding-proofs"
    managed_file = managed_dir / shot["filename"]
    assert managed_file.is_file()
    assert hashlib.sha256(managed_file.read_bytes()).hexdigest() == shot["sha256"] == shot["provenance"]["sha256"]
    sidecar = managed_file.with_name(managed_file.name + ".proofframe.json")
    assert sidecar.is_file()
    assert shot["provenancePath"] == str(sidecar)
    assert shot["provenance"]["tracked"] is True and shot["provenance"]["integrity_ok"] is True
    assert lab_server.requests, "headless Chromium should have requested the lab page"
    meta = body["meta"]
    assert meta["capturedScreenshotCount"] == 1 and meta["reusedScreenshotCount"] == 0
    assert meta["captureStatus"] == "captured" and meta["captureUrl"] == lab_server.url + "/"
    notes = body["report"]["limitations"]
    assert vr.PLAIN_GET_LIMITATION in notes
    assert not any(n.startswith("Screenshot capture was") for n in notes)
    ep = client.get(f"/api/findings/{fid}/report/screenshots/{shot['id']}")
    assert ep.status_code == 200 and ep.content == managed_file.read_bytes()
    html = client.get(f"/api/findings/{fid}/report?format=html")
    assert html.status_code == 200 and html.text.count("data:image/png;base64,") == 1
    assert "Captured ProofFrame native screenshot" in html.text
    pdf = client.get(f"/api/findings/{fid}/report?format=pdf")
    assert pdf.status_code == 200, pdf.text
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.headers["content-disposition"] == f'inline; filename="finding-report-{fid}.pdf"'
    assert pdf.content.startswith(b"%PDF-") and len(pdf.content) > 1000
    pdf_dl = client.get(f"/api/findings/{fid}/report?format=pdf&download=1")
    assert pdf_dl.status_code == 200
    assert pdf_dl.headers["content-disposition"] == f'attachment; filename="finding-report-{fid}.pdf"'
    assert pdf_dl.content.startswith(b"%PDF-")


def test_wrap_impact_line_handles_whitespace_and_long_indent():
    cases = [
        " " * 500,
        "\t" * 120,
        " " * 200 + "x" * 300,
        " " * 150 + "actual-json-value " + "y" * 220,
        "z" * 600,
    ]
    for line in cases:
        wrapped = vr._wrap_impact_line(line, 75)
        assert wrapped
        assert len(wrapped) < 100
        assert all(len(part) <= 75 for part in wrapped)
    assert vr._wrap_impact_line(" " * 500, 75) == [""]
    wrapped = vr._wrap_impact_line("  short", 75)
    assert wrapped == ["  short"]
    assert any("actual-json-value" in part for part in vr._wrap_impact_line(cases[3], 75))


# --------------------------------------------------------------------------- impact evidence (auto screenshots)
def test_select_impact_candidate_prefers_actual_recorded_data():
    short_finding = {"targetId": "lab", "title": "Test", "location": "/admin",
                     "evidence": {"observed": "HTTP 200 on /admin"}}
    assert vr._select_impact_candidate(short_finding, {"host": "app.example.test"}, [], {}) is None

    path_only = {"targetId": "lab", "title": "Test",
                 "evidence": {"screenshots": ["/tmp/a.png", "/tmp/b.png"]}}
    assert vr._select_impact_candidate(path_only, {"host": "app.example.test"}, [], {}) is None

    evidence_json = json.dumps({
        "customers": [
            {"id": 1001, "email": "alice@example.test", "phone": "+1-555-0100",
             "passwordAnswer": "blue"},
            {"id": 1002, "email": "bob@example.test", "phone": "+1-555-0101",
             "passwordAnswer": "red"},
        ]
    })
    finding = {
        "id": "RT-IMPACT", "targetId": "lab", "title": "Customers exposed",
        "location": "https://app.example.test/api/customers",
        "evidence": {"observed": evidence_json},
    }
    candidate = vr._select_impact_candidate(
        finding, {"host": "app.example.test"}, [], {},
    )
    assert candidate is not None
    assert "alice@example.test" in candidate["text"]
    assert "passwordAnswer" in candidate["text"]
    assert "finding evidence" in candidate["source_label"]
    lines = vr._build_impact_source_text(finding, "RT-IMPACT", candidate)[1]
    assert len(lines) <= 75 and any("alice@example.test" in line for line in lines)

    # When the finding evidence is only a short summary, the linked sandbox stdout
    # recording the actual disclosed response is selected instead.
    action_output = json.dumps({
        "users": [
            {"name": "Alice Example", "email": "alice@example.test", "role": "admin"},
            {"name": "Bob Example", "email": "bob@example.test", "role": "staff"},
        ]
    })
    finding_action = {
        "id": "RT-ACTION", "targetId": "lab", "title": "Unauthenticated /getUsers",
        "location": "https://app.example.test/getUsers",
        "evidence": {"observed": "HTTP 200 returned user records."},
    }
    actions = {"run-1": [{
        "runId": "run-1", "targetId": "lab", "tool": "sandbox.exec",
        "arguments": {"agentName": "api-hunter", "step": 3,
                      "command": "curl -sS https://app.example.test/getUsers"},
        "result": {"stdout": action_output, "exitCode": 0},
        "createdAt": "2026-12-23T01:02:03.000Z",
    }]}
    selected = vr._select_impact_candidate(
        finding_action, {"host": "app.example.test"}, ["run-1"], actions,
    )
    assert selected is not None
    assert "alice@example.test" in selected["text"]
    assert "sandbox stdout" in selected["source_label"]
    assert "api-hunter" in selected["source_label"]


@needs_proofframe
def test_impact_evidence_screenshot_shows_actual_recorded_data(make_app, tmp_path):
    actual_data = json.dumps({
        "customers": [
            {"id": 1001, "name": "Alice Example", "email": "alice@example.test",
             "phone": "+1-555-0100", "plan": "gold", "passwordAnswer": "blue"},
            {"id": 1002, "name": "Bob Example", "email": "bob@example.test",
             "phone": "+1-555-0101", "plan": "silver", "passwordAnswer": "red"},
        ]
    })
    client, app, cfg_path, db, finding = setup_case(
        make_app, tmp_path,
        title="Customer records disclosed without authentication",
        description="Recorded response exposed customer PII without authentication.",
        location="https://app.example.test/api/customers (endpoint=/api/customers)",
        evidence={"observed": actual_data},
        config_overrides={
            "engine": prooframe_engine_config(),
            # No Chromium needed: the impact evidence image comes from recorded data,
            # and plain-GET capture is skipped when the impact image is available.
            "reporting": {"chromiumPath": str(tmp_path / "missing-chromium")},
        },
    )
    fid = finding["id"]
    res = client.post(f"/api/findings/{fid}/report", json={"captureScreenshot": True})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["screenshotStatus"] == "impact_rendered"
    shots = body["screenshots"]
    assert len(shots) == 1
    shot = shots[0]
    assert shot["role"] == "impact_evidence" and shot["source"] == "impact_rendered"
    assert shot["kind"] == "rendered_terminal_log"
    assert shot["external"] is False
    assert shot["sensitiveData"] is True and shot["containsActualData"] is True
    assert "Impact evidence" in shot["label"] and "actual data disclosed" in shot["label"]
    assert "render_terminal_log" in shot["caption"] and "not a native browser" in shot["caption"]
    assert shot["width"] == 1720 and shot["height"] >= 480
    assert shot["provenance"]["kind"] == "rendered_terminal_log"
    assert shot["provenance"]["tracked"] is True and shot["provenance"]["integrity_ok"] is True
    managed_dir = cfg_path.parent / "data" / "finding-proofs"
    image_file = managed_dir / shot["filename"]
    source_file = cfg_path.parent / "data" / shot["sourceFile"]
    assert image_file.is_file() and image_file.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    assert image_file.with_name(image_file.name + ".proofframe.json").is_file()
    assert source_file.is_file()
    source_text = source_file.read_text(encoding="utf-8")
    assert "alice@example.test" in source_text
    assert "+1-555-0101" in source_text
    assert "passwordAnswer" in source_text
    assert "blue" in source_text

    meta = body["meta"]
    assert meta["impactEvidenceRendered"] is True and meta["impactEvidenceCount"] == 1
    assert meta["impactEvidenceSourceFile"] == shot["sourceFile"]
    assert meta["captureStatus"] == "skipped"
    assert "fresh plain-GET browser navigation was skipped" in meta["captureReason"]
    assert meta["screenshot"]["impactEvidenceRendered"] is True
    assert vr.IMPACT_EVIDENCE_LIMITATION in body["report"]["limitations"]

    ep = client.get(f"/api/findings/{fid}/report/screenshots/{shot['id']}")
    assert ep.status_code == 200 and ep.content == image_file.read_bytes()
    html = client.get(f"/api/findings/{fid}/report?format=html")
    assert html.status_code == 200
    assert html.text.count("data:image/png;base64,") == 1
    assert "Actual data disclosed — rendered evidence" in html.text
    assert "Impact evidence — actual data disclosed" in html.text
    assert "rendered from recorded response" in html.text.lower()
    md = client.get(f"/api/findings/{fid}/report?format=md")
    assert md.status_code == 200
    assert "**Role:** impact_evidence" in md.text
    assert "Sensitive actual data:** yes" in md.text


# --------------------------------------------------------------------------- DB cleanup + run links
def test_delete_target_and_orphan_purge_remove_finding_reports(tmp_path):
    db = Database(tmp_path / "data" / "redteam.db")
    finding = seed_finding(db)
    fid = finding["id"]
    db.save_finding_report(
        fid, target_id="lab", title="T", report={"title": "T"}, screenshots=[],
        screenshot_status="none", llm={}, meta={"screenshotStatus": "none"},
    )
    stats_before = db.stats()
    assert set(stats_before.keys()) == {"agents", "runs", "findings", "events", "nodes", "edges", "reports"}
    assert db.get_finding_report(fid) is not None

    purged = db.delete_target_data("lab")
    assert purged["findingReports"] == 1
    assert purged["findings"] == 1
    assert db.get_finding_report(fid) is None
    assert set(db.stats().keys()) == set(stats_before.keys())

    finding2 = seed_finding(db, title="Orphan finding")
    fid2 = finding2["id"]
    db.save_finding_report(
        fid2, target_id="lab", title="T2", report={"title": "T2"}, screenshots=[],
        screenshot_status="none", llm={}, meta={"screenshotStatus": "none"},
    )
    totals = db.purge_orphan_target_data(set())
    assert totals["targets"] == 1 and totals["findingReports"] == 1
    assert db.get_finding_report(fid2) is None


def test_list_finding_run_ids_unions_links_last_run_and_history(tmp_path):
    db = Database(tmp_path / "data" / "redteam.db")
    finding = seed_finding(db, run_id="run-linked")
    fid = finding["id"]
    db.create_run("run-history", goal="history", target_ids=["lab"])
    db.update_finding_status(fid, "confirmed", "triaged later", actor="operator", run_id="run-history")
    # Directly set last_run_id to a third run to exercise all three sources.
    with db.session() as c:
        c.execute("UPDATE findings SET last_run_id=? WHERE id=?", ("run-last", fid))
    ids = db.list_finding_run_ids(fid)
    assert ids[0] == "run-last"
    assert set(ids) == {"run-last", "run-linked", "run-history"}
    assert len(ids) == 3 and len(set(ids)) == 3
    assert db.list_finding_run_ids("RT-MISSING") == []
