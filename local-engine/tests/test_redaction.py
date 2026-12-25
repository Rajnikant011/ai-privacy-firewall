"""Automated security & redaction verification tests for Local-First AI Privacy Firewall."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pymupdf as fitz  # PyMuPDF
from fastapi.testclient import TestClient

_ENGINE_ROOT = Path(__file__).resolve().parent.parent
if str(_ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(_ENGINE_ROOT))

from app.config import Settings
from app.detectors.entropy import EntropyDetector, shannon_entropy
from app.detectors.regex_rules import luhn_check, verhoeff_check
from app.main import create_app
from tests.generate_test_pdf import build_synthetic_pdf_bytes, get_synthetic_secrets

_TEST_TOKEN = "unit-test-local-secret-token-98765"


def _make_client(max_mb: int = 25) -> TestClient:
    settings = Settings(
        FIREWALL_HOST="127.0.0.1",
        FIREWALL_PORT=8765,
        LOCAL_AUTH_TOKEN=_TEST_TOKEN,
        MAX_PDF_SIZE_MB=max_mb,
    )
    return TestClient(create_app(settings))


def test_luhn_and_verhoeff_validators() -> None:
    secrets = get_synthetic_secrets()
    assert luhn_check(secrets["credit_card"])
    assert not luhn_check("4532-0155-1234-5670")  # altered check digit
    assert not luhn_check("4444444444444444")  # repeated digits

    assert verhoeff_check(secrets["aadhaar"])
    digits = secrets["aadhaar"].replace(" ", "")
    bad_last = str((int(digits[-1]) + 1) % 10)
    assert not verhoeff_check(digits[:-1] + bad_last)
    assert not verhoeff_check("145678901234")  # invalid leading digit 1


def test_entropy_scanner_proximity_and_threshold() -> None:
    detector = EntropyDetector(entropy_threshold=4.2, min_token_length=20, context_window=120)
    secret_tok = "x9K2mP7qR4zV8bN1cT5wY3uJ6hL0aD"
    assert shannon_entropy(secret_tok) >= 4.2

    # Near auth keyword -> detected
    near_text = f"Internal webhook_secret = {secret_tok} for staging"
    hits = detector.detect(1, near_text)
    assert len(hits) == 1
    assert hits[0].raw_value == secret_tok
    assert hits[0].tier == "contextual"

    # Far from any auth keyword -> ignored
    far_text = f"Random identifier {secret_tok} in unrelated telemetry log."
    assert detector.detect(1, far_text) == []


def test_localhost_auth_and_cors_hardening() -> None:
    client = _make_client()
    pdf_bytes = build_synthetic_pdf_bytes()

    # /health reports auth_valid accurately without leaking token
    r_no_auth = client.get("/health")
    assert r_no_auth.status_code == 200
    assert r_no_auth.json()["auth_valid"] is False

    r_auth = client.get("/health", headers={"X-Local-Token": _TEST_TOKEN})
    assert r_auth.status_code == 200
    assert r_auth.json()["auth_valid"] is True

    # Missing or wrong token on /scan-pdf and /redact-pdf must fail with 401
    r_scan_unauth = client.post(
        "/scan-pdf",
        files={"file": ("test.pdf", pdf_bytes, "application/pdf")},
    )
    assert r_scan_unauth.status_code == 401

    r_scan_bad = client.post(
        "/scan-pdf",
        headers={"X-Local-Token": "wrong-token"},
        files={"file": ("test.pdf", pdf_bytes, "application/pdf")},
    )
    assert r_scan_bad.status_code == 401

    r_redact_unauth = client.post(
        "/redact-pdf",
        files={"file": ("test.pdf", pdf_bytes, "application/pdf")},
        data={"finding_ids": "[]"},
    )
    assert r_redact_unauth.status_code == 401

    # CORS allows chrome-extension:// origin and blocks arbitrary web origins
    ext_origin = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    cors_ok = client.options(
        "/scan-pdf",
        headers={
            "Origin": ext_origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "X-Local-Token",
        },
    )
    assert cors_ok.headers.get("access-control-allow-origin") == ext_origin

    cors_bad = client.options(
        "/scan-pdf",
        headers={
            "Origin": "https://evil.example.com",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in cors_bad.headers


def test_rejects_invalid_and_oversized_pdfs() -> None:
    client = _make_client(max_mb=1)
    headers = {"X-Local-Token": _TEST_TOKEN}

    bad_pdf = client.post(
        "/scan-pdf",
        headers=headers,
        files={"file": ("not_a_pdf.pdf", b"plain text not pdf", "application/pdf")},
    )
    assert bad_pdf.status_code == 422

    oversized = b"%PDF-1.4\n" + (b"0" * (1024 * 1024 + 50))
    too_big = client.post(
        "/scan-pdf",
        headers=headers,
        files={"file": ("huge.pdf", oversized, "application/pdf")},
    )
    assert too_big.status_code == 413


def test_end_to_end_scan_true_redaction_and_metadata_wipe() -> None:
    client = _make_client()
    headers = {"X-Local-Token": _TEST_TOKEN}
    pdf_bytes = build_synthetic_pdf_bytes()
    secrets = get_synthetic_secrets()

    # 1. Scan PDF in RAM
    scan_resp = client.post(
        "/scan-pdf",
        headers=headers,
        files={"file": ("incident_report.pdf", pdf_bytes, "application/pdf")},
    )
    assert scan_resp.status_code == 200
    scan_data = scan_resp.json()
    assert scan_data["page_count"] == 2
    assert scan_data["is_scanned_pdf"] is False

    findings = scan_data["findings"]
    rule_ids = {f["rule_id"] for f in findings}
    expected_rules = {
        "openai_api_key",
        "aws_access_key",
        "github_token",
        "credit_card",
        "aadhaar_number",
        "us_ssn",
        "indian_pan",
        "email_address",
        "phone_number",
        "internal_ipv4",
        "high_entropy_secret",
        "database_url",
        "jwt_token",
        "private_key",
    }
    assert expected_rules.issubset(rule_ids), f"Missing rules: {expected_rules - rule_ids}"

    # Verify raw secrets never appear anywhere in the scan API response
    serialized_scan = json.dumps(scan_data)
    for key_name, raw_secret in secrets.items():
        if key_name in {"pem_header", "pem_footer"}:
            continue
        assert raw_secret not in serialized_scan, f"Raw secret '{key_name}' leaked in /scan-pdf response!"

    # 2. Redact all findings permanently via /redact-pdf
    all_ids = [f["finding_id"] for f in findings]
    redact_resp = client.post(
        "/redact-pdf",
        headers=headers,
        files={"file": ("incident_report.pdf", pdf_bytes, "application/pdf")},
        data={"finding_ids": json.dumps(all_ids)},
    )
    assert redact_resp.status_code == 200
    assert redact_resp.headers.get("X-Metadata-Wiped") == "true"
    assert int(redact_resp.headers.get("X-Redacted-Count", "0")) >= len(expected_rules)

    redacted_bytes = redact_resp.content
    assert redacted_bytes.startswith(b"%PDF-")

    # 3. Inspect redacted PDF in RAM: verify text bytes & raw streams are physically destroyed
    doc = fitz.open(stream=io.BytesIO(redacted_bytes), filetype="pdf")
    try:
        full_extracted_text = "\n".join(doc.load_page(i).get_text("text") for i in range(doc.page_count))

        for key_name, raw_secret in secrets.items():
            assert raw_secret not in full_extracted_text, (
                f"Secret '{key_name}' still extractable after redaction!"
            )

        # Verify raw decompressed PDF object streams also contain zero secret bytes
        stream_dumps: list[bytes] = []
        for xref in range(1, doc.xref_length()):
            try:
                s = doc.xref_stream(xref)
                if s:
                    stream_dumps.append(s)
            except Exception:
                pass
        combined_streams = b"\n".join(stream_dumps)
        for key_name, raw_secret in secrets.items():
            assert raw_secret.encode("utf-8") not in combined_streams, (
                f"Secret '{key_name}' survived in PDF content stream bytes!"
            )

        # Verify safe benign text survived intact
        assert "Safe summary line that must remain readable after redaction." in full_extracted_text
        assert "Quarterly uptime remained at 99.98% across all regions." in full_extracted_text

        # Verify Info metadata and XMP XML metadata are completely wiped
        meta = doc.metadata or {}
        for field in ("title", "author", "subject", "keywords", "creator"):
            assert not meta.get(field), f"Metadata field '{field}' was not wiped: {meta.get(field)!r}"
        assert "Jane Doe" not in (doc.get_xml_metadata() or "")
    finally:
        doc.close()


def test_selective_redaction_keeps_unapproved_contextual_items() -> None:
    client = _make_client()
    headers = {"X-Local-Token": _TEST_TOKEN}
    pdf_bytes = build_synthetic_pdf_bytes()
    secrets = get_synthetic_secrets()

    scan_data = client.post(
        "/scan-pdf",
        headers=headers,
        files={"file": ("selective.pdf", pdf_bytes, "application/pdf")},
    ).json()

    critical_only_ids = [f["finding_id"] for f in scan_data["findings"] if f["tier"] == "critical"]
    redact_resp = client.post(
        "/redact-pdf",
        headers=headers,
        files={"file": ("selective.pdf", pdf_bytes, "application/pdf")},
        data={"finding_ids": json.dumps(critical_only_ids)},
    )
    assert redact_resp.status_code == 200

    doc = fitz.open(stream=io.BytesIO(redact_resp.content), filetype="pdf")
    try:
        text = "\n".join(doc.load_page(i).get_text("text") for i in range(doc.page_count))
        assert secrets["openai_key"] not in text
        assert secrets["credit_card"] not in text
        assert secrets["email"] in text  # Unapproved contextual item remains readable
    finally:
        doc.close()
