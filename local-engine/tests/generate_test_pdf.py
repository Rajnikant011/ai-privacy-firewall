"""Synthetic PDF generator with realistic dummy secrets for safe offline testing."""

from __future__ import annotations

import argparse
import io
import sys
from pathlib import Path

import pymupdf as fitz  # PyMuPDF

# Ensure `app` package is importable when running as a standalone script
_ENGINE_ROOT = Path(__file__).resolve().parent.parent
if str(_ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(_ENGINE_ROOT))

from app.detectors.regex_rules import compute_verhoeff_digit, luhn_check, verhoeff_check


def _make_luhn_card(prefix15: str = "453201551234567") -> str:
    """Append a valid Luhn check digit to a 15-digit card prefix."""
    for d in range(10):
        candidate = f"{prefix15}{d}"
        if luhn_check(candidate):
            return f"{candidate[:4]}-{candidate[4:8]}-{candidate[8:12]}-{candidate[12:]}"
    raise RuntimeError("Failed to generate Luhn-valid synthetic card.")


def _make_verhoeff_aadhaar(prefix11: str = "34567890123") -> str:
    """Append a valid Verhoeff check digit to an 11-digit Aadhaar prefix."""
    check = compute_verhoeff_digit(prefix11)
    full = f"{prefix11}{check}"
    assert verhoeff_check(full)
    return f"{full[:4]} {full[4:8]} {full[8:]}"


def get_synthetic_secrets() -> dict[str, str]:
    """Return all deterministic synthetic secrets embedded in the test PDF."""
    return {
        "openai_key": "sk-proj-TestSynth998877665544332211AABBCCDDEEFF",
        "aws_key": "AKIAIOSFODNN7EXAMPLE",
        "github_token": "ghp_TestSynth1234567890abcdefghijklmnopqr",
        "credit_card": _make_luhn_card(),
        "aadhaar": _make_verhoeff_aadhaar(),
        "us_ssn": "123-45-6789",
        "indian_pan": "ABCPE1234F",
        "email": "jane.doe@acme-internal.example",
        "phone": "+1 (415) 555-0192",
        "internal_ip": "10.24.18.92",
        "entropy_secret": "a8F9kL2mP7qR4xZ1vB6nM3cT5wY8uJ0hQ",
        "db_url": "postgresql://app_user:S3cur3SynthPass99@db.internal:5432/prod_ledger",
        "jwt": (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlN5bnRoVXNlciJ9."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        ),
        "pem_header": "-----BEGIN RSA PRIVATE KEY-----",
        "pem_body_1": "MIIEowIBAAKCAQEAsyntheticKeyBodyLineOne1234567890abcdef",
        "pem_body_2": "syntheticKeyBodyLineTwo0987654321fedcbaZYXWVUTSRQPONML",
        "pem_footer": "-----END RSA PRIVATE KEY-----",
    }


def build_synthetic_pdf_bytes() -> bytes:
    """Create a 2-page synthetic PDF strictly in RAM containing dummy secrets and metadata."""
    secrets = get_synthetic_secrets()
    doc = fitz.open()

    # Populate both Info metadata and XMP XML metadata to verify complete scrubbing
    doc.set_metadata(
        {
            "title": "Confidential Q4 Incident Postmortem",
            "author": "Jane Doe (Internal Security)",
            "subject": "Secret Leak Test Fixture",
            "creator": "Synthetic Generator",
            "producer": "PyMuPDF Test Harness",
            "keywords": "internal, confidential, api-keys",
        }
    )
    doc.set_xml_metadata(
        '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/">'
        "<dc:creator><rdf:Seq><rdf:li>Jane Doe Secret Author</rdf:li></rdf:Seq></dc:creator>"
        "</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end=\"w\"?>"
    )

    page1 = doc.new_page(width=612, height=792)
    p1_lines = [
        "ACME CORP — INTERNAL ENGINEERING REPORT (SYNTHETIC TEST DATA)",
        "Status: Safe summary line that must remain readable after redaction.",
        f"OpenAI Integration Key: {secrets['openai_key']}",
        f"AWS Access Key ID: {secrets['aws_key']}",
        f"GitHub Token: {secrets['github_token']}",
        f"Corporate Card: {secrets['credit_card']}",
        f"Employee Aadhaar: {secrets['aadhaar']}",
        f"US SSN: {secrets['us_ssn']}",
        f"Indian PAN: {secrets['indian_pan']}",
        f"Contact Email: {secrets['email']}",
        f"On-Call Phone: {secrets['phone']}",
        f"Internal Bastion Host: {secrets['internal_ip']}",
        f"Webhook signing secret: {secrets['entropy_secret']}",
        "Conclusion: Quarterly uptime remained at 99.98% across all regions.",
    ]
    y = 64
    for line in p1_lines:
        page1.insert_text((50, y), line, fontsize=10.5, fontname="helv")
        y += 24

    page2 = doc.new_page(width=792, height=612)
    p2_lines = [
        "APPENDIX A — INFRASTRUCTURE CREDENTIALS (SYNTHETIC)",
        f"Primary DB URI: {secrets['db_url']}",
        f"Session JWT: {secrets['jwt']}",
        "Service Signing Key:",
        secrets["pem_header"],
        secrets["pem_body_1"],
        secrets["pem_body_2"],
        secrets["pem_footer"],
        "End of Appendix A.",
    ]
    y = 64
    for line in p2_lines:
        page2.insert_text((42, y), line, fontsize=9.0, fontname="helv")
        y += 24

    buf = io.BytesIO()
    doc.save(buf)
    doc.close()
    return buf.getvalue()


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a synthetic PDF with dummy secrets.")
    parser.add_argument("--out", type=Path, default=Path("synthetic_secrets_sample.pdf"), help="Output PDF path")
    args = parser.parse_args()
    pdf_bytes = build_synthetic_pdf_bytes()
    args.out.write_bytes(pdf_bytes)
    print(f"Wrote synthetic test PDF ({len(pdf_bytes)} bytes) to {args.out}")


if __name__ == "__main__":
    main()
