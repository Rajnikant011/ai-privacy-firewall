# Local-First AI Data Protection Firewall (v1 MVP)

A production-grade, 100% offline **AI Data Protection Firewall** that intercepts digital PDF uploads to web AI applications (**ChatGPT**, **Gemini**, **Claude**), inspects them strictly in RAM on `127.0.0.1:8765`, presents masked findings inside an isolated **Closed Shadow DOM** consent modal, permanently destroys approved secrets and metadata using **PyMuPDF**, and seamlessly re-injects the sanitized PDF for upload.

---

## Security & Architecture Guarantees

1. **Zero Cloud Leakage:** All PDF parsing, secret detection, and redaction execute 100% offline on `http://127.0.0.1:8765`. No external network calls exist anywhere in the codebase.
2. **RAM-Only Processing:** Uploaded and redacted PDFs never touch disk (`io.BytesIO` strictly in memory). `/scan-pdf` returns only masked previews (`sk-p••••90ab`) and deterministic finding IDs — raw secrets never cross into browser DOM or extension storage.
3. **True Irreversible PDF Redaction:** Uses PyMuPDF `page.add_redact_annot(rect, fill=(0, 0, 0))` + `page.apply_redactions()` and saves with `garbage=4, deflate=True, clean=True` so underlying text bytes are physically destroyed (not merely covered with black rectangles). Both standard `/Info` metadata and XMP XML metadata are wiped.
4. **Localhost Hardening:** Scan/redact endpoints enforce constant-time `X-Local-Token` verification (`hmac.compare_digest`), and CORS is restricted strictly to `chrome-extension://*` origins.
5. **Fail-Closed with Explicit Override:** If the local Python engine is offline, unreachable, or fails authentication, PDF uploads are paused with a clear modal offering **Retry Scan**, **Cancel Upload**, or explicit **Override & Upload Unscanned**.
6. **Closed Shadow DOM UI:** All injected modals and toasts render inside `attachShadow({ mode: 'closed' })` with no reference exposed on the DOM host, preventing host-page CSS bleed or script inspection.
7. **Vanilla MV3 (No Build Step):** Pure JavaScript, HTML, and CSS ready to load directly into `chrome://extensions`.

---

## Project Structure

```text
ai-privacy-firewall/
├── README.md
├── local-engine/
│   ├── requirements.txt
│   ├── .env.example
│   ├── app/
│   │   ├── main.py              # FastAPI app, strict CORS, X-Local-Token middleware
│   │   ├── config.py            # Loopback host/port, token, size & entropy settings
│   │   ├── detectors/
│   │   │   ├── regex_rules.py   # Structured secret detectors + Luhn & Verhoeff validators
│   │   │   ├── entropy.py       # Shannon entropy scanner near auth keywords
│   │   │   └── pipeline.py      # Extensible BaseDetector pipeline, deduplication, masking
│   │   └── processors/
│   │       └── pdf_redactor.py  # PyMuPDF RAM-only text extraction, redaction & metadata wipe
│   └── tests/
│       ├── generate_test_pdf.py # Generates synthetic PDF with dummy secrets
│       └── test_redaction.py    # Automated detection, byte-destruction & metadata tests
└── browser-extension/
    ├── manifest.json            # Manifest V3 config
    ├── background/
    │   └── service_worker.js    # Health check, X-Local-Token storage, binary-safe relay
    ├── content/
    │   ├── interceptor.js       # Capture-phase file/drop/paste interception + DataTransfer
    │   └── shadow_modal.js      # Isolated closed Shadow DOM modal, loading & fail-closed UI
    └── popup/
        ├── popup.html
        ├── popup.css
        └── popup.js
```

---

## Quick Start

### 1. Start the Local Python Engine (`127.0.0.1:8765`)

```bash
cd ai-privacy-firewall/local-engine
python -m venv .venv

# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

Create your local `.env` from `.env.example` and set a strong shared secret:

```bash
cp .env.example .env
# Edit LOCAL_AUTH_TOKEN in .env (must match the token saved in the Chrome extension popup)
```

Start the FastAPI engine:

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8765
```

### 2. Load the Chrome Extension (No Build Step)

1. Open `chrome://extensions` in Chrome / Chromium / Edge.
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select `ai-privacy-firewall/browser-extension`.
4. Click the **AI Privacy Firewall** toolbar icon:
   - Verify status shows **Engine Online & Authenticated**.
   - Paste your `LOCAL_AUTH_TOKEN` from `.env` and click **Save Token**.

### 3. Run Automated Verification Tests

```bash
cd ai-privacy-firewall/local-engine
pytest -v
```

To generate a safe synthetic PDF containing dummy secrets for end-to-end browser upload testing:

```bash
python tests/generate_test_pdf.py --out synthetic_test.pdf
```

---

## Detection Capabilities (v1)

- **Critical Tier (Selected by Default):**
  - PEM Private Keys (`RSA`, `EC`, `DSA`, `OPENSSH`, `PGP`)
  - Cloud & AI API Keys (`OpenAI`, `Anthropic`, `Google/Gemini`, `AWS Access & Secret Keys`, `GitHub PAT`, `Slack`, `Stripe Live`)
  - Auth & Connection Secrets (`JWT`, `Bearer Tokens`, `Database URIs with Credentials`, `Hardcoded Password/Secret Assignments`)
  - Financial & National IDs (`Credit Cards` with **Luhn** checksum, `Aadhaar` with **Verhoeff** checksum, `US SSN`, `Indian PAN`)
- **Contextual Tier (Reviewable):**
  - High-Shannon-entropy tokens near authentication keywords (`api_key`, `secret`, `token`, `webhook`, etc.)
  - Email addresses, phone numbers, internal RFC1918 IPv4 addresses

---

## Extending for v2

- **Local NER (e.g., spaCy / GLiNER ONNX):** Implement `BaseDetector.detect(page_num, text) -> list[RawMatch]` and append to `DetectionPipeline(detectors=[...])`.
- **OCR for Scanned PDFs / Images:** Add an in-memory OCR processor when `is_scanned_pdf` is `True` and feed extracted text/bounding boxes into `DetectionPipeline` + `redact_pdf_bytes`.
- **Text Paste Interception:** Extend `interceptor.js` `handlePasteEvent` to inspect `clipboardData.getData("text/plain")` against a lightweight `/scan-text` endpoint.
