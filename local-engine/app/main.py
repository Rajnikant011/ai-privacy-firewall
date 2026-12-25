"""FastAPI localhost engine: strict CORS, X-Local-Token hardening, /health, /scan-pdf, /redact-pdf."""

from __future__ import annotations

import hmac
import json
import logging
from dataclasses import asdict
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response

from app.config import Settings, get_settings
from app.detectors.pipeline import DetectionPipeline
from app.processors.pdf_redactor import (
    PDFProcessingError,
    extract_pdf_text,
    redact_pdf_bytes,
)

logger = logging.getLogger("ai_privacy_firewall.api")

_PROTECTED_PATHS = {"/scan-pdf", "/redact-pdf"}
_CHUNK_SIZE = 1024 * 1024  # 1 MiB


async def _read_upload_bounded(upload: UploadFile, max_bytes: int) -> bytes:
    """Read uploaded file strictly into RAM while enforcing maximum size."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(_CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"PDF exceeds maximum allowed size of {max_bytes // (1024 * 1024)} MB.")
        chunks.append(chunk)
    return b"".join(chunks)


def _sanitize_filename(filename: str | None) -> str:
    """Strip directory traversal components from reported filenames."""
    if not filename:
        return "document.pdf"
    return Path(filename).name or "document.pdf"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Application factory for production uvicorn and isolated pytest runs."""
    cfg = settings or get_settings()
    pipeline = DetectionPipeline(settings=cfg)

    if cfg.is_default_dev_token:
        logger.warning(
            "Using default development LOCAL_AUTH_TOKEN. Set a unique LOCAL_AUTH_TOKEN in .env for production use."
        )

    app = FastAPI(
        title="Local-First AI Data Protection Firewall",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
    )

    # Restrict CORS strictly to browser extension origins
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=r"^chrome-extension://[a-z0-9_-]+$",
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["X-Local-Token", "Content-Type"],
        expose_headers=["X-Redacted-Count", "X-Redacted-Rects", "X-Pages-Modified", "X-Metadata-Wiped"],
    )

    @app.middleware("http")
    async def verify_local_token_middleware(request: Request, call_next: Any) -> Response:
        if request.method != "OPTIONS" and request.url.path in _PROTECTED_PATHS:
            provided = request.headers.get("X-Local-Token", "")
            if not provided or not hmac.compare_digest(provided, cfg.local_auth_token):
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Invalid or missing X-Local-Token header."},
                )
        return await call_next(request)

    @app.get("/health")
    async def health(request: Request) -> dict[str, Any]:
        provided = request.headers.get("X-Local-Token", "")
        auth_valid = bool(provided) and hmac.compare_digest(provided, cfg.local_auth_token)
        return {
            "status": "ok",
            "service": "ai-privacy-firewall",
            "version": "1.0.0",
            "auth_valid": auth_valid,
            "ram_only": True,
        }

    @app.post("/scan-pdf")
    async def scan_pdf(file: UploadFile = File(...)) -> JSONResponse:
        safe_name = _sanitize_filename(file.filename)
        try:
            pdf_bytes = await _read_upload_bounded(file, cfg.max_pdf_size_bytes)
        except ValueError as exc:
            return JSONResponse(status_code=413, content={"detail": str(exc)})
        finally:
            await file.close()

        try:
            extracted = extract_pdf_text(pdf_bytes, max_pages=cfg.max_pdf_pages)
        except PDFProcessingError as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})

        resolved = pipeline.scan_pages(extracted.pages_text)
        public_findings = [asdict(item.public) for item in resolved]
        critical_count = sum(1 for item in resolved if item.public.tier == "critical")
        contextual_count = sum(1 for item in resolved if item.public.tier == "contextual")

        logger.info(
            "Scanned '%s' (%d pages) in RAM: %d critical, %d contextual findings.",
            safe_name,
            extracted.page_count,
            critical_count,
            contextual_count,
        )

        return JSONResponse(
            status_code=200,
            content={
                "filename": safe_name,
                "page_count": extracted.page_count,
                "is_scanned_pdf": extracted.is_scanned_pdf,
                "findings": public_findings,
                "summary": {
                    "total": len(public_findings),
                    "critical": critical_count,
                    "contextual": contextual_count,
                },
            },
        )

    @app.post("/redact-pdf")
    async def redact_pdf(
        file: UploadFile = File(...),
        finding_ids: str = Form(...),
    ) -> Response:
        safe_name = _sanitize_filename(file.filename)
        try:
            parsed_ids = json.loads(finding_ids)
        except json.JSONDecodeError:
            await file.close()
            return JSONResponse(status_code=400, content={"detail": "finding_ids must be a valid JSON array."})

        if not isinstance(parsed_ids, list) or not all(isinstance(x, str) for x in parsed_ids):
            await file.close()
            return JSONResponse(
                status_code=400,
                content={"detail": "finding_ids must be a JSON array of string IDs."},
            )

        approved_id_set = set(parsed_ids)

        try:
            pdf_bytes = await _read_upload_bounded(file, cfg.max_pdf_size_bytes)
        except ValueError as exc:
            return JSONResponse(status_code=413, content={"detail": str(exc)})
        finally:
            await file.close()

        try:
            extracted = extract_pdf_text(pdf_bytes, max_pages=cfg.max_pdf_pages)
            resolved = pipeline.scan_pages(extracted.pages_text)
            approved = [item for item in resolved if item.public.finding_id in approved_id_set]
            redaction = redact_pdf_bytes(pdf_bytes, approved, max_pages=cfg.max_pdf_pages)
        except PDFProcessingError as exc:
            return JSONResponse(status_code=422, content={"detail": str(exc)})

        logger.info(
            "Redacted '%s' in RAM: %d findings (%d rects across %d pages), metadata wiped.",
            safe_name,
            redaction.redacted_findings_count,
            redaction.redacted_rects_count,
            redaction.pages_modified,
        )

        return Response(
            content=redaction.pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_name}"',
                "X-Redacted-Count": str(redaction.redacted_findings_count),
                "X-Redacted-Rects": str(redaction.redacted_rects_count),
                "X-Pages-Modified": str(redaction.pages_modified),
                "X-Metadata-Wiped": "true" if redaction.metadata_wiped else "false",
                "Cache-Control": "no-store",
            },
        )

    return app


app = create_app()


if __name__ == "__main__":
    settings = get_settings()
    uvicorn.run(
        "app.main:app",
        host=settings.firewall_host,
        port=settings.firewall_port,
        reload=False,
        log_level=settings.log_level.lower(),
    )
