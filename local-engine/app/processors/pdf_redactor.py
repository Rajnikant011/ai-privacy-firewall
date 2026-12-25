"""RAM-only PyMuPDF text extractor, permanent redactor, and metadata scrubber."""

from __future__ import annotations

import io
from dataclasses import dataclass
from typing import Iterable

import pymupdf as fitz  # PyMuPDF

from app.detectors.pipeline import ResolvedFinding


class PDFProcessingError(Exception):
    """Raised when a PDF is malformed, encrypted, oversized in pages, or unreadable."""


@dataclass(frozen=True, slots=True)
class ExtractedDocument:
    """In-memory text extraction result across all PDF pages."""

    page_count: int
    pages_text: list[tuple[int, str]]
    is_scanned_pdf: bool


@dataclass(frozen=True, slots=True)
class RedactionResult:
    """Result of an in-memory PDF redaction pass."""

    pdf_bytes: bytes
    redacted_findings_count: int
    redacted_rects_count: int
    pages_modified: int
    metadata_wiped: bool


def _open_pdf_from_bytes(pdf_bytes: bytes, max_pages: int) -> fitz.Document:
    """Open a PDF strictly from RAM via io.BytesIO and validate constraints."""
    if not pdf_bytes or not pdf_bytes.lstrip().startswith(b"%PDF-"):
        raise PDFProcessingError("Invalid PDF payload: missing %PDF- header.")

    stream = io.BytesIO(pdf_bytes)
    try:
        doc = fitz.open(stream=stream, filetype="pdf")
    except Exception as exc:  # noqa: BLE001
        raise PDFProcessingError(f"Unable to parse PDF document: {exc}") from exc

    if doc.needs_pass:
        doc.close()
        raise PDFProcessingError("Encrypted or password-protected PDFs cannot be scanned.")

    if doc.page_count == 0:
        doc.close()
        raise PDFProcessingError("PDF document contains zero pages.")

    if doc.page_count > max_pages:
        count = doc.page_count
        doc.close()
        raise PDFProcessingError(
            f"PDF has {count} pages, exceeding the configured limit of {max_pages} pages."
        )

    return doc


def extract_pdf_text(pdf_bytes: bytes, max_pages: int = 200) -> ExtractedDocument:
    """Extract selectable text per page strictly in RAM."""
    doc = _open_pdf_from_bytes(pdf_bytes, max_pages=max_pages)
    try:
        pages_text: list[tuple[int, str]] = []
        total_chars = 0
        total_images = 0

        for idx in range(doc.page_count):
            page = doc.load_page(idx)
            text = page.get_text("text") or ""
            total_chars += len(text.strip())
            if total_chars < 30:
                total_images += len(page.get_images(full=False))
            pages_text.append((idx + 1, text))

        is_scanned = total_chars < 20 and total_images > 0
        return ExtractedDocument(
            page_count=doc.page_count,
            pages_text=pages_text,
            is_scanned_pdf=is_scanned,
        )
    finally:
        doc.close()


def _tighten_rect_vertically(rect: fitz.Rect) -> fitz.Rect:
    """Inset top/bottom slightly so adjacent text lines are not clipped during redaction."""
    if rect.height > 4.0:
        delta = min(0.6, rect.height * 0.06)
        return fitz.Rect(rect.x0, rect.y0 + delta, rect.x1, rect.y1 - delta)
    return rect


def _find_rects_in_words(words: list[tuple], target_line: str) -> list[fitz.Rect]:
    """Fallback matcher using page word boxes when search_for misses hyphenated/split tokens."""
    normalized_target = "".join(target_line.split())
    if not normalized_target:
        return []

    rects: list[fitz.Rect] = []
    n = len(words)
    for start_idx in range(n):
        acc = ""
        combined_rect: fitz.Rect | None = None
        for end_idx in range(start_idx, min(n, start_idx + 32)):
            w_rect = fitz.Rect(words[end_idx][:4])
            acc += words[end_idx][4]
            combined_rect = w_rect if combined_rect is None else (combined_rect | w_rect)
            if acc == normalized_target or normalized_target in acc:
                if combined_rect is not None:
                    rects.append(_tighten_rect_vertically(combined_rect))
                break
            if not normalized_target.startswith(acc):
                break
    return rects


def _find_rects_for_value(page: fitz.Page, raw_value: str) -> list[fitz.Rect]:
    """Locate bounding boxes for a matched secret, handling multi-line and split tokens."""
    if not raw_value:
        return []

    rects: list[fitz.Rect] = []
    words_cache: list[tuple] | None = None

    lines = [raw_value] if "\n" not in raw_value else [ln.strip() for ln in raw_value.splitlines() if ln.strip()]
    for line in lines:
        hits = page.search_for(line, quads=False)
        if hits:
            rects.extend(_tighten_rect_vertically(r) for r in hits)
            continue

        if words_cache is None:
            words_cache = page.get_text("words")
        rects.extend(_find_rects_in_words(words_cache, line))

    return rects


def _wipe_all_metadata(doc: fitz.Document) -> None:
    """Scrub standard PDF Info dictionary and XMP XML metadata."""
    doc.set_metadata({})
    try:
        doc.del_xml_metadata()
    except Exception:  # noqa: BLE001
        pass


def redact_pdf_bytes(
    pdf_bytes: bytes,
    approved_findings: Iterable[ResolvedFinding],
    max_pages: int = 200,
) -> RedactionResult:
    """Permanently destroy approved secrets and metadata in RAM using PyMuPDF."""
    doc = _open_pdf_from_bytes(pdf_bytes, max_pages=max_pages)
    try:
        findings_by_page: dict[int, list[ResolvedFinding]] = {}
        for item in approved_findings:
            findings_by_page.setdefault(item.public.page, []).append(item)

        redacted_findings_count = 0
        redacted_rects_count = 0
        pages_modified = 0

        for page_num, page_findings in findings_by_page.items():
            if not (1 <= page_num <= doc.page_count):
                continue
            page = doc.load_page(page_num - 1)
            page_had_rects = False

            # Deduplicate identical raw values on the same page before searching
            seen_values: set[str] = set()
            for item in page_findings:
                val = item.raw_value
                if val in seen_values:
                    redacted_findings_count += 1
                    continue
                seen_values.add(val)

                rects = _find_rects_for_value(page, val)
                if rects:
                    redacted_findings_count += 1
                    page_had_rects = True
                    for rect in rects:
                        page.add_redact_annot(rect, fill=(0, 0, 0))
                        redacted_rects_count += 1

            if page_had_rects:
                page.apply_redactions()
                pages_modified += 1

        _wipe_all_metadata(doc)

        out_stream = io.BytesIO()
        doc.save(out_stream, garbage=4, deflate=True, clean=True)
        return RedactionResult(
            pdf_bytes=out_stream.getvalue(),
            redacted_findings_count=redacted_findings_count,
            redacted_rects_count=redacted_rects_count,
            pages_modified=pages_modified,
            metadata_wiped=True,
        )
    finally:
        doc.close()
