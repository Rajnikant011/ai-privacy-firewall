"""Detection pipeline: orchestrates detectors, deduplicates spans, and masks previews."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Sequence

from app.config import Settings
from app.detectors import BaseDetector, RawMatch, Tier
from app.detectors.entropy import EntropyDetector
from app.detectors.regex_rules import RegexDetector


@dataclass(frozen=True, slots=True)
class Finding:
    """Public-safe finding returned to the extension UI (never contains raw secret)."""

    finding_id: str
    page: int
    rule_id: str
    label: str
    tier: Tier
    confidence: float
    masked_preview: str
    context_snippet: str
    default_selected: bool
    source: str


@dataclass(frozen=True, slots=True)
class ResolvedFinding:
    """Internal finding binding public metadata with exact raw_value for RAM-only redaction."""

    public: Finding
    raw_value: str
    start: int
    end: int


def mask_secret(raw_value: str) -> str:
    """Create a safe masked preview without exposing sensitive characters."""
    cleaned = raw_value.strip()
    if "PRIVATE KEY-----" in cleaned:
        first_line = cleaned.splitlines()[0]
        return f"{first_line} [•••• REDACTED ••••]"

    length = len(cleaned)
    if length <= 6:
        return "•" * length
    if length <= 10:
        return f"{cleaned[:2]}{'•' * (length - 4)}{cleaned[-2:]}"
    visible_prefix = 4
    visible_suffix = 4
    mask_len = min(12, max(4, length - visible_prefix - visible_suffix))
    return f"{cleaned[:visible_prefix]}{'•' * mask_len}{cleaned[-visible_suffix:]}"


def _build_finding_id(match: RawMatch) -> str:
    payload = f"{match.page}:{match.start}:{match.end}:{match.rule_id}:{match.raw_value}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _deduplicate_page_matches(matches: list[RawMatch]) -> list[RawMatch]:
    """Keep highest-priority non-overlapping matches on a single page."""
    tier_rank = {"critical": 0, "contextual": 1}
    source_rank = {"regex": 0, "ner": 1, "ocr": 2, "entropy": 3}

    ordered = sorted(
        matches,
        key=lambda m: (
            tier_rank.get(m.tier, 9),
            source_rank.get(m.source, 9),
            -m.confidence,
            -(m.end - m.start),
            m.start,
        ),
    )

    accepted: list[RawMatch] = []
    for candidate in ordered:
        overlaps = any(
            candidate.start < existing.end and candidate.end > existing.start
            for existing in accepted
        )
        if not overlaps:
            accepted.append(candidate)

    accepted.sort(key=lambda m: m.start)
    return accepted


def _build_safe_contexts(page_text: str, accepted: list[RawMatch]) -> list[str]:
    """Mask all matched secrets on the page first so adjacent secrets never leak in snippets."""
    if not accepted:
        return []

    masked_segments: list[str] = []
    masked_ranges: list[tuple[int, int]] = []
    cursor = 0
    masked_text_len = 0

    for match in accepted:
        prefix = page_text[cursor : match.start]
        masked_segments.append(prefix)
        masked_text_len += len(prefix)

        preview = mask_secret(match.raw_value)
        m_start = masked_text_len
        masked_segments.append(preview)
        masked_text_len += len(preview)
        m_end = masked_text_len
        masked_ranges.append((m_start, m_end))
        cursor = match.end

    masked_segments.append(page_text[cursor:])
    safe_text = "".join(masked_segments)

    snippets: list[str] = []
    window = 36
    for m_start, m_end in masked_ranges:
        left = max(0, m_start - window)
        right = min(len(safe_text), m_end + window)
        snippet = " ".join(safe_text[left:right].split())
        if left > 0:
            snippet = f"…{snippet}"
        if right < len(safe_text):
            snippet = f"{snippet}…"
        snippets.append(snippet)
    return snippets


class DetectionPipeline:
    """Extensible pipeline running all configured detectors across document pages."""

    def __init__(self, detectors: Sequence[BaseDetector] | None = None, settings: Settings | None = None) -> None:
        if detectors is not None:
            self._detectors: list[BaseDetector] = list(detectors)
        else:
            cfg = settings or Settings()
            self._detectors = [
                RegexDetector(),
                EntropyDetector(
                    entropy_threshold=cfg.entropy_threshold,
                    min_token_length=cfg.min_entropy_token_length,
                    context_window=cfg.entropy_context_window,
                ),
            ]

    def scan_pages(self, pages_text: Sequence[tuple[int, str]]) -> list[ResolvedFinding]:
        """Scan 1-indexed `(page_num, text)` pairs and return deduplicated findings."""
        resolved: list[ResolvedFinding] = []

        for page_num, text in pages_text:
            raw_matches: list[RawMatch] = []
            for detector in self._detectors:
                raw_matches.extend(detector.detect(page_num, text))

            accepted = _deduplicate_page_matches(raw_matches)
            snippets = _build_safe_contexts(text, accepted)

            for match, snippet in zip(accepted, snippets):
                preview = mask_secret(match.raw_value)
                finding = Finding(
                    finding_id=_build_finding_id(match),
                    page=match.page,
                    rule_id=match.rule_id,
                    label=match.label,
                    tier=match.tier,
                    confidence=match.confidence,
                    masked_preview=preview,
                    context_snippet=snippet,
                    default_selected=(match.tier == "critical"),
                    source=match.source,
                )
                resolved.append(
                    ResolvedFinding(
                        public=finding,
                        raw_value=match.raw_value,
                        start=match.start,
                        end=match.end,
                    )
                )

        return resolved
