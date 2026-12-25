"""Modular secret and PII detection pipeline (v1: Regex + Checksums + Entropy)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

Tier = Literal["critical", "contextual"]


@dataclass(frozen=True, slots=True)
class RawMatch:
    """Internal match produced by a detector before deduplication and masking."""

    rule_id: str
    label: str
    tier: Tier
    confidence: float
    raw_value: str
    page: int
    start: int
    end: int
    source: str = "regex"


class BaseDetector(Protocol):
    """Protocol implemented by all v1 and future v2 detectors (e.g., Local NER, OCR)."""

    def detect(self, page_num: int, text: str) -> list[RawMatch]:
        """Return raw matches found in the given 1-indexed page text."""
        ...
