"""Shannon entropy secret scanner gated by proximity to authentication keywords."""

from __future__ import annotations

import math
import re
from collections import Counter

from app.detectors import RawMatch

_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_+/=-])([A-Za-z0-9_+/=-]{20,256})(?![A-Za-z0-9_+/=-])")
_AUTH_KEYWORD_RE = re.compile(
    r"(?i)(?:^|[^A-Za-z0-9])(?:api[_-]?key|apikey|secret|token|auth(?:orization)?|bearer|credential|private|"
    r"password|passwd|pwd|access[_-]?key|client[_-]?secret|signing|webhook|session|pat|key)(?:$|[^A-Za-z0-9])"
)
_NON_SECRET_PREFIXES = ("http://", "https://", "www.", "mailto:")


def shannon_entropy(data: str) -> float:
    """Compute base-2 Shannon entropy (bits per character) of a string."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _has_char_diversity(token: str) -> bool:
    """Require at least two character classes to reduce false positives on prose."""
    has_upper = any("A" <= c <= "Z" for c in token)
    has_lower = any("a" <= c <= "z" for c in token)
    has_digit = any("0" <= c <= "9" for c in token)
    has_symbol = any(c in "_+/=-" for c in token)
    classes = sum((has_upper, has_lower, has_digit, has_symbol))
    # Require digits+letters or mixed-case+symbols so pure CamelCase identifiers don't trigger easily
    if classes < 2:
        return False
    if not has_digit and classes == 2 and (has_upper and has_lower):
        # Pure alpha CamelCase words need slightly higher diversity or symbol/digit presence
        return len(set(token)) >= 14
    return True


def _looks_like_non_secret(token: str, full_text: str, start: int) -> bool:
    lowered = token.lower()
    if lowered.startswith(_NON_SECRET_PREFIXES):
        return True
    if lowered.endswith((".pdf", ".json", ".yaml", ".yml", ".html", ".png", ".jpg")):
        return True
    # Skip URL path segments unless following a query param '='
    prefix_slice = full_text[max(0, start - 16) : start]
    if "://" in prefix_slice and "=" not in prefix_slice:
        return True
    return False


class EntropyDetector:
    """Detects high-randomness tokens located near authentication or secret keywords."""

    def __init__(
        self,
        entropy_threshold: float = 4.2,
        min_token_length: int = 20,
        context_window: int = 120,
    ) -> None:
        self._threshold = entropy_threshold
        self._min_length = min_token_length
        self._context_window = context_window

    def detect(self, page_num: int, text: str) -> list[RawMatch]:
        if not text:
            return []

        keyword_spans = [(m.start(), m.end()) for m in _AUTH_KEYWORD_RE.finditer(text)]
        if not keyword_spans:
            return []

        matches: list[RawMatch] = []
        for m in _TOKEN_RE.finditer(text):
            token = m.group(1)
            if len(token) < self._min_length:
                continue

            start, end = m.start(1), m.end(1)
            if _looks_like_non_secret(token, text, start):
                continue
            if not _has_char_diversity(token):
                continue

            # Check proximity to any auth keyword
            near_keyword = any(
                (kw_start - self._context_window) <= end and start <= (kw_end + self._context_window)
                for kw_start, kw_end in keyword_spans
            )
            if not near_keyword:
                continue

            entropy = shannon_entropy(token)
            if entropy < self._threshold:
                continue

            confidence = min(0.92, round(0.65 + (entropy - self._threshold) * 0.15, 2))
            matches.append(
                RawMatch(
                    rule_id="high_entropy_secret",
                    label="High-Entropy Token Near Auth Keyword",
                    tier="contextual",
                    confidence=confidence,
                    raw_value=token,
                    page=page_num,
                    start=start,
                    end=end,
                    source="entropy",
                )
            )
        return matches
