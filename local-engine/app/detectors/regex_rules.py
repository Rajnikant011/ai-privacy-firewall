"""Structured secret & PII regex rules with Luhn and Verhoeff checksum validators."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from app.detectors import RawMatch, Tier

# Verhoeff dihedral group D5 tables
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_VERHOEFF_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def luhn_check(candidate: str) -> bool:
    """Validate a payment card number using the Luhn mod-10 checksum."""
    digits = re.sub(r"[\s-]", "", candidate)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def verhoeff_check(candidate: str) -> bool:
    """Validate a 12-digit Indian Aadhaar number using the Verhoeff checksum."""
    digits = re.sub(r"[\s-]", "", candidate)
    if not digits.isdigit() or len(digits) != 12:
        return False
    # UIDAI specification: Aadhaar numbers never start with 0 or 1
    if digits[0] in {"0", "1"}:
        return False
    if len(set(digits)) == 1:
        return False

    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def compute_verhoeff_digit(partial_digits: str) -> str:
    """Compute the trailing Verhoeff check digit for a partial numeric string."""
    c = 0
    for idx, ch in enumerate(reversed(partial_digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def _valid_ipv4_octets(candidate: str) -> bool:
    parts = candidate.split(".")
    if len(parts) != 4:
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def _not_placeholder_secret(candidate: str) -> bool:
    lowered = candidate.strip().lower()
    placeholders = {"changeme", "change-me", "your_password", "placeholder", "example", "redacted"}
    if lowered in placeholders:
        return False
    if set(lowered) <= {"*", "x", "•", "."}:
        return False
    if lowered.startswith("<") and lowered.endswith(">"):
        return False
    return True


@dataclass(frozen=True, slots=True)
class RegexRule:
    """Declarative pattern rule with optional post-match validator."""

    rule_id: str
    label: str
    tier: Tier
    confidence: float
    pattern: re.Pattern[str]
    capture_group: int = 0
    validator: Callable[[str], bool] | None = None


_RULES: tuple[RegexRule, ...] = (
    RegexRule(
        rule_id="private_key",
        label="Private Key (PEM)",
        tier="critical",
        confidence=1.0,
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
        ),
    ),
    RegexRule(
        rule_id="aws_access_key",
        label="AWS Access Key ID",
        tier="critical",
        confidence=0.98,
        pattern=re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA|ANPA|ANVA|APKA)[0-9A-Z]{16}\b"),
    ),
    RegexRule(
        rule_id="aws_secret_key",
        label="AWS Secret Access Key",
        tier="critical",
        confidence=0.96,
        pattern=re.compile(
            r"(?i)(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?"
        ),
        capture_group=1,
    ),
    RegexRule(
        rule_id="anthropic_api_key",
        label="Anthropic API Key",
        tier="critical",
        confidence=0.99,
        pattern=re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    RegexRule(
        rule_id="openai_api_key",
        label="OpenAI API Key",
        tier="critical",
        confidence=0.98,
        pattern=re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    RegexRule(
        rule_id="google_api_key",
        label="Google / Gemini API Key",
        tier="critical",
        confidence=0.98,
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    RegexRule(
        rule_id="github_token",
        label="GitHub Personal Access Token",
        tier="critical",
        confidence=0.99,
        pattern=re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    RegexRule(
        rule_id="slack_token",
        label="Slack API Token",
        tier="critical",
        confidence=0.97,
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{18,}\b"),
    ),
    RegexRule(
        rule_id="stripe_live_key",
        label="Stripe Live Secret Key",
        tier="critical",
        confidence=0.99,
        pattern=re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b"),
    ),
    RegexRule(
        rule_id="jwt_token",
        label="JSON Web Token (JWT)",
        tier="critical",
        confidence=0.95,
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    RegexRule(
        rule_id="bearer_token",
        label="Bearer Authorization Token",
        tier="critical",
        confidence=0.93,
        pattern=re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{20,})"),
        capture_group=1,
    ),
    RegexRule(
        rule_id="database_url",
        label="Database Connection URI with Credentials",
        tier="critical",
        confidence=0.97,
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:@/]+:[^\s@]+@[^\s/]+(?:/[^\s]*)?"
        ),
    ),
    RegexRule(
        rule_id="credit_card",
        label="Payment Card Number (Luhn Verified)",
        tier="critical",
        confidence=0.96,
        pattern=re.compile(r"(?<!\d)[2-68]\d(?:[ -]?\d){12,17}(?!\d)"),
        validator=luhn_check,
    ),
    RegexRule(
        rule_id="us_ssn",
        label="US Social Security Number",
        tier="critical",
        confidence=0.94,
        pattern=re.compile(r"(?<!\d)(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)"),
    ),
    RegexRule(
        rule_id="aadhaar_number",
        label="Aadhaar Number (Verhoeff Verified)",
        tier="critical",
        confidence=0.96,
        pattern=re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)"),
        validator=verhoeff_check,
    ),
    RegexRule(
        rule_id="indian_pan",
        label="Indian PAN Identifier",
        tier="critical",
        confidence=0.92,
        pattern=re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b"),
    ),
    RegexRule(
        rule_id="secret_assignment",
        label="Hardcoded Password / Secret Assignment",
        tier="critical",
        confidence=0.91,
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|client_secret|api_secret|secret_key|private_token|access_token)\s*[:=]\s*[\"']?([^\s\"'`,;]{8,})[\"']?"
        ),
        capture_group=1,
        validator=_not_placeholder_secret,
    ),
    RegexRule(
        rule_id="email_address",
        label="Email Address",
        tier="contextual",
        confidence=0.85,
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    RegexRule(
        rule_id="phone_number",
        label="Phone Number",
        tier="contextual",
        confidence=0.80,
        pattern=re.compile(
            r"(?<!\d)(?:\+\d{1,3}[\s.-])?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)"
            r"|(?<!\d)\+(?:91|1|44|61|49|33|81)[\s.-]?\d{4,5}[\s.-]?\d{5,6}(?!\d)"
        ),
    ),
    RegexRule(
        rule_id="internal_ipv4",
        label="Internal / Private IPv4 Address",
        tier="contextual",
        confidence=0.82,
        pattern=re.compile(
            r"(?<!\d)(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?!\d)"
        ),
        validator=_valid_ipv4_octets,
    ),
)


class RegexDetector:
    """Scans page text against deterministic regex + checksum rules."""

    def __init__(self, rules: tuple[RegexRule, ...] = _RULES) -> None:
        self._rules = rules

    def detect(self, page_num: int, text: str) -> list[RawMatch]:
        if not text:
            return []

        matches: list[RawMatch] = []
        for rule in self._rules:
            for m in rule.pattern.finditer(text):
                raw_value = m.group(rule.capture_group)
                start = m.start(rule.capture_group)
                end = m.end(rule.capture_group)
                if not raw_value:
                    continue
                if rule.validator and not rule.validator(raw_value):
                    continue
                matches.append(
                    RawMatch(
                        rule_id=rule.rule_id,
                        label=rule.label,
                        tier=rule.tier,
                        confidence=rule.confidence,
                        raw_value=raw_value,
                        page=page_num,
                        start=start,
                        end=end,
                        source="regex",
                    )
                )
        return matches
