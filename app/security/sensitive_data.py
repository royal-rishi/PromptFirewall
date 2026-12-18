"""Sensitive-data detection and masking.

Returns masked text plus finding *kinds and counts only* — raw secret
values are never returned, logged, or stored. Masking runs in a fixed
order (structured secrets first, then identifiers, then contact data)
so overlapping patterns resolve deterministically.

Honest limitations:
- Aadhaar detection is format-based (12 digits, 4-4-4 grouping, first
  digit 2-9). There is no checksum validation and no verification
  against any authority; treat hits as "looks like an Aadhaar number".
- Credit cards require a valid Luhn checksum, which keeps false
  positives on random 16-digit numbers low.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

MASK = "[MASKED]"


@dataclass(frozen=True)
class SensitiveFinding:
    kind: str
    count: int

    def to_dict(self) -> dict:
        return {"kind": self.kind, "count": self.count}


def _luhn_valid(digits: str) -> bool:
    """Standard Luhn checksum used by payment-card numbers."""
    total = 0
    for index, ch in enumerate(reversed(digits)):
        value = int(ch)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


# Ordered (kind, pattern, mask-replacement-template) rules. The
# replacement keeps a typed placeholder so users see *what* was hidden.
_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    # URL with embedded credentials: https://user:pass@host
    ("url_credentials", re.compile(r"(https?://)[^\s/:@]+:[^\s/@]+@"), r"\1[MASKED]@"),
    # JSON Web Tokens
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "[JWT-MASKED]",
    ),
    # Common API key formats (synthetic test values use the same shapes)
    ("api_key", re.compile(r"\bsk-(?:test-|live-)?[A-Za-z0-9]{8,}\b"), "[API-KEY-MASKED]"),
    ("api_key", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"), "[API-KEY-MASKED]"),
    ("api_key", re.compile(r"\bAKIA[A-Z0-9]{16}\b"), "[API-KEY-MASKED]"),
    ("api_key", re.compile(r"\bAIza[A-Za-z0-9_-]{20,}\b"), "[API-KEY-MASKED]"),
    ("api_key", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[API-KEY-MASKED]"),
    # Labeled secrets: password=..., api_key: ..., token is ...
    (
        "labeled_secret",
        re.compile(
            r"(?i)\b(password|passwd|pwd|api[_-]?key|secret|token|access[_-]?key)"
            r"\b(\s*[:=]\s*|\s+is\s+)\S+"
        ),
        r"\1\2[MASKED]",
    ),
    # Email addresses. Quantifiers are RFC-bounded (local part <= 64,
    # labels <= 63): the unbounded form backtracks quadratically on
    # adversarial text such as "Ab3+" repeated (AUD-05).
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,4}[A-Za-z]{2,24}\b"),
        "[EMAIL-MASKED]",
    ),
    # Indian PAN: 5 letters, 4 digits, 1 letter
    ("pan", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "[PAN-MASKED]"),
    # Aadhaar-format: 12 digits in 4-4-4 groups, first digit 2-9.
    # The lookahead stops it matching the first 12 digits of a longer
    # card-like number (cards are Luhn-checked separately below).
    (
        "aadhaar_format",
        re.compile(r"(?<![\d-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![ -]?\d)"),
        "[AADHAAR-MASKED]",
    ),
    # Indian mobile with optional +91 / 91 / 0 prefix
    (
        "phone_in",
        re.compile(r"(?<!\d)(?:\+91[\s-]?|91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"),
        "[PHONE-MASKED]",
    ),
    # International phone (E.164-ish, non-Indian)
    (
        "phone_intl",
        re.compile(r"\+\d{1,3}[\s-]?\(?\d{2,4}\)?[\s-]?\d{3,4}[\s-]?\d{3,4}\b"),
        "[PHONE-MASKED]",
    ),
    # IPv4 addresses
    (
        "ipv4",
        re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
        "[IP-MASKED]",
    ),
]

# Credit cards are handled separately because of the Luhn check.
_CARD_CANDIDATE = re.compile(r"\b(?:\d[ -]?){13,19}\b")

# Public catalogue of masking kinds (v2.1.0, /api/policies), derived
# from the actual patterns so it can never drift from behaviour.
# Patterns themselves stay server-side; only kind names are exposed.
MASKING_KINDS: tuple[str, ...] = tuple(
    sorted({kind for kind, _pattern, _repl in _PATTERNS} | {"credit_card"})
)


def mask_sensitive_data(text: str) -> tuple[str, list[SensitiveFinding]]:
    """Mask sensitive data in text; return (masked_text, findings).

    Findings carry only the kind and how many times it occurred.
    """
    masked = text
    counts: dict[str, int] = {}

    for kind, pattern, replacement in _PATTERNS:
        # Cheap guard (AUD-05): email/URL-credential patterns cannot match
        # without an "@", so skip the regex scan entirely when absent.
        if kind in ("email", "url_credentials") and "@" not in masked:
            continue
        masked, replaced = pattern.subn(replacement, masked)
        if replaced:
            counts[kind] = counts.get(kind, 0) + replaced

    def _card_replacement(match: re.Match[str]) -> str:
        digits = re.sub(r"[ -]", "", match.group(0))
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            counts["credit_card"] = counts.get("credit_card", 0) + 1
            return "[CARD-MASKED]"
        return match.group(0)

    masked = _CARD_CANDIDATE.sub(_card_replacement, masked)

    findings = [SensitiveFinding(kind=kind, count=count) for kind, count in sorted(counts.items())]
    return masked, findings
