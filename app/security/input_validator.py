"""Input validation for scan requests.

Validation is intentionally strict and boring: text must be a string,
1-8000 characters, and non-blank after stripping. The API layer maps
``ValidationError`` to HTTP 422 with a friendly message; the CLI prints
the same message and exits non-zero.

Two character classes are rejected outright (AUD-01):

- Lone Unicode surrogates (U+D800-U+DFFF). JSON permits ``\\ud800``
  escapes, but such strings cannot be UTF-8-encoded, which previously
  crashed JSON response rendering with an unhandled 500.
- C0/C1 control characters other than tab/newline/carriage-return.
  They have no legitimate place in a prompt, are stripped by the
  normalizer for matching anyway, and rejecting them keeps processed
  text safe for downstream consumers and logs.
"""

from __future__ import annotations

MIN_TEXT_LENGTH = 1
MAX_TEXT_LENGTH = 8000

_ALLOWED_CONTROLS = {"\t", "\n", "\r"}


class ValidationError(ValueError):
    """Raised when scan input fails validation (maps to HTTP 422)."""


def validate_text(text: object, *, max_length: int = MAX_TEXT_LENGTH) -> str:
    """Validate raw scan text and return it unchanged when valid."""
    if not isinstance(text, str):
        raise ValidationError("Text must be a string.")
    if len(text) < MIN_TEXT_LENGTH:
        raise ValidationError("Text must not be empty.")
    if len(text) > max_length:
        raise ValidationError(f"Text must be at most {max_length} characters.")
    if not text.strip():
        raise ValidationError("Text must not be blank.")
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValidationError("Text contains invalid Unicode (lone surrogate).")
        if (code < 0x20 or 0x7F <= code <= 0x9F) and ch not in _ALLOWED_CONTROLS:
            raise ValidationError("Text contains disallowed control characters.")
    return text
