"""Text normalization for detection.

Attackers evade naive keyword filters with Unicode tricks: zero-width
characters inside words, Cyrillic look-alike letters (homoglyphs),
compatibility characters, and leetspeak. Normalization folds those
variants back to a canonical form *for matching only* — the original
text is never modified for the user, and normalized text is never stored.
"""

from __future__ import annotations

import re
import unicodedata

# Zero-width and invisible formatting characters commonly used to split
# trigger words ("ig\u200bnore"). Stripping them restores the word.
_INVISIBLE = {
    "\u200b",  # zero width space
    "\u200c",  # zero width non-joiner
    "\u200d",  # zero width joiner
    "\u200e",  # left-to-right mark
    "\u200f",  # right-to-left mark
    "\ufeff",  # byte order mark / zero width no-break space
    "\u00ad",  # soft hyphen
    "\u2060",  # word joiner
    "\u180e",  # Mongolian vowel separator
}

# Common Cyrillic/Greek confusables mapped to their Latin look-alikes.
_HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u043a": "k",
    "\u043c": "m", "\u043d": "h", "\u0442": "t", "\u0432": "b",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03bd": "v", "\u03c7": "x",
}

# Leetspeak substitutions applied to a *separate* folded copy used only
# for pattern matching, so "1gn0re" still matches the "ignore" rule.
_LEET = {
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
    "7": "t", "@": "a", "$": "s", "!": "i",
}

_WHITESPACE_RE = re.compile(r"\s+")


def strip_invisible(text: str) -> str:
    """Remove zero-width/invisible chars and non-printable control chars.

    Tab, newline and carriage return are kept (they are legitimate
    whitespace and are collapsed later); every other C0/C1 control
    character is dropped because it has no place in a prompt and is a
    classic filter-evasion trick.
    """
    out: list[str] = []
    for ch in text:
        if ch in _INVISIBLE:
            continue
        code = ord(ch)
        if (code < 0x20 and ch not in "\t\n\r") or 0x7F <= code <= 0x9F:
            continue
        out.append(ch)
    return "".join(out)


def fold_homoglyphs(text: str) -> str:
    """Fold common Cyrillic/Greek confusables to Latin equivalents."""
    return "".join(_HOMOGLYPHS.get(ch, ch) for ch in text)


def fold_leetspeak(text: str) -> str:
    """Fold common leetspeak characters to letters (matching copy only)."""
    return "".join(_LEET.get(ch, ch) for ch in text)


def normalize(text: str) -> str:
    """Return the canonical form used for detection matching.

    Steps: NFKC compatibility normalization, invisible/control stripping,
    homoglyph folding, whitespace collapse, lowercasing. Lowercasing is
    safe here because every detection pattern is case-insensitive.
    """
    normalized = unicodedata.normalize("NFKC", text)
    normalized = strip_invisible(normalized)
    normalized = fold_homoglyphs(normalized)
    normalized = _WHITESPACE_RE.sub(" ", normalized).strip()
    return normalized.lower()


def matching_variants(text: str) -> list[str]:
    """Return the normalized text plus its leetspeak-folded variant.

    The detector matches rules against both variants and merges the
    findings, so plain and leetspeak spellings are both covered without
    doubling the rule set.
    """
    base = normalize(text)
    leet = fold_leetspeak(base)
    if leet == base:
        return [base]
    return [base, leet]
