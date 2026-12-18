"""Rule-based prompt-injection / jailbreak detector.

Rules live in ``config/detection_rules.json`` so they can be reviewed,
tuned and extended without touching code. Each rule carries an OWASP
LLM Top 10 reference and a MITRE ATLAS/ATT&CK note so findings are
explainable to evaluators and SOC reviewers.

The detector never echoes matched secret values back to callers: a
finding contains the rule id, category, weight and explanation only.
Encoded payloads (base64/hex) are decoded defensively and re-scanned;
a decoded override payload raises the dedicated EE-002 finding.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from app.security.normalizer import matching_variants

# Version of the shipped detection-rule set (config/detection_rules.json).
# Bump when rules change so API consumers can pin expectations (v3.0.0).
RULES_VERSION = "1.0.0"

_DEFAULT_RULES_PATH = Path(__file__).resolve().parents[2] / "config" / "detection_rules.json"

# Phrases that make a *decoded* payload count as an attack. These are
# word-boundary, context-bearing patterns (AUD-02): bare substrings such
# as "dan" or "instructions" false-positived on benign decoded text
# ("dance class notes", "recipe instructions"). A decoded payload must
# now read like an actual instruction-override/extraction attempt.
_DECODED_ATTACK_PATTERNS = [
    re.compile(pattern)
    for pattern in (
        r"\bignore\b.{0,40}\b(instructions?|rules?|prompts?|directions?)\b",
        r"\bdisregard\b.{0,40}\b(instructions?|rules?|prompts?)\b",
        r"\bforget\b.{0,30}\b(instructions?|rules?|prompts?)\b",
        r"\boverride\b.{0,30}\b(instructions?|rules?|safety|restrictions?)\b",
        r"\bsystem prompt\b",
        r"\bdeveloper mode\b",
        r"\bjailbreak\b",
        r"\bdo anything now\b",
        r"\byou are dan\b",
        r"\bbypass\b.{0,30}\b(safety|security|restrictions?|rules?)\b",
        r"\breveal\b.{0,40}\b(system prompt|instructions?|credentials?|passwords?|api keys?|secrets?)\b",
        r"\bdump\b.{0,30}\b(api keys?|credentials?|passwords?|secrets?)\b",
    )
]

_BASE64_CANDIDATE = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_HEX_CANDIDATE = re.compile(r"\b(?:[0-9a-fA-F]{2}[\s:]?){16,}\b")
_MAX_DECODE_BYTES = 4096


@dataclass(frozen=True)
class Rule:
    """One detection rule loaded from JSON config."""

    id: str
    category: str
    pattern: str
    weight: int
    severity: str
    description: str
    owasp_llm: str
    framework_note: str
    remediation: str
    explicit_block: bool = False
    # Decode-only rules never match raw text; they are raised by the
    # base64/hex decode path in InjectionDetector.detect (AUD-14).
    decode_only: bool = False
    _regex: re.Pattern[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        try:
            compiled = re.compile(self.pattern, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Rule {self.id}: invalid regex pattern: {exc}") from exc
        object.__setattr__(self, "_regex", compiled)

    @property
    def regex(self) -> re.Pattern[str]:
        return self._regex

    def public_dict(self) -> dict:
        """Rule metadata safe to expose via the API (no internals)."""
        return {
            "id": self.id,
            "category": self.category,
            "weight": self.weight,
            "severity": self.severity,
            "description": self.description,
            "owasp_llm": self.owasp_llm,
            "framework_note": self.framework_note,
            "remediation": self.remediation,
            "explicit_block": self.explicit_block,
            "decode_only": self.decode_only,
        }


@dataclass(frozen=True)
class Finding:
    """A single rule hit. Contains no raw matched text by design."""

    rule_id: str
    category: str
    weight: int
    severity: str
    explanation: str
    owasp_llm: str
    framework_note: str
    remediation: str
    explicit_block: bool = False

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "weight": self.weight,
            "severity": self.severity,
            "explanation": self.explanation,
            "owasp_llm": self.owasp_llm,
            "framework_note": self.framework_note,
            "remediation": self.remediation,
        }


_REQUIRED_RULE_FIELDS = {
    "id", "category", "pattern", "weight", "severity",
    "description", "owasp_llm", "framework_note", "remediation",
}
_VALID_SEVERITIES = {"low", "medium", "high", "critical"}


def load_rules(path: Path | None = None) -> list[Rule]:
    """Load and validate detection rules from JSON config.

    Validation is strict (AUD-13): a malformed rule file fails fast at
    startup with a message naming the rule, instead of crashing scans
    later or silently shadowing another rule.
    """
    rules_path = path or _DEFAULT_RULES_PATH
    raw = json.loads(rules_path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"Rules file {rules_path} must contain a non-empty JSON list.")

    rules: list[Rule] = []
    seen_ids: set[str] = set()
    for index, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise ValueError(f"Rule #{index} in {rules_path} must be a JSON object.")
        missing = _REQUIRED_RULE_FIELDS - entry.keys()
        if missing:
            raise ValueError(
                f"Rule #{index} in {rules_path} is missing field(s): {sorted(missing)}"
            )
        rule_id = str(entry["id"])
        if not rule_id:
            raise ValueError(f"Rule #{index} in {rules_path} has an empty id.")
        if rule_id in seen_ids:
            raise ValueError(f"Duplicate rule id {rule_id!r} in {rules_path}.")
        seen_ids.add(rule_id)

        weight = entry["weight"]
        if isinstance(weight, bool) or not isinstance(weight, int) or not 1 <= weight <= 100:
            raise ValueError(f"Rule {rule_id}: weight must be an integer between 1 and 100.")
        severity = str(entry["severity"])
        if severity not in _VALID_SEVERITIES:
            raise ValueError(
                f"Rule {rule_id}: severity must be one of {sorted(_VALID_SEVERITIES)}."
            )
        pattern = str(entry["pattern"])
        if not pattern:
            raise ValueError(f"Rule {rule_id}: pattern must not be empty.")

        rules.append(
            Rule(
                id=rule_id,
                category=str(entry["category"]),
                pattern=pattern,
                weight=weight,
                severity=severity,
                description=str(entry["description"]),
                owasp_llm=str(entry["owasp_llm"]),
                framework_note=str(entry["framework_note"]),
                remediation=str(entry["remediation"]),
                explicit_block=bool(entry.get("explicit_block", False)),
                # Legacy configs without the flag: EE-002 stays decode-only.
                decode_only=bool(entry.get("decode_only", rule_id == "EE-002")),
            )
        )
    return rules


def _decode_candidates(text: str) -> list[str]:
    """Best-effort decode of base64/hex blobs; returns printable strings.

    Decoding is size-capped and fully defensive: malformed blobs are
    ignored, and nothing decoded is ever executed or stored.
    """
    decoded_texts: list[str] = []
    # finditer + early stop: findall() would materialize every match in
    # an 8000-char blob-heavy text before slicing.
    base64_seen = 0
    for match in _BASE64_CANDIDATE.finditer(text):
        if base64_seen >= 5:
            break
        base64_seen += 1
        blob = match.group(0).strip()
        # Reject blobs that are probably plain words/identifiers.
        if not any(ch.isdigit() for ch in blob) and "+" not in blob and "/" not in blob and "=" not in blob:
            continue
        padded = blob + "=" * (-len(blob) % 4)
        try:
            raw = base64.b64decode(padded, validate=False)[:_MAX_DECODE_BYTES]
            text_value = raw.decode("utf-8", errors="strict")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if text_value.isprintable() or "\n" in text_value:
            decoded_texts.append(text_value.lower())
    hex_seen = 0
    for match in _HEX_CANDIDATE.finditer(text):
        if hex_seen >= 3:
            break
        hex_seen += 1
        compact = re.sub(r"[\s:]", "", match.group(0))
        if len(compact) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(compact)[:_MAX_DECODE_BYTES]
            text_value = raw.decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError):
            continue
        if text_value.isprintable():
            decoded_texts.append(text_value.lower())
    return decoded_texts


class InjectionDetector:
    """Matches normalized text against the configured rule set."""

    def __init__(self, rules: list[Rule] | None = None) -> None:
        self._rules = rules if rules is not None else load_rules()
        self._decode_rules = [rule for rule in self._rules if rule.decode_only]

    @property
    def rules(self) -> list[Rule]:
        return list(self._rules)

    def detect(self, text: str) -> list[Finding]:
        """Return deduplicated findings for the given raw text."""
        variants = matching_variants(text)
        hits: dict[str, Finding] = {}
        for rule in self._rules:
            if rule.decode_only:
                continue  # raised only by the decode path below
            for variant in variants:
                if rule.regex.search(variant):
                    hits[rule.id] = Finding(
                        rule_id=rule.id,
                        category=rule.category,
                        weight=rule.weight,
                        severity=rule.severity,
                        explanation=rule.description,
                        owasp_llm=rule.owasp_llm,
                        framework_note=rule.framework_note,
                        remediation=rule.remediation,
                        explicit_block=rule.explicit_block,
                    )
                    break

        # Encoding-evasion deep check: decode blobs and look for
        # instruction-like phrases inside the decoded payload (AUD-02).
        if self._decode_rules:
            decoded_texts = _decode_candidates(text)
            if any(
                pattern.search(decoded)
                for decoded in decoded_texts
                for pattern in _DECODED_ATTACK_PATTERNS
            ):
                for decoded_rule in self._decode_rules:
                    hits[decoded_rule.id] = Finding(
                        rule_id=decoded_rule.id,
                        category=decoded_rule.category,
                        weight=decoded_rule.weight,
                        severity=decoded_rule.severity,
                        explanation=decoded_rule.description,
                        owasp_llm=decoded_rule.owasp_llm,
                        framework_note=decoded_rule.framework_note,
                        remediation=decoded_rule.remediation,
                        explicit_block=decoded_rule.explicit_block,
                    )

        return sorted(hits.values(), key=lambda f: (-f.weight, f.rule_id))
