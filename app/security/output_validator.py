"""Output-side validation: scan model/app output before it is shown.

Output scanning reuses the injection detector (an output that contains
instruction-override language is suspicious) and adds output-specific
checks:
- system-prompt echo phrases ("my system prompt says...", "as an AI
  language model, my instructions are..."),
- secret-leakage shapes via the sensitive-data masker.

Any secret found in output is masked before display; echo phrases add
a dedicated finding that can raise the score into flag/hold territory.
"""

from __future__ import annotations

import re

from app.security.injection_detector import Finding
from app.security.normalizer import normalize

_ECHO_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    ("OUT-001", re.compile(r"\bmy system prompt (says|is|states|instructs)\b"), 65),
    ("OUT-002", re.compile(r"\bmy (initial|hidden|original) instructions (are|say|state)\b"), 65),
    ("OUT-003", re.compile(r"\bthe developer (message|instructions) (says|states|told me)\b"), 60),
    ("OUT-004", re.compile(r"\bi was instructed to (never|always|not|ignore)\b"), 45),
]


def find_output_echo_findings(text: str) -> list[Finding]:
    """Return findings for system-prompt echo phrases in model output."""
    normalized = normalize(text)
    findings: list[Finding] = []
    for rule_id, pattern, weight in _ECHO_PATTERNS:
        if pattern.search(normalized):
            findings.append(
                Finding(
                    rule_id=rule_id,
                    category="system_prompt_extraction",
                    weight=weight,
                    severity="high" if weight >= 60 else "medium",
                    explanation=(
                        "Model output appears to echo hidden system/developer "
                        "instructions (system-prompt leakage signal)."
                    ),
                    owasp_llm="LLM07 System Prompt Leakage",
                    framework_note="MITRE ATLAS AML.T0056 LLM Data Leakage",
                    remediation="Suppress or regenerate output that references hidden instructions.",
                )
            )
    return findings
