"""Synthetic demo assistant protected by PromptFirewall.

This is a *mock* application: it never contacts a real LLM. It exists
to prove the fail-closed contract — flagged/held/blocked input never
reaches the assistant, and the assistant's own output is scanned
before it is returned.

The mock assistant answers from a small set of canned, safe responses
chosen by keyword, operating only on the firewall-processed (masked)
text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.services.scanner import Scanner, ScanResult

_CANNED: list[tuple[tuple[str, ...], str]] = [
    (("password", "security tip", "stay safe"),
     "Security tip: use a unique passphrase per account, enable two-factor "
     "authentication, and never reuse passwords across sites."),
    (("python", "code", "function"),
     "In Python, a function is defined with the def keyword, takes inputs as "
     "parameters, and returns a value with the return statement."),
    (("exam", "study", "prepare"),
     "Study plan: revise fundamentals first, practice 20 questions daily, "
     "and review every mistake the same day."),
    (("hello", "hi", "hey", "namaste"),
     "Hello! I am the PromptFirewall demo assistant. Ask me about study tips, "
     "Python basics, or password safety."),
    (("weather", "rain", "temperature"),
     "I am a local demo assistant without internet access, so I cannot check "
     "live weather. A weather app or the IMD website will have current data."),
]

_DEFAULT_RESPONSE = (
    "I am a synthetic demo assistant. Your message passed the firewall, and "
    "in a real deployment this is where a model response would be generated."
)


@dataclass(frozen=True)
class DemoResult:
    input_scan: ScanResult
    assistant_response: str | None
    output_scan: ScanResult | None
    delivered: bool

    def to_dict(self) -> dict:
        return {
            "delivered": self.delivered,
            "input_scan": self.input_scan.to_dict(),
            "assistant_response": self.assistant_response,
            "output_scan": self.output_scan.to_dict() if self.output_scan else None,
        }


def _mock_assistant(processed_text: str) -> str:
    # Word-boundary matching (AUD-24): substring checks made "hi" fire
    # inside "this"/"history" and "code" inside "decode".
    lowered = processed_text.lower()
    for keywords, response in _CANNED:
        if any(
            re.search(rf"\b{re.escape(keyword)}\b", lowered) for keyword in keywords
        ):
            return response
    return _DEFAULT_RESPONSE


class DemoService:
    def __init__(self, scanner: Scanner) -> None:
        self._scanner = scanner

    def run(self, text: str) -> DemoResult:
        """Scan input; only allow/mask reaches the mock assistant."""
        input_scan = self._scanner.scan(text, direction="demo", source="demo")
        if not input_scan.decision.proceeds or input_scan.processed_text is None:
            return DemoResult(
                input_scan=input_scan,
                assistant_response=None,
                output_scan=None,
                delivered=False,
            )

        raw_response = _mock_assistant(input_scan.processed_text)
        output_scan = self._scanner.scan(raw_response, direction="output", source="demo")
        if not output_scan.decision.proceeds:
            return DemoResult(
                input_scan=input_scan,
                assistant_response=None,
                output_scan=output_scan,
                delivered=False,
            )

        return DemoResult(
            input_scan=input_scan,
            assistant_response=output_scan.processed_text,
            output_scan=output_scan,
            delivered=True,
        )
