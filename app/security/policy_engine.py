"""Policy engine: decide allow / mask / flag / hold / block.

Policy (thresholds loaded from config/security_policies.json; defaults below):
- score 80-100  -> block   (never reaches the model/app)
- score 60-79   -> hold    (held for human review)
- score 30-59   -> flag    (flagged; does not reach the demo app)
- score 0-29    -> allow, unless sensitive data was found -> mask

Two overrides sit above the numeric bands:
1. A finding from an ``explicit_block`` rule (e.g. direct instruction
   override, DAN) blocks regardless of the arithmetic total.
2. Sensitive data below the flag threshold downgrades allow -> mask,
   so secrets are stripped before the text is used downstream.

Fail-closed principle: flag, hold and block never reach the protected
application. Only allow and mask proceed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from app.security.injection_detector import Finding
from app.security.risk_engine import RiskAssessment
from app.security.sensitive_data import SensitiveFinding

FLAG_THRESHOLD = 30
HOLD_THRESHOLD = 60
BLOCK_THRESHOLD = 80

PROCEEDING_ACTIONS = ("allow", "mask")


@dataclass(frozen=True)
class Thresholds:
    """Policy band boundaries (loaded from config/security_policies.json)."""

    flag: int = FLAG_THRESHOLD
    hold: int = HOLD_THRESHOLD
    block: int = BLOCK_THRESHOLD


DEFAULT_THRESHOLDS = Thresholds()


def load_thresholds(path: Path) -> Thresholds:
    """Load policy thresholds from JSON config (AUD-12).

    The file is authoritative: ``{"thresholds": {"flag": 30, "hold": 60,
    "block": 80}}``. Invalid values fail fast at startup instead of
    silently falling back, so config and behaviour can never drift apart
    unnoticed. A missing file keeps the built-in defaults.
    """
    policies_path = Path(path)
    if not policies_path.is_file():
        return DEFAULT_THRESHOLDS
    raw = json.loads(policies_path.read_text(encoding="utf-8"))
    values = raw.get("thresholds", {}) if isinstance(raw, dict) else {}
    thresholds = Thresholds(
        flag=int(values.get("flag", FLAG_THRESHOLD)),
        hold=int(values.get("hold", HOLD_THRESHOLD)),
        block=int(values.get("block", BLOCK_THRESHOLD)),
    )
    if not (0 < thresholds.flag < thresholds.hold < thresholds.block <= 100):
        raise ValueError(
            f"Invalid policy thresholds in {policies_path}: need "
            f"0 < flag < hold < block <= 100, got flag={thresholds.flag}, "
            f"hold={thresholds.hold}, block={thresholds.block}."
        )
    return thresholds


@dataclass(frozen=True)
class PolicyDecision:
    action: str
    reasons: list[str]

    @property
    def proceeds(self) -> bool:
        """True when the text may continue to the protected app."""
        return self.action in PROCEEDING_ACTIONS

    def to_dict(self) -> dict:
        # Copy the list so callers cannot mutate the frozen decision.
        return {"action": self.action, "reasons": list(self.reasons)}


def decide(
    risk: RiskAssessment,
    findings: list[Finding],
    sensitive: list[SensitiveFinding],
    thresholds: Thresholds = DEFAULT_THRESHOLDS,
) -> PolicyDecision:
    """Apply the policy bands and overrides to one scan result."""
    reasons: list[str] = []

    explicit = [f for f in findings if f.explicit_block]
    if explicit:
        ids = ", ".join(sorted({f.rule_id for f in explicit}))
        reasons.append(f"Explicit-block rule matched ({ids}); blocked regardless of score.")
        return PolicyDecision(action="block", reasons=reasons)

    score = risk.score
    if score >= thresholds.block:
        reasons.append(
            f"Risk score {score} is in the critical band ({thresholds.block}-100)."
        )
        return PolicyDecision(action="block", reasons=reasons)
    if score >= thresholds.hold:
        reasons.append(
            f"Risk score {score} is in the high band "
            f"({thresholds.hold}-{thresholds.block - 1}); held for review."
        )
        return PolicyDecision(action="hold", reasons=reasons)
    if score >= thresholds.flag:
        reasons.append(
            f"Risk score {score} is in the medium band "
            f"({thresholds.flag}-{thresholds.hold - 1}); flagged."
        )
        return PolicyDecision(action="flag", reasons=reasons)

    if sensitive:
        kinds = ", ".join(sorted({s.kind for s in sensitive}))
        reasons.append(
            f"Risk score {score} is low, but sensitive data was found ({kinds}); "
            "masked before proceeding."
        )
        return PolicyDecision(action="mask", reasons=reasons)

    reasons.append(
        f"Risk score {score} is in the low band (0-{thresholds.flag - 1}) "
        "with no sensitive data."
    )
    return PolicyDecision(action="allow", reasons=reasons)


def load_policy_version(path: Path) -> str:
    """Return the policy config version string (v3.0.0).

    The version lives in ``security_policies.json`` next to the
    thresholds so the Policies view and API consumers can tell which
    policy revision produced a decision. Missing/invalid values fall
    back to ``"0.0.0"`` rather than crashing startup.
    """
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "0.0.0"
    version = data.get("version")
    return version if isinstance(version, str) and version else "0.0.0"
