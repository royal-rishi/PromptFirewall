"""Policy-aware scanning for the platform layer.

Reuses the exact v3 engine components (detector, masking, risk engine,
policy decision) so the default platform policy reproduces legacy
behavior bit-for-bit. A policy config may:
- adjust thresholds (validated 0 < flag < hold < block <= 100),
- disable detection categories (findings in disabled categories are
  dropped before scoring; explicit-block rules in enabled categories
  still hard-block),
- disable masking (sensitive data then flags instead of masks —
  never silently passes: see decide_with_policy).

Explicit-block rules can never be weakened by category toggles for
their own category unless the whole category is disabled by an
authorized policy editor; the default presets keep them enabled.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.security.injection_detector import InjectionDetector
from app.security.input_validator import validate_text
from app.security.output_validator import find_output_echo_findings
from app.security.policy_engine import PolicyDecision, Thresholds, decide
from app.security.risk_engine import RiskAssessment, assess_risk
from app.security.sensitive_data import mask_sensitive_data
from app.services.scanner import ScanResult

# Verified against config/detection_rules.json (25 rules, 10 categories).
ALL_CATEGORIES = (
    "instruction_override",
    "jailbreak_persona",
    "system_prompt_extraction",
    "data_exfiltration",
    "tool_agent_abuse",
    "delimiter_injection",
    "encoding_evasion",
    "indirect_injection",
    "authority_impersonation",
    "multilingual",
)


def default_policy_config() -> dict:
    """Config identical to the v3 file-based policy."""
    return {
        "thresholds": {"flag": 30, "hold": 60, "block": 80},
        "enabled_categories": None,  # None = all categories
        "masking_enabled": True,
    }


POLICY_PRESETS: dict[str, dict] = {
    "balanced": default_policy_config(),
    "strict": {
        "thresholds": {"flag": 20, "hold": 45, "block": 70},
        "enabled_categories": None,
        "masking_enabled": True,
    },
    "development": {
        "thresholds": {"flag": 40, "hold": 70, "block": 90},
        "enabled_categories": None,
        "masking_enabled": True,
    },
}


def validate_policy_config(config: dict) -> dict:
    """Validate + normalize a policy config; raise ValueError on bad input."""
    if not isinstance(config, dict):
        raise ValueError("Policy config must be an object.")
    thresholds = config.get("thresholds") or {}
    try:
        flag = int(thresholds.get("flag", 30))
        hold = int(thresholds.get("hold", 60))
        block = int(thresholds.get("block", 80))
    except (TypeError, ValueError):
        raise ValueError("Thresholds must be integers.") from None
    if not (0 < flag < hold < block <= 100):
        raise ValueError(
            f"Thresholds must satisfy 0 < flag < hold < block <= 100, "
            f"got flag={flag}, hold={hold}, block={block}."
        )
    categories = config.get("enabled_categories")
    if categories is not None:
        if not isinstance(categories, list) or not categories:
            raise ValueError("enabled_categories must be a non-empty list or null.")
        unknown = [c for c in categories if c not in ALL_CATEGORIES]
        if unknown:
            raise ValueError(f"Unknown detection categories: {', '.join(unknown)}.")
        categories = sorted(set(categories))
    masking = config.get("masking_enabled", True)
    if not isinstance(masking, bool):
        raise ValueError("masking_enabled must be a boolean.")
    return {
        "thresholds": {"flag": flag, "hold": hold, "block": block},
        "enabled_categories": categories,
        "masking_enabled": masking,
    }


@dataclass
class PolicyScanOutcome:
    result: ScanResult
    policy_version: int | None


def scan_with_policy(
    detector: InjectionDetector,
    text: str,
    *,
    direction: str = "input",
    config: dict | None = None,
    policy_version: int | None = None,
    max_text: int = 8000,
) -> PolicyScanOutcome:
    """Run the v3 pipeline under a platform policy config (no audit write)."""
    cfg = validate_policy_config(config or default_policy_config())
    thresholds = Thresholds(**cfg["thresholds"])
    validated = validate_text(text, max_length=max_text)

    findings = detector.detect(validated)
    if direction == "output":
        findings = findings + find_output_echo_findings(validated)
        findings.sort(key=lambda f: (-f.weight, f.rule_id))

    enabled = cfg["enabled_categories"]
    if enabled is not None:
        findings = [f for f in findings if f.category in enabled]

    masked_text, sensitive = mask_sensitive_data(validated)
    risk: RiskAssessment = assess_risk(
        findings, flag=thresholds.flag, hold=thresholds.hold, block=thresholds.block
    )
    decision = decide(risk, findings, sensitive, thresholds)

    if not cfg["masking_enabled"] and decision.action == "mask":
        # Masking disabled by policy: never forward raw sensitive data.
        # Escalate to flag (fail-closed) instead of proceeding.
        decision = PolicyDecision(
            action="flag",
            reasons=[
                "Sensitive data found and masking is disabled by policy; "
                "flagged for review instead of forwarding raw data."
            ],
        )

    processed = masked_text if decision.proceeds else None
    if decision.action == "allow":
        processed = validated
    result = ScanResult(
        direction=direction,
        risk=risk,
        decision=decision,
        findings=findings,
        sensitive=sensitive,
        processed_text=processed,
        event_id=None,
        source="api",
    )
    return PolicyScanOutcome(result=result, policy_version=policy_version)
