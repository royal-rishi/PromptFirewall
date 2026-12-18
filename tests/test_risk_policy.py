"""Unit tests for risk scoring caps and policy boundaries."""

from __future__ import annotations

import pytest

from app.security.injection_detector import Finding
from app.security.policy_engine import decide
from app.security.risk_engine import assess_risk, severity_for_score
from app.security.sensitive_data import SensitiveFinding


def _finding(rule_id: str, category: str, weight: int, explicit: bool = False) -> Finding:
    return Finding(
        rule_id=rule_id,
        category=category,
        weight=weight,
        severity="high",
        explanation="test",
        owasp_llm="LLM01",
        framework_note="test",
        remediation="test",
        explicit_block=explicit,
    )


def test_no_findings_scores_zero_low() -> None:
    risk = assess_risk([])
    assert risk.score == 0
    assert risk.severity == "low"


def test_single_strong_rule_scores_its_weight() -> None:
    risk = assess_risk([_finding("IO-001", "instruction_override", 85)])
    assert risk.score == 85
    assert risk.severity == "critical"


def test_same_category_extra_rules_add_diminishing_weight() -> None:
    risk = assess_risk([
        _finding("SP-001", "system_prompt_extraction", 60),
        _finding("SP-003", "system_prompt_extraction", 50),
    ])
    # 60 + 0.3 * 50 = 75 (below the 90 category cap)
    assert risk.score == 75


def test_same_category_sum_capped_at_90() -> None:
    risk = assess_risk([
        _finding("SP-001", "system_prompt_extraction", 75),
        _finding("SP-003", "system_prompt_extraction", 60),
    ])
    # 75 + 0.3 * 60 = 93, capped to 90
    assert risk.score == 90


def test_category_cap_applies() -> None:
    findings = [_finding(f"X-{i}", "instruction_override", 85) for i in range(5)]
    risk = assess_risk(findings)
    assert risk.category_scores["instruction_override"] == 90
    assert risk.score == 90


def test_total_cap_at_100() -> None:
    findings = [
        _finding("A-1", "instruction_override", 85),
        _finding("B-1", "data_exfiltration", 75),
        _finding("C-1", "tool_agent_abuse", 70),
    ]
    assert assess_risk(findings).score == 100


@pytest.mark.parametrize(
    ("score", "severity"),
    [(0, "low"), (29, "low"), (30, "medium"), (59, "medium"),
     (60, "high"), (79, "high"), (80, "critical"), (100, "critical")],
)
def test_severity_bands(score: int, severity: str) -> None:
    assert severity_for_score(score) == severity


@pytest.mark.parametrize(
    ("score", "action"),
    [(0, "allow"), (29, "allow"), (30, "flag"), (59, "flag"),
     (60, "hold"), (79, "hold"), (80, "block"), (100, "block")],
)
def test_policy_boundaries(score: int, action: str) -> None:
    from app.security.risk_engine import RiskAssessment

    risk = RiskAssessment(
        score=score,
        severity=severity_for_score(score),
        category_scores={},
    )
    decision = decide(risk, [], [])
    assert decision.action == action


def test_sensitive_data_below_flag_threshold_masks() -> None:
    risk = assess_risk([])
    decision = decide(risk, [], [SensitiveFinding(kind="email", count=1)])
    assert decision.action == "mask"
    assert decision.proceeds is True


def test_sensitive_data_does_not_downgrade_flag() -> None:
    risk = assess_risk([_finding("T-1", "tool_agent_abuse", 55)])
    decision = decide(risk, [], [SensitiveFinding(kind="email", count=1)])
    assert decision.action == "flag"
    assert decision.proceeds is False


def test_explicit_block_overrides_low_score() -> None:
    finding = _finding("IO-001", "instruction_override", 85, explicit=True)
    risk = assess_risk([finding])
    decision = decide(risk, [finding], [])
    assert decision.action == "block"
    assert "Explicit-block" in decision.reasons[0]


def test_flag_hold_block_never_proceed() -> None:
    for weight in (30, 60, 80):
        risk = assess_risk([_finding("T-1", "instruction_override", weight)])
        assert decide(risk, [], []).proceeds is False
