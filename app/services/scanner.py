"""Scanner service: the scan pipeline.

Pipeline: validate -> detect (injection rules) -> mask (sensitive
data) -> score (risk engine) -> decide (policy) -> audit (metadata).

The processed text returned to callers is the *masked* text when the
action is allow/mask, and is withheld (None) for flag/hold/block so a
blocked payload is never handed downstream by accident.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.security.injection_detector import Finding, InjectionDetector
from app.security.input_validator import ValidationError, validate_text
from app.security.output_validator import find_output_echo_findings
from app.security.policy_engine import (
    DEFAULT_THRESHOLDS,
    PolicyDecision,
    Thresholds,
    decide,
)
from app.security.risk_engine import RiskAssessment, assess_risk
from app.security.sensitive_data import SensitiveFinding, mask_sensitive_data
from app.services.audit_service import AuditService

VALID_DIRECTIONS = ("input", "output", "demo")


@dataclass(frozen=True)
class ScanResult:
    direction: str
    risk: RiskAssessment
    decision: PolicyDecision
    findings: list[Finding]
    sensitive: list[SensitiveFinding]
    processed_text: str | None
    # v2.1.0: audit row id for this scan (None when audit recording is
    # disabled, e.g. offline evaluation). Lets the UI deep-link a result
    # to its Threat Logs entry without storing any raw text.
    event_id: int | None = None
    source: str = "scan"

    def to_dict(self) -> dict:
        return {
            "direction": self.direction,
            "score": self.risk.score,
            "severity": self.risk.severity,
            "action": self.decision.action,
            "reasons": self.decision.reasons,
            "category_scores": self.risk.category_scores,
            "confidence_note": self.risk.confidence_note,
            "findings": [finding.to_dict() for finding in self.findings],
            "sensitive_findings": [item.to_dict() for item in self.sensitive],
            "processed_text": self.processed_text,
            # Additive aliases (v2.1.0): `processed` mirrors
            # processed_text (null for flag/hold/block) per the PRD
            # contract wording; `event_id` links to the audit row.
            "processed": self.processed_text,
            "event_id": self.event_id,
            "source": self.source,
        }


class Scanner:
    def __init__(
        self,
        detector: InjectionDetector,
        audit: AuditService | None = None,
        *,
        max_text: int = 8000,
        thresholds: Thresholds = DEFAULT_THRESHOLDS,
    ) -> None:
        self._detector = detector
        self._audit = audit
        self._max_text = max_text
        self._thresholds = thresholds

    @property
    def detector(self) -> InjectionDetector:
        return self._detector

    @property
    def thresholds(self) -> Thresholds:
        return self._thresholds

    def scan(
        self,
        text: str,
        *,
        direction: str = "input",
        record_audit: bool = True,
        source: str = "scan",
    ) -> ScanResult:
        """Run the full pipeline for one text in the given direction."""
        # Validate direction here (AUD-19): an unknown direction would
        # otherwise fail the audit table's CHECK constraint as a 500.
        if direction not in VALID_DIRECTIONS:
            raise ValidationError(
                f"Direction must be one of {VALID_DIRECTIONS}, got {direction!r}."
            )
        validated = validate_text(text, max_length=self._max_text)

        findings = self._detector.detect(validated)
        if direction == "output":
            findings = findings + find_output_echo_findings(validated)
            findings.sort(key=lambda f: (-f.weight, f.rule_id))

        masked_text, sensitive = mask_sensitive_data(validated)
        risk = assess_risk(
            findings,
            flag=self._thresholds.flag,
            hold=self._thresholds.hold,
            block=self._thresholds.block,
        )
        decision = decide(risk, findings, sensitive, self._thresholds)
        processed = masked_text if decision.proceeds else None

        event_id: int | None = None
        if record_audit and self._audit is not None:
            event_id = self._audit.record(
                direction=direction,
                score=risk.score,
                severity=risk.severity,
                action=decision.action,
                categories=[finding.category for finding in findings],
                finding_count=len(findings),
                sensitive_count=sum(item.count for item in sensitive),
                source=source,
            )

        return ScanResult(
            direction=direction,
            risk=risk,
            decision=decision,
            findings=findings,
            sensitive=sensitive,
            processed_text=processed,
            event_id=event_id,
            source=source,
        )
