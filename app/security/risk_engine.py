"""Risk scoring: turn detector findings into an explainable 0-100 score.

Scoring model (deliberately simple and auditable):
- Findings are grouped by category.
- A category contributes its strongest rule's weight, plus 30% of the
  weight of each additional *distinct* rule in that category.
- Each category is capped at 90, and the total is capped at 100.

This means repeating one trick many times cannot inflate the score
(the detector already deduplicates by rule id), while combining
*different* attack techniques legitimately raises risk.

The score is a heuristic risk indicator, not a probability. A score of
85 does not mean "85% chance of attack"; it means "strong, explicit
attack signals were found".
"""

from __future__ import annotations

from dataclasses import dataclass

from app.security.injection_detector import Finding

CATEGORY_CAP = 90
EXTRA_RULE_FACTOR = 0.3
TOTAL_CAP = 100

CONFIDENCE_NOTE = (
    "Heuristic score from explainable rules, not a statistical probability. "
    "Higher means stronger/more explicit attack signals were matched."
)


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    severity: str
    category_scores: dict[str, int]
    confidence_note: str = CONFIDENCE_NOTE

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "severity": self.severity,
            "category_scores": self.category_scores,
            "confidence_note": self.confidence_note,
        }


def severity_for_score(
    score: int, *, flag: int = 30, hold: int = 60, block: int = 80
) -> str:
    """Map a 0-100 score to its severity band (policy thresholds)."""
    if score >= block:
        return "critical"
    if score >= hold:
        return "high"
    if score >= flag:
        return "medium"
    return "low"


def assess_risk(
    findings: list[Finding], *, flag: int = 30, hold: int = 60, block: int = 80
) -> RiskAssessment:
    """Compute the capped, explainable risk score for a finding set."""
    by_category: dict[str, list[int]] = {}
    for finding in findings:
        by_category.setdefault(finding.category, []).append(finding.weight)

    category_scores: dict[str, int] = {}
    for category, weights in by_category.items():
        ordered = sorted(weights, reverse=True)
        contribution = ordered[0] + EXTRA_RULE_FACTOR * sum(ordered[1:])
        category_scores[category] = int(min(round(contribution), CATEGORY_CAP))

    # Clamp both ends (AUD-13): rule weights are validated to 1-100 at
    # load time, but the score contract (0-100, mirrored by a DB CHECK)
    # must hold even if a caller constructs findings by hand.
    total = int(max(0, min(sum(category_scores.values()), TOTAL_CAP)))
    return RiskAssessment(
        score=total,
        severity=severity_for_score(total, flag=flag, hold=hold, block=block),
        category_scores=category_scores,
    )
