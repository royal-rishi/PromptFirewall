"""Meta endpoints: health, status, policies, rules, samples, evaluation."""

from __future__ import annotations

import logging
from collections import Counter
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from app.config import APP_EDITION, APP_VERSION, BASE_DIR
from app.security.injection_detector import RULES_VERSION
from app.security.policy_engine import PROCEEDING_ACTIONS, load_policy_version
from app.security.sensitive_data import MASKING_KINDS
from app.services.evaluation import evaluate
from app.services.granite_status import check_granite

logger = logging.getLogger("promptfirewall")

router = APIRouter(tags=["meta"])

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


@router.get("/api/health")
def health(request: Request):
    """Liveness probe used by Docker healthchecks and the dashboard.

    Probes the database for real (AUD-04): a corrupted/unavailable DB
    returns 503 so orchestrators stop routing to a dead service.
    """
    if not request.app.state.database.ping():
        return JSONResponse(
            status_code=503,
            content={"error": "Database unavailable."},
        )
    return {
        "status": "ok",
        "service": "promptfirewall",
        "version": APP_VERSION,
        "rules_loaded": len(request.app.state.scanner.detector.rules),
    }


def _relative_storage_path(db_path: Path) -> str:
    """Safe relative display path for the local database (FR11).

    Never leak an absolute filesystem path to the browser: paths under
    the project root render relative (``data/promptfirewall.sqlite3``);
    anything outside renders as just the file name.
    """
    try:
        return str(Path(db_path).resolve().relative_to(BASE_DIR))
    except ValueError:
        return Path(db_path).name


@router.get("/api/status")
def status(request: Request) -> dict:
    """Local engine status for the shell footer and Settings (FR11).

    Every field reflects a real check: the database is probed, the
    rule count comes from the loaded detector, and Granite availability
    comes from a live (≤1.5 s) Ollama probe — never assumed.
    """
    settings = request.app.state.settings
    database_ok = request.app.state.database.ping()
    return {
        "service": "promptfirewall",
        "version": APP_VERSION,
        "edition": APP_EDITION,
        "engine_type": "rule-based",
        "engine_detail": "Deterministic regex rules + masking; no ML model in the detection path.",
        "rules_loaded": len(request.app.state.scanner.detector.rules),
        "rules_version": RULES_VERSION,
        "policy_version": load_policy_version(settings.policies_path),
        "database": {
            "status": "ok" if database_ok else "unavailable",
            "storage": _relative_storage_path(settings.db_path),
            "stores": "metadata only (no raw prompts or secrets)",
        },
        "local_only": settings.host.lower() in _LOOPBACK_HOSTS,
        "bind_host": settings.host,
        "granite": check_granite(settings.ollama_url, settings.granite_model),
        "platform": {
            "demo_mode": settings.demo_mode,
            "gateway_enabled": settings.gateway_enabled,
            "gateway_model": settings.gateway_model,
            "ai_detector": {
                "enabled": settings.ai_detector_enabled,
                "status": "interface only — Granite Guardian is not installed; "
                "rule-based detection is authoritative",
            },
            "database_status": "ok" if request.app.state.platform.health() else "unavailable",
        },
    }


@router.get("/api/policies")
def policies(request: Request) -> dict:
    """Read-only policy configuration (FR06), from actual config files.

    Thresholds come from the loaded ``security_policies.json`` values,
    rule/category counts from the loaded detector, and masking kinds
    from the masking module — the UI can never drift from behaviour.
    """
    scanner = request.app.state.scanner
    thresholds = scanner.thresholds
    rules = scanner.detector.rules
    category_counts = Counter(rule.category for rule in rules)
    return {
        "policy_version": load_policy_version(request.app.state.settings.policies_path),
        "rules_version": RULES_VERSION,
        "thresholds": {
            "flag": thresholds.flag,
            "hold": thresholds.hold,
            "block": thresholds.block,
        },
        "bands": [
            {
                "range": f"0-{thresholds.flag - 1}",
                "severity": "low",
                "action": "allow (mask when sensitive data is found)",
            },
            {
                "range": f"{thresholds.flag}-{thresholds.hold - 1}",
                "severity": "medium",
                "action": "flag",
            },
            {
                "range": f"{thresholds.hold}-{thresholds.block - 1}",
                "severity": "high",
                "action": "hold",
            },
            {
                "range": f"{thresholds.block}-100",
                "severity": "critical",
                "action": "block",
            },
        ],
        "priority_order": [
            {
                "step": 1,
                "name": "Explicit deny",
                "detail": "An explicit-block rule match blocks regardless of score.",
            },
            {
                "step": 2,
                "name": "Threshold decision",
                "detail": (
                    f"Score >= {thresholds.block} blocks, >= {thresholds.hold} holds "
                    f"for review, >= {thresholds.flag} flags. Flag/hold/block never "
                    "reach the protected application (fail-closed)."
                ),
            },
            {
                "step": 3,
                "name": "Masking",
                "detail": (
                    "Below the flag threshold, sensitive data downgrades allow "
                    "to mask; only sanitized text proceeds."
                ),
            },
            {
                "step": 4,
                "name": "Allow",
                "detail": "Low score with no sensitive data proceeds unchanged.",
            },
        ],
        "explicit_block_rules": sorted(
            rule.id for rule in rules if rule.explicit_block
        ),
        "proceeding_actions": list(PROCEEDING_ACTIONS),
        "fail_closed": True,
        "score_note": "Heuristic risk score 0-100; not a probability.",
        "rule_count": len(rules),
        "categories": dict(sorted(category_counts.items())),
        "masking_kinds": list(MASKING_KINDS),
        "source_files": ["config/security_policies.json", "config/detection_rules.json"],
        "read_only": True,
    }


@router.get("/api/rules")
def rules(request: Request) -> dict:
    """Public rule catalogue (patterns themselves stay server-side)."""
    catalogue = [rule.public_dict() for rule in request.app.state.scanner.detector.rules]
    return {"count": len(catalogue), "rules": catalogue}


@router.get("/api/samples")
def samples(request: Request) -> dict:
    """Synthetic sample prompts used by the dashboard playground."""
    data = request.app.state.samples
    return {"count": len(data), "samples": data}


@router.get("/api/evaluate")
def run_evaluation(request: Request) -> dict:
    """Run the labeled synthetic dataset through the engine (no audit writes)."""
    settings = request.app.state.settings
    try:
        return evaluate(request.app.state.scanner, settings.dataset_path)
    except (ValueError, OSError) as exc:
        # Dataset problems are operator errors: log the detail, return a
        # clean structured 500 (AUD-26).
        logger.error("Evaluation failed: %s", exc)
        raise HTTPException(
            status_code=500,
            detail="Evaluation dataset is unavailable or invalid; see server logs.",
        ) from exc
