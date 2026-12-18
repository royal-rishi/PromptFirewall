"""Versioned developer API (/api/v1) + Mode B gateway.

Machine-to-machine surface authenticated by application API keys.
Organization and application identity are derived from the key, never
from client-supplied IDs. Responses carry a request ID and use the
platform error shape ({"error": …}).
"""

from __future__ import annotations

import time
import uuid

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select

from app.platform import services
from app.platform.deps import api_key_context
from app.platform.gateway import ollama_chat
from app.platform.models import Application, FeatureFlag
from app.platform.scan_service import scan_with_policy
from app.security.input_validator import ValidationError

router = APIRouter(prefix="/api/v1", tags=["platform-v1"])


def _request_id() -> str:
    return uuid.uuid4().hex[:16]


def _scan_response(outcome, *, event_id: str, processing_ms: float) -> dict:
    result = outcome.result
    return {
        "scan_id": event_id,
        "request_id": _request_id(),
        "decision": result.decision.action,
        "risk_score": result.risk.score,
        "risk_level": result.risk.severity,
        "threat_categories": sorted({f.category for f in result.findings}),
        "findings": [f.to_dict() for f in result.findings],
        "sensitive_findings": [s.to_dict() for s in result.sensitive],
        "reasons": result.decision.reasons,
        "sanitized_text": result.processed_text,
        "policy_version": outcome.policy_version,
        "processing_ms": round(processing_ms, 2),
    }


def _rate_limit(request: Request, key_id: str, org_id: str, app_id: str) -> None:
    limiter = request.app.state.rate_limiter
    client = request.client.host if request.client else "unknown"
    if limiter.allow(f"key:{key_id}") and limiter.allow(f"ip:{client}"):
        return
    platform = request.app.state.platform
    with platform.session() as session:
        services.record_usage(
            session, org_id=org_id, app_id=app_id, key_id=key_id,
            kind="rate_limited", status_code=429,
        )
        session.commit()
    raise services.PlatformError(429, "Rate limit exceeded. Slow down and retry.")


def _do_scan(request: Request, ctx, *, text: str, direction: str, kind: str = "scan"):
    key, app, org = ctx
    if "scan" not in (key.scopes or []):
        raise services.PlatformError(403, "This API key does not have the scan scope.")
    _rate_limit(request, key.id, org.id, app.id)
    platform = request.app.state.platform
    settings = request.app.state.settings
    started = time.perf_counter()
    with platform.session() as session:
        db_org = session.get(type(org), org.id)
        db_app = session.get(Application, app.id)
        services.check_quota(session, db_org, kind)
        config, version = services.resolve_app_policy(session, db_app)
        try:
            outcome = scan_with_policy(
                request.app.state.scanner.detector, text,
                direction=direction, config=config, policy_version=version,
                max_text=settings.max_text,
            )
        except ValidationError as exc:
            raise services.PlatformError(422, str(exc)) from None
        processing_ms = (time.perf_counter() - started) * 1000
        event = services.record_platform_event(
            session, org_id=org.id, app_id=app.id, key_id=key.id,
            outcome=outcome, direction=direction, processing_ms=processing_ms,
            source="gateway" if kind == "gateway" else "api",
        )
        services.record_usage(
            session, org_id=org.id, app_id=app.id, key_id=key.id, kind=kind
        )
        session.commit()
        return outcome, event.id, processing_ms


@router.get("/health")
def health(request: Request):
    platform = request.app.state.platform
    ok = platform.health()
    return JSONResponse(
        status_code=200 if ok else 503,
        content={"status": "ok" if ok else "degraded", "request_id": _request_id()},
    )


@router.post("/scan")
def scan(request: Request, body: dict, ctx=Depends(api_key_context)):
    direction = str(body.get("direction", "input"))
    if direction not in ("input", "output"):
        raise services.PlatformError(422, "Direction must be input or output.")
    outcome, event_id, ms = _do_scan(
        request, ctx, text=str(body.get("text", "")), direction=direction
    )
    return _scan_response(outcome, event_id=event_id, processing_ms=ms)


@router.post("/scan/input")
def scan_input(request: Request, body: dict, ctx=Depends(api_key_context)):
    outcome, event_id, ms = _do_scan(
        request, ctx, text=str(body.get("text", "")), direction="input"
    )
    return _scan_response(outcome, event_id=event_id, processing_ms=ms)


@router.post("/scan/output")
def scan_output(request: Request, body: dict, ctx=Depends(api_key_context)):
    outcome, event_id, ms = _do_scan(
        request, ctx, text=str(body.get("text", "")), direction="output"
    )
    return _scan_response(outcome, event_id=event_id, processing_ms=ms)


@router.get("/applications")
def applications(request: Request, ctx=Depends(api_key_context)):
    key, app, org = ctx
    return {
        "request_id": _request_id(),
        "application": {
            "id": app.id, "name": app.name, "environment": app.environment,
            "integration_mode": app.integration_mode, "status": app.status,
        },
        "organization": {"id": org.id, "name": org.name},
    }


@router.get("/events")
def events(request: Request, ctx=Depends(api_key_context)):
    key, app, org = ctx
    platform = request.app.state.platform
    with platform.session() as session:
        from app.platform.models import SecurityEvent

        rows = session.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.application_id == app.id)
            .order_by(SecurityEvent.created_at.desc())
            .limit(50)
        ).all()
        return {
            "request_id": _request_id(),
            "events": [
                {
                    "id": e.id, "direction": e.direction, "score": e.score,
                    "severity": e.severity, "action": e.action,
                    "categories": e.categories,
                    "created_at": services.aware(e.created_at).isoformat() if e.created_at else None,
                }
                for e in rows
            ],
        }


@router.post("/gateway/chat/completions")
async def gateway_chat(request: Request, body: dict, ctx=Depends(api_key_context)):
    """Mode B: scan input -> provider -> scan output. Fail-closed."""
    key, app, org = ctx
    settings = request.app.state.settings
    platform = request.app.state.platform
    with platform.session() as session:
        flag = session.scalar(select(FeatureFlag).where(FeatureFlag.key == "gateway"))
        flag_on = bool(flag and flag.enabled)
    if not settings.gateway_enabled or not flag_on:
        raise services.PlatformError(
            503, "The managed gateway is disabled (feature flag off)."
        )
    if "gateway" not in (key.scopes or []):
        raise services.PlatformError(403, "This API key does not have the gateway scope.")
    if app.integration_mode != "gateway":
        raise services.PlatformError(403, "This application is not in gateway integration mode.")

    messages = body.get("messages")
    if not isinstance(messages, list) or not messages:
        raise services.PlatformError(422, "messages must be a non-empty list.")
    clean_messages: list[dict] = []
    for item in messages[:20]:
        if not isinstance(item, dict):
            raise services.PlatformError(422, "Each message must be an object.")
        role = str(item.get("role", "user"))
        if role not in ("system", "user", "assistant"):
            raise services.PlatformError(422, "Message role must be system, user or assistant.")
        clean_messages.append({"role": role, "content": str(item.get("content", ""))})

    # 1) Scan every user/system input message; prevented content never forwards.
    sanitized_messages: list[dict] = []
    last_outcome = None
    for message in clean_messages:
        if message["role"] == "assistant":
            sanitized_messages.append(message)
            continue
        outcome, _event_id, _ms = _do_scan(
            request, ctx, text=message["content"], direction="input", kind="gateway"
        )
        last_outcome = outcome
        if not outcome.result.decision.proceeds:
            return JSONResponse(
                status_code=403,
                content={
                    "error": "Request prevented by PromptFirewall policy.",
                    "request_id": _request_id(),
                    "decision": outcome.result.decision.action,
                    "risk_score": outcome.result.risk.score,
                    "risk_level": outcome.result.risk.severity,
                    "threat_categories": sorted({f.category for f in outcome.result.findings}),
                },
            )
        sanitized_messages.append(
            {"role": message["role"], "content": outcome.result.processed_text or ""}
        )

    # 2) Forward to the configured provider (allowlisted local Ollama).
    model = str(body.get("model") or settings.gateway_model)
    provider_text = await ollama_chat(
        base_url=settings.ollama_url, model=model, messages=sanitized_messages,
        timeout_seconds=settings.gateway_timeout_seconds,
    )

    # 3) Scan the provider output before delivery.
    outcome, event_id, ms = _do_scan(
        request, ctx, text=provider_text, direction="output", kind="gateway"
    )
    if not outcome.result.decision.proceeds:
        return JSONResponse(
            status_code=403,
            content={
                "error": "Provider response prevented by PromptFirewall policy.",
                "request_id": _request_id(),
                "decision": outcome.result.decision.action,
                "risk_score": outcome.result.risk.score,
                "risk_level": outcome.result.risk.severity,
            },
        )
    return {
        "request_id": _request_id(),
        "scan_id": event_id,
        "model": model,
        "provider": "ollama (local, experimental)",
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": outcome.result.processed_text or "",
                }
            }
        ],
        "input_decision": last_outcome.result.decision.action if last_outcome else "allow",
        "output_decision": outcome.result.decision.action,
        "processing_ms": round(ms, 2),
    }
