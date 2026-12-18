"""Demo endpoints: synthetic assistant + v2.0.0 demo controls.

- ``POST /api/demo`` — run the synthetic assistant behind the firewall.
- ``POST /api/demo/simulate`` — replay the 8-act scenario server-side.
- ``POST /api/demo/seed`` — seed synthetic audit events.
- ``POST /api/demo/reset`` — clear local audit events (confirm-gated).

All POSTs pass the same middleware protections as every other route
(body cap, JSON-only, origin + host checks, security headers).
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.schemas import DemoRequest, EmptyRequest, ResetRequest
from app.security.input_validator import ValidationError

router = APIRouter(tags=["demo"])


@router.post("/api/demo")
def run_demo(payload: DemoRequest, request: Request) -> dict:
    """Fail-closed demo: flag/hold/block never reach the assistant."""
    try:
        result = request.app.state.demo_service.run(payload.text)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return result.to_dict()


@router.post("/api/demo/simulate")
def simulate(_payload: EmptyRequest, request: Request) -> dict:
    """Run the 8-act synthetic scenario; returns ordered act results."""
    return request.app.state.demo_control.simulate()


@router.post("/api/demo/seed")
def seed(_payload: EmptyRequest, request: Request) -> dict:
    """Seed synthetic demo events; returns how many were added."""
    return request.app.state.demo_control.seed()


@router.post("/api/demo/reset")
def reset(payload: ResetRequest, request: Request) -> dict:
    """Clear local audit events. Requires {"confirm": true}."""
    if payload.confirm is not True:
        raise HTTPException(
            status_code=422,
            detail="Reset requires an explicit confirmation: {\"confirm\": true}.",
        )
    return request.app.state.demo_control.reset()
