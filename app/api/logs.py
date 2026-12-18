"""Audit-log endpoints with filters, pagination and detail (metadata only)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request

router = APIRouter(tags=["logs"])

_ACTIONS = ("allow", "mask", "flag", "hold", "block")
_DIRECTIONS = ("input", "output", "demo")
_SEVERITIES = ("low", "medium", "high", "critical")
_RANGES = ("all", "today", "7d")
_SOURCES = ("scan", "demo", "simulate", "seed")
_SORTS = ("created_desc", "created_asc", "score_desc", "score_asc")


@router.get("/api/logs")
def list_logs(
    request: Request,
    action: str | None = Query(default=None),
    direction: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    min_score: int | None = Query(default=None, ge=0, le=100),
    category: str | None = Query(default=None, max_length=64),
    range: str = Query(default="all"),
    source: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=80),
    sort: str = Query(default="created_desc"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict:
    """Return metadata-only audit events, newest first."""
    if action is not None and action not in _ACTIONS:
        raise HTTPException(status_code=422, detail=f"action must be one of {_ACTIONS}")
    if direction is not None and direction not in _DIRECTIONS:
        raise HTTPException(status_code=422, detail=f"direction must be one of {_DIRECTIONS}")
    if severity is not None and severity not in _SEVERITIES:
        raise HTTPException(status_code=422, detail=f"severity must be one of {_SEVERITIES}")
    if range not in _RANGES:
        raise HTTPException(status_code=422, detail=f"range must be one of {_RANGES}")
    if source is not None and source not in _SOURCES:
        raise HTTPException(status_code=422, detail=f"source must be one of {_SOURCES}")
    if sort not in _SORTS:
        raise HTTPException(status_code=422, detail=f"sort must be one of {_SORTS}")
    return request.app.state.audit.list_events(
        action=action,
        direction=direction,
        severity=severity,
        min_score=min_score,
        category=category,
        date_range=range,
        source=source,
        q=q,
        sort=sort,
        limit=limit,
        offset=offset,
    )


@router.get("/api/events/{event_id}")
def get_event(event_id: int, request: Request) -> dict:
    """Return one event's metadata detail (v2.0.0; 404 when absent)."""
    event = request.app.state.audit.get_event(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail=f"Audit event {event_id} not found.")
    return event
