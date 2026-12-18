"""Analytics endpoint: dashboard aggregates over audit metadata."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query, Request

router = APIRouter(tags=["analytics"])

_SERIES_RANGES = ("24h", "7d")


@router.get("/api/analytics")
def analytics(request: Request, range: str = Query(default="24h")) -> dict:
    """Totals, action/severity breakdowns, categories, activity series.

    ``range`` (v3.0.0) selects the multi-series activity buckets:
    ``24h`` hourly or ``7d`` daily. All pre-existing keys are returned
    unchanged; ``series``/``series_range`` are additive.
    """
    if range not in _SERIES_RANGES:
        raise HTTPException(status_code=422, detail=f"range must be one of {_SERIES_RANGES}")
    return request.app.state.audit.analytics(series_range=range)
