"""Pydantic request/response schemas for the API.

``extra="forbid"`` makes unknown fields a 422 validation error instead
of silently ignoring them — strict contracts catch client bugs and
smuggling attempts early.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(
        ...,
        description="Prompt text to scan (non-blank; length limit enforced "
        "by server configuration, default 8000 chars).",
    )


class BatchScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Items are validated per item in the endpoint (AUD-09) so one bad
    # item returns ok:false instead of failing the whole batch. The
    # wire shape is unchanged: {"items": [{"text": "..."}]}.
    items: list[Any] = Field(..., min_length=1, max_length=20)


class DemoRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(..., description="User message for the synthetic demo assistant.")


class EmptyRequest(BaseModel):
    """Body for parameter-less POST actions (simulate/seed): must be {}."""

    model_config = ConfigDict(extra="forbid")


class ResetRequest(BaseModel):
    """Demo reset requires an explicit confirmation flag (v2.0.0)."""

    model_config = ConfigDict(extra="forbid")

    confirm: bool = Field(
        ..., description="Must be true to clear local demo audit events."
    )
