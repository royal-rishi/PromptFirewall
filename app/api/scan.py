"""Scan endpoints: single input, output, and batch scanning."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from app.schemas import BatchScanRequest, ScanRequest
from app.security.input_validator import ValidationError

router = APIRouter(tags=["scan"])


def _scan_or_422(request: Request, text: str, direction: str) -> dict:
    scanner = request.app.state.scanner
    try:
        result = scanner.scan(text, direction=direction)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return result.to_dict()


@router.post("/api/scan")
def scan_input(payload: ScanRequest, request: Request) -> dict:
    """Scan one user prompt (input direction)."""
    return _scan_or_422(request, payload.text, "input")


@router.post("/api/scan/output")
def scan_output(payload: ScanRequest, request: Request) -> dict:
    """Scan one model/app output before display (output direction)."""
    return _scan_or_422(request, payload.text, "output")


def _batch_item_text(item: object) -> str:
    """Extract and shape-validate one batch item's text (AUD-09).

    Shape/type problems raise ValidationError so the batch endpoint can
    report them per item; content validation (blank/overlong/controls)
    happens in Scanner.scan via the same error type.
    """
    if not isinstance(item, dict):
        raise ValidationError("Item must be an object with a 'text' field.")
    extra = sorted(set(item) - {"text"})
    if extra:
        raise ValidationError(f"Unknown field(s) in item: {extra}.")
    if "text" not in item:
        raise ValidationError("Item field 'text' is required.")
    text = item["text"]
    if not isinstance(text, str):
        raise ValidationError("Item field 'text' must be a string.")
    return text


@router.post("/api/scan/batch")
def scan_batch(payload: BatchScanRequest, request: Request) -> dict:
    """Scan up to 20 prompts; each item is validated independently."""
    results = []
    for index, item in enumerate(payload.items):
        try:
            result = request.app.state.scanner.scan(
                _batch_item_text(item), direction="input"
            )
            results.append({"index": index, "ok": True, "result": result.to_dict()})
        except ValidationError as exc:
            results.append({"index": index, "ok": False, "error": str(exc)})
    return {"count": len(results), "results": results}
