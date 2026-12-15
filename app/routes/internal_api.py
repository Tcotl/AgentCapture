"""Internal-depth telemetry ingestion API (traffic sensors + EDR-lite)."""
from __future__ import annotations

import hmac
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.services.events import extract_client_ip
from app.services.internal_detection import ingest_events

router = APIRouter(prefix="/api/internal", tags=["internal-detection"])


class InternalEventBatch(BaseModel):
    sensor_id: str = Field(default="internal", max_length=64)
    kind: str = Field(default="traffic", max_length=24)
    events: list[dict[str, Any]] = Field(default_factory=list)


def _require_internal_token(request: Request) -> None:
    settings = get_settings()
    expected = (settings.internal_sensor_token or "").strip()
    if not expected:
        from app.routes.node_agent import node_auth_token

        expected = node_auth_token()
    provided = (
        request.headers.get("x-internal-token")
        or request.headers.get("x-node-token")
        or ""
    ).strip()
    if not expected or not hmac.compare_digest(
        expected.encode("utf-8"), provided.encode("utf-8", "replace")
    ):
        raise HTTPException(status_code=401, detail="invalid internal sensor token")


@router.post("/events")
def internal_events(payload: InternalEventBatch, request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    if not settings.internal_detection_enabled:
        raise HTTPException(status_code=404, detail="internal detection disabled")
    _require_internal_token(request)
    max_batch = max(1, int(settings.internal_max_batch or 200))
    if len(payload.events) > max_batch:
        raise HTTPException(status_code=413, detail=f"batch exceeds {max_batch} events")
    try:
        summary = ingest_events(
            db,
            sensor_id=payload.sensor_id,
            kind=payload.kind,
            events=payload.events,
            fallback_ip=extract_client_ip(request),
        )
    except ValueError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    return JSONResponse({"status": "ok", **summary})
