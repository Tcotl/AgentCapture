"""SOC Bridge ingest API: multi-source alerts/logs into correlated incidents."""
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
from app.services.soc_service import ingest_events

router = APIRouter(prefix="/api/soc", tags=["soc-bridge"])


class SocIngestPayload(BaseModel):
    source_system: str = Field(default="unknown", max_length=64)
    format: str = Field(default="generic", max_length=16)
    events: list[dict[str, Any]] = Field(default_factory=list)
    syslog: list[str] = Field(default_factory=list)


def _require_soc_token(request: Request) -> None:
    settings = get_settings()
    expected = (settings.soc_ingest_token or "").strip()
    if not expected:
        from app.routes.node_agent import node_auth_token

        expected = node_auth_token()
    provided = (
        request.headers.get("x-soc-token")
        or request.headers.get("x-node-token")
        or ""
    ).strip()
    if not expected or not hmac.compare_digest(
        expected.encode("utf-8"), provided.encode("utf-8", "replace")
    ):
        raise HTTPException(status_code=401, detail="invalid soc ingest token")


@router.post("/ingest")
def soc_ingest(payload: SocIngestPayload, request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    if not settings.soc_ingest_enabled:
        raise HTTPException(status_code=404, detail="soc ingest disabled")
    _require_soc_token(request)
    if payload.format not in ("generic", "ecs", "ocsf", "syslog"):
        raise HTTPException(status_code=422, detail="unsupported format")
    max_batch = max(1, int(settings.soc_max_batch or 200))
    if len(payload.events) + len(payload.syslog) > max_batch:
        raise HTTPException(status_code=413, detail=f"batch exceeds {max_batch} events")
    try:
        summary = ingest_events(
            db,
            source_system=payload.source_system,
            fmt=payload.format,
            events=payload.events,
            syslog_lines=payload.syslog,
            fallback_ip=extract_client_ip(request),
        )
    except ValueError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    return JSONResponse({"status": "ok", **summary})
