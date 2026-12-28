"""Community WAF log/event ingest API.

WAFs and log shippers post structured events to ``POST /api/waf/events``.
The adapter normalizes vendor fields, records them as AgentCapture events and
turns repeated login failures into an Edge steer/block entry for the same IP.
"""
from __future__ import annotations

import hmac
import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.services.waf_integrations import (
    ADAPTERS,
    get_waf_settings,
    ingest_events,
)

router = APIRouter(prefix="/api/waf", tags=["waf-integrations"])


class WafEventPayload(BaseModel):
    adapter: str = Field(default="generic", max_length=32)
    events: list[dict[str, Any] | str] = Field(default_factory=list)
    event: dict[str, Any] | str | None = None
    syslog: list[str] = Field(default_factory=list)
    dry_run: bool = False


def _require_waf_token(request: Request) -> None:
    settings = get_settings()
    expected = (settings.waf_ingest_token or "").strip()
    if not expected:
        from app.routes.node_agent import node_auth_token

        expected = node_auth_token()
    provided = (
        request.headers.get("x-waf-token")
        or request.headers.get("x-edge-token")
        or request.headers.get("x-node-token")
        or ""
    ).strip()
    if not expected or not hmac.compare_digest(
        expected.encode("utf-8"), provided.encode("utf-8", "replace")
    ):
        raise HTTPException(status_code=401, detail="invalid waf ingest token")


@router.post("/events")
def waf_events(payload: WafEventPayload, request: Request, db: Session = Depends(get_db)):  # noqa: B008
    waf_cfg = get_waf_settings(db)
    if not waf_cfg["enabled"]:
        raise HTTPException(status_code=404, detail="waf ingest disabled")
    _require_waf_token(request)
    adapter = (payload.adapter or "generic").strip().lower()
    if adapter not in ADAPTERS:
        raise HTTPException(status_code=422, detail=f"unknown waf adapter: {adapter}")

    items: list[Any] = []
    if payload.event is not None:
        items.append(payload.event)
    items.extend(payload.events or [])
    for line in payload.syslog or []:
        text = (line or "").strip()
        if not text:
            continue
        try:
            parsed = json.loads(text)
            items.append(parsed if isinstance(parsed, (dict, str)) else {"value": parsed})
        except (TypeError, ValueError):
            items.append({"message": text[:4000]})

    max_batch = max(1, int(waf_cfg.get("max_batch") or get_settings().waf_max_batch or 200))
    if len(items) > max_batch:
        raise HTTPException(status_code=413, detail=f"batch exceeds {max_batch} events")
    if not items:
        raise HTTPException(status_code=422, detail="no events provided")

    try:
        summary = ingest_events(db, adapter, items, dry_run=bool(payload.dry_run))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return JSONResponse({"status": "ok", **summary})
