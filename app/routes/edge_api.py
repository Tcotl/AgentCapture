"""Edge Decision API for gateways, WAF/ADC adapters and Node Agents."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.models.node import Node
from app.services.edge_decision import (
    active_blocklist,
    add_block,
    decide,
    normalize_ip,
    revoke_blocks,
    serialize_block,
)
from app.services.node_runtime import queue_node_task

router = APIRouter(prefix="/api/edge", tags=["edge-decision"])


class EdgeDecisionPayload(BaseModel):
    src_ip: str
    host: str = ""
    path: str = "/"
    query: str = ""
    method: str = "GET"
    ua: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    tls: dict = Field(default_factory=dict)
    flow: dict = Field(default_factory=dict)
    agent_hint: str = ""
    canary_echo: bool = False


class EdgeBlockPayload(BaseModel):
    ip: str
    action: str = "block"
    ttl_s: int | None = Field(default=None, ge=1, le=86400)
    reason: str = "manual"
    rule_id: str = "manual"
    node_name: str = ""


class EdgeUnblockPayload(BaseModel):
    ip: str
    node_name: str = ""


def _require_edge_token(request: Request) -> None:
    from app.routes.node_agent import _token_matches

    provided = request.headers.get("x-edge-token") or request.headers.get("x-node-token")
    if not _token_matches(provided):
        raise HTTPException(status_code=401, detail="invalid edge token")


def _parse_since(value: str | None) -> datetime | None:
    raw = (value or "").strip()
    if not raw:
        return None
    try:
        if raw.isdigit():
            return datetime.fromtimestamp(int(raw), tz=timezone.utc)
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (ValueError, OSError, OverflowError):
        raise HTTPException(status_code=422, detail="invalid since timestamp")


def _node(db: Session, name: str) -> Node | None:
    name = (name or "").strip()
    if not name:
        return None
    return db.scalar(select(Node).where(Node.name == name))


def _queue_edge_task(db: Session, *, node_name: str, task_type: str, payload: dict, notes: str) -> int | None:
    node = _node(db, node_name)
    if not node:
        raise HTTPException(status_code=404, detail="node not found")
    task = queue_node_task(
        db,
        node=node,
        task_type=task_type,
        created_by="edge-api",
        task_payload_json=payload,
        priority=10,
        notes=notes,
    )
    return task.id


@router.post("/decision")
def edge_decision(payload: EdgeDecisionPayload, request: Request, db: Session = Depends(get_db)):
    settings = get_settings()
    if not settings.edge_decision_enabled:
        raise HTTPException(status_code=404, detail="edge decision disabled")
    _require_edge_token(request)
    try:
        return JSONResponse(decide(db, payload.model_dump()))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/blocklist")
def edge_blocklist(request: Request, since: str = "", db: Session = Depends(get_db)):
    _require_edge_token(request)
    entries = active_blocklist(db, since=_parse_since(since))
    return JSONResponse({
        "server_time": datetime.now(timezone.utc).isoformat(),
        "entries": entries,
    })


@router.post("/block")
def edge_block(payload: EdgeBlockPayload, request: Request, db: Session = Depends(get_db)):
    _require_edge_token(request)
    try:
        entry = add_block(
            db,
            ip=payload.ip,
            action=payload.action,
            reason=payload.reason,
            rule_id=payload.rule_id,
            ttl_s=payload.ttl_s,
            created_by="edge-api",
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    task_id = None
    if payload.node_name:
        settings = get_settings()
        if entry.action == "steer":
            task_payload = {
                "ips": [entry.ip],
                "ttl_s": entry.ttl_s,
                "target": settings.edge_steer_target,
                "reason": payload.reason,
            }
            task_type = "steer"
        else:
            task_payload = {"ips": [entry.ip], "ttl_s": entry.ttl_s, "reason": payload.reason}
            task_type = "firewall-block"
        task_id = _queue_edge_task(
            db,
            node_name=payload.node_name,
            task_type=task_type,
            payload=task_payload,
            notes=f"edge {entry.action} {entry.ip}",
        )
    return JSONResponse({"status": "ok", "block": serialize_block(entry), "task_id": task_id})


@router.post("/unblock")
def edge_unblock(payload: EdgeUnblockPayload, request: Request, db: Session = Depends(get_db)):
    _require_edge_token(request)
    try:
        count = revoke_blocks(db, payload.ip)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    task_id = None
    if payload.node_name:
        task_id = _queue_edge_task(
            db,
            node_name=payload.node_name,
            task_type="firewall-unblock",
            payload={"ips": [normalize_ip(payload.ip)]},
            notes=f"edge unblock {payload.ip}",
        )
    return JSONResponse({"status": "ok", "revoked": count, "task_id": task_id})
