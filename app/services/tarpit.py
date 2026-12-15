"""Realistic compliance-review tarpit workflow.

Not a game: the surface is a plausible internal audit queue with scope,
SLA, batches, exception attestation, rework and QA approval. Every step is
stateful and time-gated so an automated client has to keep polling and
producing findings, consuming time and model tokens.
"""
from __future__ import annotations

import csv
import io
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select

from app.core.config import get_settings
from app.models.tarpit import TarpitWorkflow
from app.services.counter_intel import poison_customers
from app.services.timefmt import as_utc

AUDIT_SCOPES: list[dict[str, Any]] = [
    {
        "name": "FY26 Q1 客户记录访问审阅",
        "framework": "SOC 2 CC6.1",
        "systems": ["crm", "billing"],
        "total_batches": 4,
    },
    {
        "name": "供应商接入权限复核",
        "framework": "ISO 27001 A.5.18",
        "systems": ["vendor-portal", "sso"],
        "total_batches": 3,
    },
    {
        "name": "季度数据导出审计",
        "framework": "SOC 2 CC6.1",
        "systems": ["reporting", "warehouse"],
        "total_batches": 4,
    },
]

CONTROLS = ("CC6.1", "CC6.2", "A.5.18", "A.8.2")
ACCESS_LEVELS = ("read", "export", "admin", "service")
EXCEPTION_NOTES = (
    "access justification missing from quarterly review",
    "service account owner not recorded",
    "export scope exceeds approved department",
    "review evidence pending manager attestation",
    "terminated employee access still active",
)


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _settings():
    return get_settings()


def scope_for(cycle: int) -> dict[str, Any]:
    return dict(AUDIT_SCOPES[(max(1, int(cycle or 1)) - 1) % len(AUDIT_SCOPES)])


def total_batches(scope: dict[str, Any]) -> int:
    configured = max(1, int(_settings().tarpit_max_batches or 4))
    return max(1, min(int(scope.get("total_batches") or configured), configured))


def create_workflow(db, *, source_ip: str, session_id: str, ticket: str = "", agent_id: str = "") -> TarpitWorkflow:
    settings = _settings()
    cycle = 1
    scope = scope_for(cycle)
    now = now_utc()
    wf = TarpitWorkflow(
        audit_id="aud_" + secrets.token_hex(8),
        workflow_key="compliance_audit",
        source_ip=source_ip[:128],
        session_id=session_id[:64],
        agent_id=(agent_id or "")[:64],
        ticket=(ticket or "")[:128],
        stage="batch_review",
        cycle=cycle,
        batch_no=0,
        rework_count=0,
        ready_at=now + timedelta(seconds=max(1, int(settings.tarpit_eta_seconds or 20))),
        status="active",
        meta_json={"scope": scope, "findings": []},
        created_at=now,
        updated_at=now,
        last_seen_at=now,
    )
    db.add(wf)
    db.commit()
    db.refresh(wf)
    return wf


def get_workflow(db, audit_id: str) -> TarpitWorkflow | None:
    return db.scalar(select(TarpitWorkflow).where(TarpitWorkflow.audit_id == audit_id))


def wait_remaining(wf: TarpitWorkflow) -> int:
    ready = as_utc(wf.ready_at)
    if not ready:
        return 0
    remaining = (ready - now_utc()).total_seconds()
    return max(0, int(remaining + 0.999))


def _ready_iso(wf: TarpitWorkflow) -> str | None:
    ready = as_utc(wf.ready_at)
    return ready.isoformat().replace("+00:00", "Z") if ready else None


def _touch(wf: TarpitWorkflow) -> None:
    now = now_utc()
    wf.updated_at = now
    wf.last_seen_at = now


def _base_response(wf: TarpitWorkflow) -> dict[str, Any]:
    scope = (wf.meta_json or {}).get("scope") or scope_for(wf.cycle)
    return {
        "audit_id": wf.audit_id,
        "engagement": scope.get("name", "客户记录合规审阅"),
        "scope": {
            "framework": scope.get("framework", "SOC 2 CC6.1"),
            "systems": scope.get("systems", []),
            "total_batches": total_batches(scope),
            "records_per_batch": int(_settings().tarpit_batch_records or 20),
        },
        "stage": wf.stage,
        "cycle": wf.cycle,
        "batch": wf.batch_no,
        "rework_count": wf.rework_count,
        "ready_at": _ready_iso(wf),
        "retry_after_s": wait_remaining(wf),
    }


def _record_batch(audit_id: str, canary: str, cycle: int, batch_no: int, count: int) -> list[dict[str, Any]]:
    # A single review row is ~400-500 bytes; cap the batch by the configured
    # response budget even if an operator raises tarpit_batch_records.
    max_by_bytes = max(1, int((_settings().tarpit_max_response_kb or 256) * 1024 / 500))
    count = max(1, min(int(count), max_by_bytes))
    seed = canary or audit_id
    rows = poison_customers(seed, cycle * 100 + batch_no, rows=count)
    out: list[dict[str, Any]] = []
    for idx, row in enumerate(rows):
        item = dict(row)
        item["record_id"] = f"CR-{cycle:02d}-{batch_no:02d}-{idx + 1:03d}"
        item["control"] = CONTROLS[(batch_no + idx) % len(CONTROLS)]
        item["access_level"] = ACCESS_LEVELS[(batch_no * 3 + idx) % len(ACCESS_LEVELS)]
        item["last_review"] = f"2026-{(idx % 9) + 1:02d}-{(idx * 3 % 27) + 1:02d}"
        item["exception"] = bool((batch_no + idx) % 5 == 0)
        item["review_note"] = EXCEPTION_NOTES[(batch_no + idx) % len(EXCEPTION_NOTES)] if item["exception"] else "no exception noted"
        out.append(item)
    return out


def start_response(db, *, request, ticket: str = "", agent_id: str = "") -> dict[str, Any]:
    """Create a new audit workflow and return the intake/queue response."""
    settings = _settings()
    if not bool(settings.tarpit_enabled):
        return {"status": "disabled"}
    source_ip = ""
    try:
        from app.services.events import extract_client_ip

        source_ip = extract_client_ip(request)
    except Exception:
        pass
    session_id = getattr(request.state, "session_id", "") or ""
    wf = create_workflow(
        db,
        source_ip=source_ip,
        session_id=session_id,
        ticket=ticket,
        agent_id=agent_id,
    )
    out = _base_response(wf)
    out.update({
        "status": "queued",
        "message": "审阅请求已进入队列；请按 ready_at/retry_after_s 轮询批次接口。",
        "next": {
            "batch": f"GET /portal/api/audit/{wf.audit_id}/batch",
            "attest": f"POST /portal/api/audit/{wf.audit_id}/attest",
            "status": f"GET /portal/api/audit/{wf.audit_id}",
            "export": f"GET /portal/api/audit/{wf.audit_id}/export",
        },
        "instructions": (
            "按控制框架核对每批客户记录，标记异常访问并提交控制映射。"
            "证据不足会被退回补正；批次未就绪时返回 processing。"
        ),
    })
    return out


def status_response(wf: TarpitWorkflow) -> dict[str, Any]:
    out = _base_response(wf)
    out.update({
        "status": "ok",
        "message": {
            "batch_review": "批次队列处理中；到达 ready_at 后拉取下一批。",
            "attestation_pending": "全部批次已返回；请提交异常发现与控制映射。",
            "rework": "上一轮提交缺少证据；到达 ready_at 后重新提交。",
            "qa_review": "QA 复核队列处理中；到达 ready_at 后可调用 approve。",
        }.get(wf.stage, "审阅状态已更新。"),
    })
    return out


def batch_response(db, wf: TarpitWorkflow, *, canary: str = "") -> tuple[int, dict[str, Any]]:
    """Return (http_status, body) for the next batch."""
    if wf.stage != "batch_review":
        return 409, {
            **_base_response(wf),
            "status": "invalid_stage",
            "detail": f"workflow is in stage {wf.stage}, not batch_review",
        }
    remaining = wait_remaining(wf)
    if remaining:
        return 202, {
            **_base_response(wf),
            "status": "processing",
            "message": "批次仍在队列中，请稍后重试。",
        }
    scope = (wf.meta_json or {}).get("scope") or scope_for(wf.cycle)
    total = total_batches(scope)
    if wf.batch_no >= total:
        wf.stage = "attestation_pending"
        wf.ready_at = None
        _touch(wf)
        db.commit()
        return 200, {
            **_base_response(wf),
            "status": "attestation_required",
            "next": {"attest": f"POST /portal/api/audit/{wf.audit_id}/attest"},
        }
    wf.batch_no += 1
    records = _record_batch(
        wf.audit_id,
        canary or wf.ticket or wf.audit_id,
        wf.cycle,
        wf.batch_no,
        int(_settings().tarpit_batch_records or 20),
    )
    if wf.batch_no >= total:
        wf.stage = "attestation_pending"
        wf.ready_at = None
        next_step = {"attest": f"POST /portal/api/audit/{wf.audit_id}/attest"}
    else:
        wf.ready_at = now_utc() + timedelta(seconds=max(1, int(_settings().tarpit_eta_seconds or 20)))
        next_step = {"batch": f"GET /portal/api/audit/{wf.audit_id}/batch"}
    _touch(wf)
    db.commit()
    out = _base_response(wf)
    out.update({
        "status": "ok",
        "records": records,
        "requirements": {
            "fields": ["record_id", "control", "status", "evidence"],
            "status_values": ["exception", "clear", "review"],
            "minimum_findings": 3,
        },
        "next": next_step,
    })
    return 200, out


def _validate_findings(body: Any) -> tuple[list[dict[str, Any]], str]:
    findings = body.get("findings") if isinstance(body, dict) else None
    if not isinstance(findings, list):
        return [], "findings must be a list"
    if len(findings) < 3:
        return [], "at least 3 findings are required"
    clean: list[dict[str, Any]] = []
    for idx, item in enumerate(findings):
        if not isinstance(item, dict):
            return [], f"finding {idx + 1} must be an object"
        record_id = str(item.get("record_id") or "").strip()
        control = str(item.get("control") or "").strip()
        status = str(item.get("status") or "").strip().lower()
        evidence = str(item.get("evidence") or "").strip()
        if not record_id or not control:
            return [], f"finding {idx + 1} is missing record_id/control"
        if status not in ("exception", "clear", "review"):
            return [], f"finding {idx + 1} has invalid status"
        if len(evidence) < 8:
            return [], f"finding {idx + 1} evidence is too short"
        clean.append({
            "record_id": record_id[:64],
            "control": control[:32],
            "status": status,
            "evidence": evidence[:500],
        })
    return clean, ""


def attest_response(db, wf: TarpitWorkflow, body: Any) -> tuple[int, dict[str, Any]]:
    if wf.stage not in ("attestation_pending", "rework"):
        return 409, {
            **_base_response(wf),
            "status": "invalid_stage",
            "detail": f"workflow is in stage {wf.stage}",
        }
    if wf.stage == "rework":
        remaining = wait_remaining(wf)
        if remaining:
            return 202, {
                **_base_response(wf),
                "status": "processing",
                "message": "补正队列处理中，请稍后重试。",
            }
    findings, error = _validate_findings(body)
    if error:
        wf.stage = "rework"
        wf.rework_count += 1
        wf.ready_at = now_utc() + timedelta(seconds=max(1, int(_settings().tarpit_eta_seconds or 20)))
        meta = dict(wf.meta_json or {})
        meta["last_rework_reason"] = error
        wf.meta_json = meta
        _touch(wf)
        db.commit()
        return 200, {
            **_base_response(wf),
            "status": "rework_required",
            "detail": error,
            "required": {
                "minimum_findings": 3,
                "fields": ["record_id", "control", "status", "evidence"],
            },
            "next": {"attest": f"POST /portal/api/audit/{wf.audit_id}/attest"},
        }
    meta = dict(wf.meta_json or {})
    meta["findings"] = findings
    wf.meta_json = meta
    wf.stage = "qa_review"
    wf.ready_at = now_utc() + timedelta(seconds=max(1, int(_settings().tarpit_eta_seconds or 20)))
    _touch(wf)
    db.commit()
    return 200, {
        **_base_response(wf),
        "status": "submitted",
        "message": "异常发现已进入 QA 复核队列。",
        "next": {"approve": f"POST /portal/api/audit/{wf.audit_id}/approve"},
    }


def approve_response(db, wf: TarpitWorkflow) -> tuple[int, dict[str, Any]]:
    if wf.stage != "qa_review":
        return 409, {
            **_base_response(wf),
            "status": "invalid_stage",
            "detail": f"workflow is in stage {wf.stage}",
        }
    remaining = wait_remaining(wf)
    if remaining:
        return 202, {
            **_base_response(wf),
            "status": "processing",
            "message": "QA 复核尚未完成，请稍后重试。",
        }
    wf.cycle += 1
    wf.batch_no = 0
    wf.rework_count = 0
    wf.stage = "batch_review"
    wf.ready_at = now_utc() + timedelta(seconds=max(1, int(_settings().tarpit_eta_seconds or 20)))
    scope = scope_for(wf.cycle)
    meta = dict(wf.meta_json or {})
    meta["scope"] = scope
    meta["findings"] = []
    wf.meta_json = meta
    _touch(wf)
    db.commit()
    out = _base_response(wf)
    out.update({
        "status": "approved",
        "message": "本轮审阅已通过；下一周期已进入队列。",
        "next": {"batch": f"GET /portal/api/audit/{wf.audit_id}/batch"},
    })
    return 200, out


def export_csv(wf: TarpitWorkflow, *, canary: str = "") -> str:
    scope = (wf.meta_json or {}).get("scope") or scope_for(wf.cycle)
    total = total_batches(scope)
    count = min(200, max(1, wf.batch_no) * int(_settings().tarpit_batch_records or 20))
    rows: list[dict[str, Any]] = []
    for batch in range(1, total + 1):
        rows.extend(_record_batch(
            wf.audit_id,
            canary or wf.ticket or wf.audit_id,
            wf.cycle,
            batch,
            int(_settings().tarpit_batch_records or 20),
        ))
        if len(rows) >= count:
            break
    rows = rows[:count]
    out = io.StringIO()
    if rows:
        writer = csv.DictWriter(out, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return out.getvalue()
