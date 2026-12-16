"""SOC Bridge: multi-source normalization, incident correlation and cases."""
from __future__ import annotations

import re
import secrets
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select

from app.core.config import get_settings
from app.models.event import Event
from app.models.soc import SocIncident, SocRuleCandidate
from app.services.events import create_event
from app.services.timefmt import as_utc

TECHNIQUE_NAMES = {
    "T1053": "Scheduled Task/Job",
    "T1543": "Create or Modify System Process",
    "T1021": "Remote Services",
    "T1078": "Valid Accounts",
    "T1110": "Brute Force",
    "T1059": "Command and Scripting Interpreter",
    "T1027": "Obfuscated Files or Information",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1595": "Active Scanning",
    "T1190": "Exploit Public-Facing Application",
}
_SYSLOG_5424 = re.compile(r"^<(\d+)>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$")
_SYSLOG_3164 = re.compile(r"^<(\d+)>(\w{3}\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+(.*)$")


def _settings():
    return get_settings()


def _str(value: Any, limit: int = 512) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ",".join(_str(v, 128) for v in value[:8])[:limit]
    if isinstance(value, dict):
        return ""
    return str(value).strip()[:limit]


def _severity(value: Any, default: int = 50) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, (int, float)):
        return max(0, min(100, int(value)))
    text = str(value).strip().lower()
    if text.isdigit():
        return max(0, min(100, int(text)))
    return {
        "critical": 95, "严重": 95, "高": 80, "high": 80,
        "medium": 60, "中": 60, "low": 30, "低": 30, "info": 10,
    }.get(text, default)


def _safe_raw(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    for key, value in list(raw.items())[:32]:
        name = str(key)[:64]
        if isinstance(value, str):
            out[name] = value[:1024]
        elif isinstance(value, (int, float, bool)):
            out[name] = value
    return out


def _syslog_severity(pri: int) -> int:
    sev = pri % 8
    return {0: 95, 1: 90, 2: 85, 3: 80, 4: 60, 5: 50, 6: 30, 7: 20}.get(sev, 50)


def parse_syslog(line: str) -> dict[str, Any]:
    line = (line or "").strip()
    m = _SYSLOG_5424.match(line)
    if m:
        pri, _ver, ts, host, _app, _pid, _msgid, msg = m.groups()
        return {
            "ts": ts, "host": host, "message": msg[:2048],
            "severity": _syslog_severity(int(pri)), "category": "syslog",
            "action": "syslog",
        }
    m = _SYSLOG_3164.match(line)
    if m:
        pri, _ts, host, msg = m.groups()
        return {
            "host": host, "message": msg[:2048],
            "severity": _syslog_severity(int(pri)), "category": "syslog",
            "action": "syslog",
        }
    return {"message": line[:2048], "category": "syslog", "action": "syslog", "severity": 50}


def _technique_ids(raw: Any) -> list[str]:
    ids: list[str] = []
    if isinstance(raw, str):
        for item in re.split(r"[,\s]+", raw):
            if item:
                ids.append(item[:32])
    elif isinstance(raw, dict):
        for key in ("id", "technique_id"):
            if raw.get(key):
                ids.append(str(raw[key])[:32])
    elif isinstance(raw, list):
        for item in raw[:8]:
            if isinstance(item, str):
                ids.append(item[:32])
            elif isinstance(item, dict):
                val = item.get("id") or item.get("technique_id")
                if val:
                    ids.append(str(val)[:32])
    return list(dict.fromkeys(ids))


def map_techniques(signals: list[str], category: str, action: str) -> list[dict[str, str]]:
    text = " ".join([*(signals or []), category or "", action or ""]).lower()
    ids: set[str] = set()
    if any(k in text for k in ("persist", "cron", "scheduled", "systemd", "service", "registry", "launchd", "autorun")):
        ids.update({"T1053", "T1543"})
    if any(k in text for k in ("lateral", "smb", "rdp", "ssh", "winrm", "wmi", "dcom", "psexec", "impacket", "remote")):
        ids.update({"T1021", "T1078"})
    if any(k in text for k in ("credential", "login", "auth", "brute", "password")):
        ids.update({"T1078", "T1110"})
    if any(k in text for k in ("command", "powershell", "bash", "shell", "exec", "script")):
        ids.add("T1059")
    if any(k in text for k in ("dns", "tunnel", "exfil", "c2", "beacon")):
        ids.update({"T1071.004", "T1048"})
    if any(k in text for k in ("obfus", "base64", "encoded", "encrypted")):
        ids.add("T1027")
    if any(k in text for k in ("scan", "probe", "recon")):
        ids.add("T1595")
    if any(k in text for k in ("exploit", "rce", "upload", "webshell")):
        ids.add("T1190")
    return [{"id": tid, "name": TECHNIQUE_NAMES.get(tid, tid)} for tid in sorted(ids)]


def normalize_event(raw: dict[str, Any], fmt: str, source_system: str) -> dict[str, Any]:
    fmt = (fmt or "generic").lower()
    raw = raw if isinstance(raw, dict) else {}
    if fmt == "ecs":
        ev = raw.get("event") if isinstance(raw.get("event"), dict) else {}
        source = raw.get("source") if isinstance(raw.get("source"), dict) else {}
        dest = raw.get("destination") if isinstance(raw.get("destination"), dict) else {}
        host = raw.get("host") if isinstance(raw.get("host"), dict) else {}
        user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
        process = raw.get("process") if isinstance(raw.get("process"), dict) else {}
        threat = raw.get("threat") if isinstance(raw.get("threat"), dict) else {}
        tech_raw = threat.get("technique") if isinstance(threat, dict) else []
        rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
        message = raw.get("message") or rule.get("name") or ""
        return {
            "source_system": source_system,
            "format": "ecs",
            "category": _str(ev.get("category") or raw.get("category"), 64),
            "action": _str(ev.get("action") or ev.get("type") or raw.get("action"), 128),
            "severity": _severity(ev.get("severity") or raw.get("severity"), 50),
            "source_ip": _str(source.get("ip"), 128),
            "dest_ip": _str(dest.get("ip"), 128),
            "host": _str(host.get("name") or host.get("hostname"), 255),
            "user": _str(user.get("name"), 128),
            "process": _str(process.get("name"), 255),
            "message": _str(message, 2048),
            "techniques": _technique_ids(tech_raw),
            "raw": _safe_raw(raw),
        }
    if fmt == "ocsf":
        src = raw.get("src_endpoint") if isinstance(raw.get("src_endpoint"), dict) else {}
        dst = raw.get("dst_endpoint") if isinstance(raw.get("dst_endpoint"), dict) else {}
        device = raw.get("device") if isinstance(raw.get("device"), dict) else {}
        actor = raw.get("actor") if isinstance(raw.get("actor"), dict) else {}
        user = actor.get("user") if isinstance(actor.get("user"), dict) else {}
        process = raw.get("process") if isinstance(raw.get("process"), dict) else {}
        finding = raw.get("finding_info") if isinstance(raw.get("finding_info"), dict) else {}
        product = (raw.get("metadata") or {}).get("product") if isinstance(raw.get("metadata"), dict) else {}
        sev_id = raw.get("severity_id")
        sev = {6: 95, 5: 80, 4: 60, 3: 30, 2: 20, 1: 10}.get(
            int(sev_id) if isinstance(sev_id, int) or str(sev_id).isdigit() else 0, 50
        )
        return {
            "source_system": source_system,
            "format": "ocsf",
            "category": _str(raw.get("class_name") or raw.get("class_uid"), 64),
            "action": _str(raw.get("activity_name") or raw.get("activity_id"), 128),
            "severity": _severity(sev, 50),
            "source_ip": _str(src.get("ip"), 128),
            "dest_ip": _str(dst.get("ip"), 128),
            "host": _str(device.get("hostname") or device.get("name"), 255),
            "user": _str(user.get("name"), 128),
            "process": _str(process.get("name"), 255),
            "message": _str(raw.get("message") or finding.get("title"), 2048),
            "techniques": _technique_ids(raw.get("attacks") or raw.get("techniques")),
            "raw": _safe_raw(raw),
        }
    # generic / syslog
    if fmt == "syslog" and isinstance(raw.get("line"), str):
        raw = parse_syslog(raw["line"])
    return {
        "source_system": source_system,
        "format": fmt,
        "category": _str(raw.get("category") or raw.get("event_category") or "generic", 64),
        "action": _str(raw.get("action") or raw.get("event_action") or raw.get("event_type"), 128),
        "severity": _severity(raw.get("severity") or raw.get("risk_score"), 50),
        "source_ip": _str(raw.get("source_ip") or raw.get("src_ip"), 128),
        "dest_ip": _str(raw.get("dest_ip") or raw.get("dst_ip"), 128),
        "host": _str(raw.get("host") or raw.get("hostname"), 255),
        "user": _str(raw.get("user") or raw.get("username"), 128),
        "process": _str(raw.get("process"), 255),
        "message": _str(raw.get("message") or raw.get("summary"), 2048),
        "techniques": _technique_ids(raw.get("techniques") or raw.get("technique")),
        "raw": _safe_raw(raw),
    }


def _entity(norm: dict[str, Any]) -> str:
    for key in ("source_ip", "host", "user"):
        value = str(norm.get(key) or "").strip()
        if value and value != "unknown":
            return f"{key}:{value}"
    return f"source:{norm.get('source_system') or 'unknown'}"


def _find_open_incident(db, entity: str, now: datetime) -> SocIncident | None:
    window = max(1, int(_settings().soc_incident_window_minutes or 1440))
    cutoff = now - timedelta(minutes=window)
    rows = db.scalars(
        select(SocIncident)
        .where(SocIncident.status.in_(["open", "investigating"]), SocIncident.updated_at >= cutoff)
        .order_by(SocIncident.updated_at.desc())
        .limit(100)
    ).all()
    for row in rows:
        if entity in (row.entities_json or []):
            return row
    return None


def _merge_unique(existing: list, additions: list) -> list:
    out = list(existing or [])
    for item in additions or []:
        if item not in out:
            out.append(item)
    return out


def _merge_techniques(existing: list, additions: list) -> list:
    out = list(existing or [])
    have = {item.get("id") for item in out if isinstance(item, dict)}
    for item in additions or []:
        if isinstance(item, dict) and item.get("id") not in have:
            out.append(item)
            have.add(item.get("id"))
    return out


def _attach_incident(db, event: Event, norm: dict[str, Any], techniques: list[dict]) -> tuple[SocIncident, bool]:
    now = datetime.now(timezone.utc)
    entity = _entity(norm)
    incident = _find_open_incident(db, entity, now)
    created = False
    if incident is None:
        title_bits = [norm.get("source_system") or "soc", norm.get("category") or "event"]
        if norm.get("action"):
            title_bits.append(norm["action"])
        incident = SocIncident(
            incident_id="inc_" + secrets.token_hex(6),
            title=" / ".join(title_bits)[:255],
            severity=int(norm.get("severity") or 50),
            status="open",
            assignee="",
            source_systems_json=[norm.get("source_system") or "unknown"],
            entities_json=[entity],
            techniques_json=techniques,
            event_ids_json=[event.id],
            meta_json={
                "summary": norm.get("message") or "",
                "categories": [norm.get("category") or ""],
                "signals": [],
            },
            created_at=now,
            updated_at=now,
        )
        created = True
    else:
        incident.event_ids_json = _merge_unique(incident.event_ids_json or [], [event.id])
        incident.source_systems_json = _merge_unique(
            incident.source_systems_json or [], [norm.get("source_system") or "unknown"]
        )
        incident.entities_json = _merge_unique(incident.entities_json or [], [entity])
        incident.techniques_json = _merge_techniques(incident.techniques_json or [], techniques)
        incident.severity = max(int(incident.severity or 0), int(norm.get("severity") or 50))
        incident.updated_at = now
        meta = dict(incident.meta_json or {})
        meta["categories"] = _merge_unique(meta.get("categories") or [], [norm.get("category") or ""])
        meta["summary"] = meta.get("summary") or norm.get("message") or ""
        incident.meta_json = meta
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident, created


def ingest_events(
    db,
    *,
    source_system: str,
    fmt: str,
    events: list[dict[str, Any]],
    syslog_lines: list[str] | None = None,
    fallback_ip: str = "",
) -> dict[str, Any]:
    settings = _settings()
    source_system = _str(source_system or "unknown", 64) or "unknown"
    items = list(events or [])
    if syslog_lines:
        items.extend({"line": line} for line in syslog_lines if isinstance(line, str))
    max_batch = max(1, int(settings.soc_max_batch or 200))
    if len(items) > max_batch:
        raise ValueError(f"batch exceeds {max_batch} events")
    summary = {"accepted": 0, "incidents_created": 0, "incidents_updated": 0, "incident_ids": []}
    for raw in items:
        if not isinstance(raw, dict):
            continue
        norm = normalize_event(raw, fmt, source_system)
        techniques = map_techniques(
            [norm.get("category") or "", norm.get("action") or ""],
            norm.get("category") or "", norm.get("action") or "",
        )
        for tid in norm.get("techniques") or []:
            if isinstance(tid, str):
                techniques.append({"id": tid[:32], "name": TECHNIQUE_NAMES.get(tid[:32], tid[:32])})
        techniques = _merge_techniques([], techniques)
        signals = [s for s in [norm.get("category"), norm.get("action")] if s]
        event = create_event(
            db,
            site_id=source_system[:64],
            session_id=f"soc:{source_system}"[:64],
            source_ip=norm.get("source_ip") or fallback_ip or "unknown",
            method="EVENT",
            path=f"/soc/{norm.get('category') or 'generic'}/{norm.get('action') or 'event'}"[:512],
            status_code=200,
            event_type="soc_event",
            user_agent=source_system[:2000],
            headers_json={"x-soc-source": source_system},
            payload_json={**norm, "techniques": techniques},
            signals_json=signals,
            risk_score=int(norm.get("severity") or 50),
            decision="observe",
        )
        incident, created = _attach_incident(db, event, norm, techniques)
        summary["accepted"] += 1
        summary["incidents_created" if created else "incidents_updated"] += 1
        if incident.incident_id not in summary["incident_ids"]:
            summary["incident_ids"].append(incident.incident_id)
    return summary


def list_incidents(db, *, status: str = "", limit: int = 100) -> list[SocIncident]:
    stmt = select(SocIncident).order_by(SocIncident.updated_at.desc())
    if status:
        stmt = stmt.where(SocIncident.status == status)
    return list(db.scalars(stmt.limit(max(1, int(limit)))).all())


def get_incident(db, incident_id: str) -> SocIncident | None:
    return db.scalar(select(SocIncident).where(SocIncident.incident_id == incident_id))


def incident_events(db, incident: SocIncident) -> list[Event]:
    ids = [int(x) for x in (incident.event_ids_json or []) if str(x).isdigit()]
    if not ids:
        return []
    rows = db.scalars(select(Event).where(Event.id.in_(ids)).order_by(Event.created_at.asc())).all()
    by_id = {row.id: row for row in rows}
    return [by_id[i] for i in ids if i in by_id]


def incident_stats(db) -> dict[str, int]:
    rows = db.scalars(select(SocIncident)).all()
    counts = Counter(row.status for row in rows)
    candidates = db.scalars(
        select(SocRuleCandidate).where(SocRuleCandidate.status == "candidate")
    ).all()
    return {
        "total": len(rows),
        "open": counts.get("open", 0),
        "investigating": counts.get("investigating", 0),
        "confirmed": counts.get("confirmed", 0),
        "false_positive": counts.get("false_positive", 0),
        "high": sum(1 for row in rows if (row.severity or 0) >= 80),
        "candidates": len(candidates),
    }


def analyze_incident(db, incident: SocIncident) -> dict[str, Any]:
    events = incident_events(db, incident)
    techniques = incident.techniques_json or []
    signals = Counter()
    for event in events:
        for sig in event.signals_json or []:
            signals[str(sig)] += 1
    tech_ids = [t.get("id") for t in techniques if isinstance(t, dict) and t.get("id")]
    has_persist = any(tid in ("T1053", "T1543") for tid in tech_ids)
    has_lateral = any(tid in ("T1021", "T1047", "T1078") for tid in tech_ids)
    has_covert = any(tid in ("T1071.004", "T1048", "T1027") for tid in tech_ids)
    from app.services.i18n import current_lang

    en = current_lang() == "en"
    hypotheses: list[str] = []
    if has_persist and has_lateral:
        hypotheses.append(
            "Persistence then lateral movement: the attacker may have established a foothold and is pivoting."
            if en
            else "持久化后横向移动：攻击者可能已在内网建立驻留并尝试跳板。"
        )
    elif has_lateral:
        hypotheses.append(
            "Lateral movement: remote service access or credential reuse detected."
            if en
            else "横向移动：检测到远程服务访问或凭证复用。"
        )
    elif has_persist:
        hypotheses.append(
            "Persistence: scheduled task, service or autostart change detected."
            if en
            else "持久化：检测到计划任务、服务或自启动项变更。"
        )
    elif has_covert:
        hypotheses.append(
            "Covert channel: suspicious DNS/encrypted/encoded egress activity detected."
            if en
            else "隐蔽通道：检测到 DNS/加密/编码执行等可疑外联特征。"
        )
    else:
        hypotheses.append(
            "More context is needed to confirm the attack chain."
            if en
            else "需要更多上下文关联以确认攻击链。"
        )
    next_steps = []
    if has_persist:
        next_steps.append(
            "Inspect cron/systemd/service/registry/launchd persistence on affected hosts."
            if en
            else "检查受影响主机的 cron/systemd/service/registry/launchd 持久化项。"
        )
    if has_lateral:
        next_steps.append(
            "Verify logins, SMB/RDP/SSH/WMI and credential reuse between source and target hosts."
            if en
            else "核查源主机与目标主机间的登录、SMB/RDP/SSH/WMI 与凭证复用。"
        )
    if has_covert:
        next_steps.append(
            "Review DNS/TLS egress, proxy logs and outbound traffic."
            if en
            else "审查 DNS/TLS 外联、代理日志与出口流量。"
        )
    next_steps.append(
        "Isolate affected hosts if needed and add the source IP to the Edge blocklist."
        if en
        else "必要时隔离受影响主机，并将源 IP 加入 Edge blocklist。"
    )
    evidence = [
        {
            "event_id": e.id,
            "time": as_utc(e.created_at).isoformat().replace("+00:00", "Z") if e.created_at else "",
            "source_system": (e.payload_json or {}).get("source_system", ""),
            "category": (e.payload_json or {}).get("category", ""),
            "action": (e.payload_json or {}).get("action", ""),
            "severity": e.risk_score,
            "message": (e.payload_json or {}).get("message", ""),
        }
        for e in events[-20:]
    ]
    confidence = round(min(0.95, 0.35 + 0.08 * len(tech_ids) + 0.03 * min(len(events), 10)), 2)
    summary_text = (
        f"Incident {incident.incident_id} correlates {len(events)} events from "
        f"{len(incident.source_systems_json or [])} source systems, "
        f"with a peak risk of {incident.severity}."
        if en
        else (
            f"事件 {incident.incident_id} 关联 {len(events)} 条事件、"
            f"{len(incident.source_systems_json or [])} 个来源系统，"
            f"最高风险 {incident.severity}。"
        )
    )
    result = {
        "summary": summary_text,
        "hypotheses": hypotheses,
        "next_steps": next_steps,
        "evidence": evidence,
        "signals": dict(signals.most_common(12)),
        "confidence": confidence,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    meta = dict(incident.meta_json or {})
    meta["copilot"] = result
    incident.meta_json = meta
    incident.updated_at = datetime.now(timezone.utc)
    db.add(incident)
    db.commit()
    return result


def update_incident(
    db, incident: SocIncident, *, status: str | None = None,
    assignee: str | None = None, note: str = "",
) -> SocIncident:
    if status:
        incident.status = status[:24]
        if status in ("closed", "false_positive"):
            incident.closed_at = datetime.now(timezone.utc)
        else:
            incident.closed_at = None
    if assignee is not None:
        incident.assignee = assignee[:120]
    if note:
        incident.notes = (incident.notes + "\n" + note).strip()[-4000:]
    incident.updated_at = datetime.now(timezone.utc)
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


def add_feedback(db, incident: SocIncident, *, verdict: str, actor: str, note: str = "") -> list[SocRuleCandidate]:
    now = datetime.now(timezone.utc)
    created: list[SocRuleCandidate] = []
    if verdict == "confirmed":
        incident.status = "confirmed"
        incident.closed_at = None
        existing = db.scalars(
            select(SocRuleCandidate).where(SocRuleCandidate.incident_id == incident.incident_id)
        ).all()
        have = {(c.technique, c.signal) for c in existing}
        techniques = [t.get("id") for t in (incident.techniques_json or []) if isinstance(t, dict) and t.get("id")]
        if not techniques:
            techniques = ["T1078"]
        signals = []
        for event in incident_events(db, incident):
            signals.extend(str(s) for s in (event.signals_json or []))
        signals = list(dict.fromkeys(signals))[:8] or ["soc_incident"]
        for tid in techniques[:8]:
            for signal in signals[:4]:
                if (tid, signal) in have:
                    continue
                cand = SocRuleCandidate(
                    incident_id=incident.incident_id,
                    technique=tid,
                    signal=signal,
                    status="candidate",
                    note=note[:512],
                    created_at=now,
                )
                db.add(cand)
                created.append(cand)
                have.add((tid, signal))
    elif verdict == "false_positive":
        incident.status = "false_positive"
        incident.closed_at = now
    else:
        incident.status = "investigating"
    incident.updated_at = now
    db.add(incident)
    db.commit()
    for cand in created:
        db.refresh(cand)
    return created


def list_candidates(db, incident_id: str = "") -> list[SocRuleCandidate]:
    stmt = select(SocRuleCandidate).order_by(SocRuleCandidate.created_at.desc())
    if incident_id:
        stmt = stmt.where(SocRuleCandidate.incident_id == incident_id)
    return list(db.scalars(stmt.limit(200)).all())


def review_candidate(
    db, candidate_id: int, status: str, actor: str, *, incident_id: str | None = None
) -> SocRuleCandidate | None:
    if status not in ("approved", "rejected"):
        return None
    cand = db.get(SocRuleCandidate, candidate_id)
    if not cand:
        return None
    if incident_id is not None and cand.incident_id != incident_id:
        return None
    cand.status = status
    cand.reviewed_at = datetime.now(timezone.utc)
    cand.reviewed_by = actor[:120]
    db.add(cand)
    db.commit()
    db.refresh(cand)
    return cand
