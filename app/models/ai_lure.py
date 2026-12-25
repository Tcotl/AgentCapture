"""Persistence for local-LLM AI lure responses (AI 模型诱导).

``AiLureConfig`` is a single-row configuration table (id=1) so long prompt
texts are not squeezed into the 256-char ``system_settings.value`` column.
``AiLureLog`` keeps a bounded recent history of generated fake responses for
the operator console.
"""
from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class AiLureConfig(Base):
    __tablename__ = "ai_lure_config"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    endpoint: Mapped[str] = mapped_column(String(512), default="http://127.0.0.1:11434")
    model: Mapped[str] = mapped_column(String(160), default="qwen2.5:7b")
    api_key: Mapped[str] = mapped_column(String(512), default="")
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=12)
    max_tokens: Mapped[int] = mapped_column(Integer, default=700)
    temperature: Mapped[float] = mapped_column(Float, default=0.7)
    trigger_mode: Mapped[str] = mapped_column(String(32), default="suspicious")
    min_risk_score: Mapped[int] = mapped_column(Integer, default=45)
    scope: Mapped[str] = mapped_column(String(32), default="both")
    max_response_kb: Mapped[int] = mapped_column(Integer, default=64)
    system_prompt: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    updated_by: Mapped[str] = mapped_column(String(64), default="")


class AiLureLog(Base):
    __tablename__ = "ai_lure_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    source_ip: Mapped[str] = mapped_column(String(128), default="")
    session_id: Mapped[str] = mapped_column(String(64), default="")
    site_id: Mapped[str] = mapped_column(String(255), default="")
    method: Mapped[str] = mapped_column(String(16), default="GET")
    path: Mapped[str] = mapped_column(String(512), default="/")
    query: Mapped[str] = mapped_column(String(512), default="")
    status_code: Mapped[int] = mapped_column(Integer, default=200)
    decision: Mapped[str] = mapped_column(String(32), default="observe")
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    signals_json: Mapped[list] = mapped_column(JSON, default=list)
    scope: Mapped[str] = mapped_column(String(32), default="web")
    response_mode: Mapped[str] = mapped_column(String(32), default="ai_disguise")
    target_type: Mapped[str] = mapped_column(String(24), default="web")
    target_key: Mapped[str] = mapped_column(String(160), default="")
    model: Mapped[str] = mapped_column(String(160), default="")
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    cached: Mapped[bool] = mapped_column(Boolean, default=False)
    content_type: Mapped[str] = mapped_column(String(120), default="")
    body_preview: Mapped[str] = mapped_column(Text, default="")
    error: Mapped[str] = mapped_column(Text, default="")
