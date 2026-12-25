from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class InternetSystem(Base):
    __tablename__ = "internet_systems"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    name: Mapped[str] = mapped_column(String(160))
    domain: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    upstream_url: Mapped[str] = mapped_column(String(512))
    owner: Mapped[str] = mapped_column(String(120), default="")
    deploy_mode: Mapped[str] = mapped_column(String(80), default="反向代理无损接入")
    status: Mapped[str] = mapped_column(String(60), default="监测模式")
    tls_mode: Mapped[str] = mapped_column(String(80), default="沿用原证书")
    failover_mode: Mapped[str] = mapped_column(String(80), default="异常自动旁路")
    # Safe default: normal pages get only the invisible beacon; the visible
    # Portal lure is reserved for high-risk/automated clients.
    inject_policy: Mapped[str] = mapped_column(String(120), default="高风险请求注入")
    # Per-embedded-system response mode: "honeypot" (default existing
    # guard/honeypot behavior) or "ai_disguise" (local-LLM fake responses).
    response_mode: Mapped[str] = mapped_column(String(32), default="honeypot")
    decoy_policy: Mapped[str] = mapped_column(String(120), default="蜜饵路径 + 假接口")
    jsonp_template_key: Mapped[str] = mapped_column(String(120), default="")
    risk_policy: Mapped[str] = mapped_column(String(80), default="observe")
    notes: Mapped[str] = mapped_column(Text, default="")
    tags_json: Mapped[list] = mapped_column(JSON, default=list)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
