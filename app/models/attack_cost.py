from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class AttackCostSample(Base):
    """One measured interaction with a deception/tarpit surface.

    Token counts are estimates: the platform sees request/response content,
    never the attacker model's hidden reasoning. The UI labels them as such.
    """

    __tablename__ = "attack_cost_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )
    source_ip: Mapped[str] = mapped_column(String(128), index=True, default="")
    session_id: Mapped[str] = mapped_column(String(64), index=True, default="")
    agent_id: Mapped[str] = mapped_column(String(64), index=True, default="")
    product: Mapped[str] = mapped_column(String(128), default="")
    channel: Mapped[str] = mapped_column(String(32), default="portal_audit", index=True)
    step: Mapped[str] = mapped_column(String(40), default="", index=True)
    workflow_id: Mapped[str] = mapped_column(String(64), index=True, default="")
    wait_s: Mapped[int] = mapped_column(Integer, default=0)
    req_bytes: Mapped[int] = mapped_column(Integer, default=0)
    resp_bytes: Mapped[int] = mapped_column(Integer, default=0)
    input_tokens_est: Mapped[int] = mapped_column(Integer, default=0)
    output_tokens_est: Mapped[int] = mapped_column(Integer, default=0)
    tool_calls: Mapped[int] = mapped_column(Integer, default=0)
    commands: Mapped[int] = mapped_column(Integer, default=0)
    defender_cpu_ms: Mapped[int] = mapped_column(Integer, default=0)
    defender_bytes: Mapped[int] = mapped_column(Integer, default=0)
    price_input_per_mtok: Mapped[float] = mapped_column(Float, default=0.0)
    price_output_per_mtok: Mapped[float] = mapped_column(Float, default=0.0)
    estimated_usd: Mapped[float] = mapped_column(Float, default=0.0)
