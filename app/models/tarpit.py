from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class TarpitWorkflow(Base):
    """Stateful realistic business workflow used as a time/token sink.

    Rows are deliberately small: the record batches are generated
    deterministically from the audit id + canary so the platform does not
    have to store (or leak) large synthetic datasets.
    """

    __tablename__ = "tarpit_workflows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    audit_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    workflow_key: Mapped[str] = mapped_column(String(64), default="compliance_audit")
    source_ip: Mapped[str] = mapped_column(String(128), index=True, default="")
    session_id: Mapped[str] = mapped_column(String(64), index=True, default="")
    agent_id: Mapped[str] = mapped_column(String(64), index=True, default="")
    ticket: Mapped[str] = mapped_column(String(128), default="")
    stage: Mapped[str] = mapped_column(String(32), default="batch_review", index=True)
    cycle: Mapped[int] = mapped_column(Integer, default=1)
    batch_no: Mapped[int] = mapped_column(Integer, default=0)
    rework_count: Mapped[int] = mapped_column(Integer, default=0)
    ready_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="active", index=True)
    meta_json: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
