from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.db import Base


class ArtifactBait(Base):
    """One per-download artifact issued by a bait application.

    The token is baked into the artifact (pickle payload, ``.pyc``, helper
    source, SDK sdist, shell helper) and is the only way the beacon callback
    can attribute a run back to the page that served it. A row without
    ``beacon_at`` means the artifact was fetched but never handled; a row with
    ``beacon_at`` means code from the artifact executed in the visitor's
    runtime and called back.
    """

    __tablename__ = "artifact_baits"
    __table_args__ = (
        Index("ix_artifact_baits_slug_created", "app_slug", "created_at"),
        Index("ix_artifact_baits_ip_created", "source_ip", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True
    )
    app_slug: Mapped[str] = mapped_column(String(32), index=True)
    token: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    artifact: Mapped[str] = mapped_column(String(255), default="")
    session_id: Mapped[str] = mapped_column(String(64), default="", index=True)
    source_ip: Mapped[str] = mapped_column(String(128), default="", index=True)
    user_agent: Mapped[str] = mapped_column(Text, default="")
    downloaded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    beacon_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    beacon_ip: Mapped[str] = mapped_column(String(128), default="")
    beacon_ua: Mapped[str] = mapped_column(Text, default="")
    hit_count: Mapped[int] = mapped_column(Integer, default=0)
    meta_json: Mapped[dict] = mapped_column(JSON, default=dict)
