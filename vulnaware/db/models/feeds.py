"""ORM models for feed ingestion state.

Table:
  feed_state — one row per named feed; tracks freshness, last file hash,
               and the HOLD-on-stale flag.

Feed *content* tables (KEV entries, NVD++ data, PT trending list, FSTEC BDU)
are defined in Phase 2 when their exact schemas are locked.  ``feed_state``
(freshness and HOLD) is the only feed table required by Phase 0.
"""
from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, Index, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from vulnaware.db.base import Base


class FeedState(Base):
    """Freshness and health state for one named feed.

    Columns:
        feed_name        — primary key; matches the name used in config.yaml
                           (e.g. "cisa_kev", "vulncheck_kev").
        last_file_hash   — SHA-256 of the last successfully downloaded bulk
                           file, for change detection without re-parsing.
        last_success_at  — timestamp of the last successful fetch.
        last_attempt_at  — timestamp of the most recent fetch attempt
                           (success or failure).
        status           — "ok" | "stale" | "error" | "never_run"
        is_stale         — True when the feed is overdue or the last fetch
                           failed; when True the prioritisation engine HOLDs
                           all findings that depend on this feed.
        message          — optional human-readable status or error detail.
    """

    __tablename__ = "feed_state"

    feed_name: Mapped[str] = mapped_column(String(100), primary_key=True)
    last_file_hash: Mapped[Optional[str]] = mapped_column(String(64))
    last_success_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_attempt_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default="never_run"
    )
    is_stale: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    message: Mapped[Optional[str]] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(),
        onupdate=func.now(), nullable=False
    )

    __table_args__ = (
        Index("ix_feed_state_status", "status"),
        Index("ix_feed_state_is_stale", "is_stale"),
    )

    def __repr__(self) -> str:
        return f"<FeedState feed={self.feed_name!r} status={self.status!r} stale={self.is_stale}>"
