from datetime import datetime
from typing import Optional
from sqlalchemy import String, Float, JSON, DateTime, Index
from sqlalchemy.orm import Mapped, mapped_column
from app.models.base import Base, UUIDMixin


class ThreatIntel(Base, UUIDMixin):
    __tablename__ = "threat_intel"
    # Measured in prod: ~87 seq scans/min over 7k rows, the table having only
    # its PK. (ioc_value, ioc_type) answers both "ioc_value = ip" (per-event
    # reputation check, enrichment upserts) and "ioc_value = ip AND ioc_type =
    # 'ip'" (honeypot processor, ip_intel_history); ioc_type alone is a
    # low-cardinality filter served by the in-memory IP-IOC cache instead.
    # (source, ioc_value) serves the per-feed refresh/upsert lookups.
    __table_args__ = (
        Index("ix_threat_intel_value_type", "ioc_value", "ioc_type"),
        Index("ix_threat_intel_source_value", "source", "ioc_value"),
    )

    ioc_type: Mapped[str] = mapped_column(String(50), nullable=False)
    ioc_value: Mapped[str] = mapped_column(String(500), nullable=False)
    threat_type: Mapped[Optional[str]] = mapped_column(String(100))
    confidence: Mapped[Optional[float]] = mapped_column(Float)
    source: Mapped[Optional[str]] = mapped_column(String(100))
    tags: Mapped[dict] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
