from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String
from sqlalchemy.orm import relationship

from app.db.database import Base


def utcnow() -> datetime:
    """Timezone-aware UTC now (used as the default for timestamp columns)."""
    return datetime.now(timezone.utc)


class Asset(Base):
    """
    An asset that can be the target of an incident.

    Asset records are supplied by the asset-criticality component (team
    member 3). `criticality` is the raw 1-4 assessment and
    `criticality_normalized` is the 0-1 value consumed by the priority engine.
    """

    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    asset_id = Column(String(50), unique=True, index=True, nullable=False)
    hostname = Column(String(100), nullable=False)
    asset_type = Column(String(100), nullable=False)
    business_role = Column(String(100))
    owner = Column(String(100))
    environment = Column(String(50))
    criticality = Column(
        Integer, nullable=False, comment="1=LOW, 2=MEDIUM, 3=HIGH, 4=CRITICAL"
    )
    criticality_normalized = Column(Float, comment="0-1 normalised criticality")
    location = Column(String(100))
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    incidents = relationship("Incident", back_populates="asset")

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"<Asset {self.asset_id} criticality={self.criticality}>"