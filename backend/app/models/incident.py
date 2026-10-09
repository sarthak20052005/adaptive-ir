from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.db.database import Base
from app.models.asset import utcnow


class Incident(Base):
    """
    An investigation unit of work that groups related security events.

    The analysis fields (`predicted_tactic`, `prediction_confidence`,
    `priority_score`, `risk_level`) are populated by the /analyze pipeline so the
    dashboard can render them without recomputation.
    """

    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(50), unique=True, index=True, nullable=False)
    scenario_id = Column(String(50), index=True, nullable=True)
    title = Column(String(200), nullable=False)
    description = Column(Text)
    status = Column(String(50), nullable=False, default="NEW", index=True)
    severity = Column(String(50))
    predicted_tactic = Column(String(50), index=True)
    prediction_confidence = Column(Float)
    priority_score = Column(Float)
    risk_level = Column(String(50), index=True)
    asset_id = Column(Integer, ForeignKey("assets.id", ondelete="SET NULL"), index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    asset = relationship("Asset", back_populates="incidents")
    events = relationship(
        "SecurityEvent",
        back_populates="incident",
        cascade="all, delete-orphan",
    )
    predictions = relationship(
        "Prediction",
        back_populates="incident",
        cascade="all, delete-orphan",
    )
    playbooks = relationship(
        "Playbook",
        back_populates="incident",
        cascade="all, delete-orphan",
    )
    audit_logs = relationship(
        "AuditLog",
        back_populates="incident",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"<Incident {self.incident_id} status={self.status}>"