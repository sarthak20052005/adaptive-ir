from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import relationship

from app.db.database import Base
from app.models.asset import utcnow


class Playbook(Base):
    """
    A generated response playbook for an incident.

    Playbooks are versioned: regenerating an incident produces version n+1 and
    keeps earlier versions for research comparison.
    """

    __tablename__ = "playbooks"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(
        Integer, ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    version = Column(Integer, nullable=False, default=1)
    priority_score = Column(Float)
    risk_level = Column(String(50), index=True)
    generated_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    status = Column(String(50), default="DRAFT", nullable=False, index=True)

    incident = relationship("Incident", back_populates="playbooks")
    response_actions = relationship(
        "ResponseAction",
        back_populates="playbook",
        cascade="all, delete-orphan",
        order_by="ResponseAction.rank",
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"<Playbook incident={self.incident_id} v{self.version}>"