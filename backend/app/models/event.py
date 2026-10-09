from datetime import datetime

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.db.database import Base
from app.models.asset import utcnow


class SecurityEvent(Base):
    """
    A normalised security event ingested from the simulation/collection pipeline.

    Field names intentionally match the normalised event schema supplied by the
    attack-simulation component (team member 1), so mapped records drop straight
    into this table. `raw_data` preserves the original payload for forensics.
    """

    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(
        Integer, ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    timestamp = Column(DateTime(timezone=True), index=True, comment="Event time (UTC)")
    host = Column(String(100), index=True)
    username = Column(String(100))
    event_id = Column(String(100), index=True)
    event_type = Column(String(100))
    process_name = Column(String(200))
    parent_process = Column(String(200))
    command_line = Column(Text)
    source_ip = Column(String(45))
    destination_ip = Column(String(45))
    source_port = Column(Integer)
    destination_port = Column(Integer)
    technique_id = Column(String(20), index=True, comment="e.g. T1003 or T1003.001")
    tactic = Column(String(50), index=True)
    raw_data = Column(Text, comment="Original event payload")
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident = relationship("Incident", back_populates="events")

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"<SecurityEvent {self.event_id} technique={self.technique_id}>"