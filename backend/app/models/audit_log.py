from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.db.database import Base
from app.models.asset import utcnow


class AuditLog(Base):
    """
    Append-only audit trail of state-changing and analysis operations.

    Entries intentionally record *what happened*, never secrets: no passwords,
    tokens or API keys are written here or to the application logs.
    """

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), index=True)
    incident_id = Column(
        Integer, ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    action = Column(String(200), nullable=False, index=True)
    details = Column(Text)
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="audit_logs")
    incident = relationship("Incident", back_populates="audit_logs")

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"<AuditLog {self.action} incident={self.incident_id}>"