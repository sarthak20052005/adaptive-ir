from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import relationship

from app.db.database import Base
from app.models.asset import utcnow


class Prediction(Base):
    """
    A stored ATT&CK tactic prediction for an incident.

    Multiple rows per incident are supported so model versions can be compared
    experimentally over time without losing history.
    """

    __tablename__ = "predictions"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(
        Integer, ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    predicted_tactic = Column(String(50), nullable=False, index=True)
    confidence = Column(Float, nullable=False)
    model_name = Column(String(100))
    model_version = Column(String(50))
    inference_time_ms = Column(Integer)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident = relationship("Incident", back_populates="predictions")

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return (
            f"<Prediction {self.predicted_tactic} "
            f"conf={self.confidence} model={self.model_name}>"
        )