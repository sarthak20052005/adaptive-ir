from sqlalchemy import Boolean, Column, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.db.database import Base


class ResponseAction(Base):
    """
    A single recommended response action inside a playbook.

    This prototype RECOMMENDS actions only; nothing here is executed. Actions
    flagged `requires_approval=True` are irreversible or high impact and must be
    explicitly approved by an analyst.
    """

    __tablename__ = "response_actions"

    id = Column(Integer, primary_key=True, index=True)
    playbook_id = Column(
        Integer, ForeignKey("playbooks.id", ondelete="CASCADE"), index=True
    )
    action_name = Column(String(200), nullable=False)
    description = Column(Text)
    rank = Column(Integer, nullable=False)
    priority = Column(String(50))
    severity = Column(String(50))
    category = Column(String(50), comment="evidence | containment | escalation")
    reason = Column(Text, comment="Why this action was recommended")
    requires_approval = Column(Boolean, default=True, nullable=False)
    execution_status = Column(String(50), default="PENDING", nullable=False, index=True)

    playbook = relationship("Playbook", back_populates="response_actions")

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"<ResponseAction rank={self.rank} {self.action_name}>"