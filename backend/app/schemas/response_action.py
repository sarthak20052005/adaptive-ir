from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class ResponseActionBase(BaseModel):
    action_name: str = Field(max_length=200)
    description: Optional[str] = None
    rank: int = Field(ge=1)
    priority: Optional[str] = Field(default=None, max_length=50)
    severity: Optional[str] = Field(default=None, max_length=50)
    category: Optional[str] = Field(
        default=None,
        description="evidence | containment | escalation",
    )
    reason: Optional[str] = None
    requires_approval: bool = True
    execution_status: str = Field(default="PENDING")


class ResponseActionResponse(ResponseActionBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    playbook_id: int


class ActionStatusUpdate(BaseModel):
    """Human-in-the-loop decision recorded by an analyst."""

    execution_status: str = Field(
        description="APPROVED | REJECTED | SKIPPED | PENDING | COMPLETED"
    )
    note: Optional[str] = Field(default=None, max_length=1000)


class RecommendedAction(BaseModel):
    """Ranked action returned inside an analysis / playbook payload."""

    rank: int
    action: str
    description: Optional[str] = None
    priority: str
    severity: Optional[str] = None
    category: Optional[str] = None
    reason: str
    requires_approval: bool