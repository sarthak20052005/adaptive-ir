from typing import Any, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.response_action import RecommendedAction, ResponseActionResponse

PLAYBOOK_STATUSES = ("DRAFT", "PENDING_APPROVAL", "APPROVED", "SUPERSEDED")


class PlaybookResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    version: int
    priority_score: Optional[float] = None
    risk_level: Optional[str] = None
    generated_at: Any
    status: str
    response_actions: List[ResponseActionResponse] = Field(default_factory=list)


class PlaybookGenerateResponse(BaseModel):
    """Dashboard-ready playbook payload."""

    incident_id: str
    predicted_tactic: str
    confidence: float
    tactic_risk: Optional[float] = None
    asset: dict
    asset_criticality: Optional[int] = None
    priority_score: float
    risk_level: str
    recommended_actions: List[RecommendedAction]
    actions_requiring_approval: int = 0
    explanation: Optional[str] = None
    human_in_the_loop: Optional[str] = Field(
        default=None,
        description="Human-in-the-loop disclaimer: recommendations are never executed.",
    )
    playbook_version: Optional[int] = None


class AnalysisResponse(PlaybookGenerateResponse):
    """Response of POST /api/incidents/{incident_id}/analyze."""

    model_name: Optional[str] = None
    model_version: Optional[str] = None
    inference_time_ms: Optional[int] = None