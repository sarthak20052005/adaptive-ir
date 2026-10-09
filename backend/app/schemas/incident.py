from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.constants import INCIDENT_STATUSES


def _validate_status(value: Optional[str]) -> Optional[str]:
    if value is None:
        return value
    if value not in INCIDENT_STATUSES:
        raise ValueError(
            f"status must be one of: {', '.join(INCIDENT_STATUSES)}"
        )
    return value


class IncidentBase(BaseModel):
    incident_id: str = Field(
        min_length=1,
        max_length=50,
        description="Human-readable id, e.g. INC-001",
    )
    title: str = Field(min_length=1, max_length=200)
    scenario_id: Optional[str] = Field(
        default=None,
        max_length=50,
        description="Demonstration scenario this incident came from, e.g. S3",
    )
    description: Optional[str] = Field(default=None, max_length=2000)
    severity: Optional[str] = Field(default=None, max_length=50)
    status: str = Field(default="NEW")
    asset_id: Optional[int] = Field(
        default=None,
        description="Internal asset DB id the incident is scoped to",
    )

    _check_status = field_validator("status")(_validate_status)


class IncidentCreate(IncidentBase):
    pass


class IncidentUpdate(BaseModel):
    title: Optional[str] = Field(default=None, max_length=200)
    description: Optional[str] = Field(default=None, max_length=2000)
    status: Optional[str] = None
    severity: Optional[str] = None
    asset_id: Optional[int] = None

    _check_status = field_validator("status")(_validate_status)


class IncidentResponse(IncidentBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    predicted_tactic: Optional[str] = None
    prediction_confidence: Optional[float] = None
    priority_score: Optional[float] = None
    risk_level: Optional[str] = None
    created_at: Any
    updated_at: Any


class IncidentListResponse(BaseModel):
    """Dashboard-ready incident summary list."""

    total: int
    incidents: list[IncidentResponse]