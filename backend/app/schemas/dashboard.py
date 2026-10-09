"""
Schemas for the dashboard-facing API surface (spec sections 5-12).

Nested collections are typed as plain dicts because their shape is produced by
the engine services and documented in docs/API_CONTRACT.md.
"""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


# --- POST /api/predict ------------------------------------------------------

class PredictEvent(BaseModel):
    """Dataset-shaped event (Module 1 format)."""

    timestamp: Optional[str] = None
    asset_id: Optional[str] = None
    event_type: Optional[str] = None
    source: Optional[str] = None
    user: Optional[str] = None
    process: Optional[str] = None
    command: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    technique: Optional[str] = None


class PredictRequest(BaseModel):
    incident_id: str = Field(min_length=1, max_length=50)
    events: List[PredictEvent] = Field(min_length=1)


class PredictResponse(BaseModel):
    incident_id: str
    predicted_tactic: str
    confidence: float = Field(ge=0.0, le=1.0)
    top_predictions: List[Dict[str, Any]] = Field(default_factory=list)
    model_name: Optional[str] = None
    model_version: Optional[str] = None
    inference_time_ms: Optional[int] = None


# --- Scenarios --------------------------------------------------------------

class ScenarioSummary(BaseModel):
    scenario_id: str
    name: str
    expected_tactic: str
    expected_priority: str
    asset_id: str
    incident_id: str
    event_count: int
    techniques: List[str] = Field(default_factory=list)


class ScenarioDetail(ScenarioSummary):
    asset_name: Optional[str] = None
    events: List[Dict[str, Any]] = Field(default_factory=list)


class ScenarioListResponse(BaseModel):
    total: int
    scenarios: List[ScenarioSummary]


# --- Investigation ----------------------------------------------------------

class InvestigationResponse(BaseModel):
    """Canonical incident investigation object (spec section 8)."""

    incident_id: str
    scenario_id: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    created_at: Optional[str] = None
    analyzed: bool = False
    predicted_tactic: Optional[str] = None
    prediction_confidence: Optional[float] = None
    confidence: Optional[float] = None
    tactic_risk: Optional[float] = None
    priority_score: Optional[float] = None
    severity: Optional[str] = None
    risk_level: Optional[str] = None
    asset: Optional[Dict[str, Any]] = None
    events: List[Dict[str, Any]] = Field(default_factory=list)
    techniques: List[str] = Field(default_factory=list)
    static_playbook: List[Dict[str, Any]] = Field(default_factory=list)
    adaptive_playbook: List[Dict[str, Any]] = Field(default_factory=list)
    reasoning: List[str] = Field(default_factory=list)
    explanation: Optional[str] = None
    top_predictions: List[Dict[str, Any]] = Field(default_factory=list)
    prediction_meta: Optional[Dict[str, Any]] = None
    playbook_version: Optional[int] = None
    human_in_the_loop: Optional[str] = None


class PlaybookComparisonResponse(BaseModel):
    """GET /api/playbooks/{incident_id} (spec section 10)."""

    incident_id: str
    predicted_tactic: Optional[str] = None
    static_playbook: List[Dict[str, Any]] = Field(default_factory=list)
    adaptive_playbook: List[Dict[str, Any]] = Field(default_factory=list)
    reasoning: List[str] = Field(default_factory=list)
    explanation: Optional[str] = None
