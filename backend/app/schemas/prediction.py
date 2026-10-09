from typing import Any, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class PredictionCreate(BaseModel):
    predicted_tactic: str = Field(min_length=1, max_length=50)
    confidence: float = Field(ge=0.0, le=1.0)
    model_name: Optional[str] = None
    model_version: Optional[str] = None
    inference_time_ms: Optional[int] = Field(default=None, ge=0)


class PredictionResponse(PredictionCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    created_at: Any


class TopPrediction(BaseModel):
    tactic: str
    confidence: float = Field(ge=0.0, le=1.0)


class MLPredictionRequest(BaseModel):
    """
    Contract for pushing an externally computed prediction into the system.

    This is how the ML team's model will integrate once it is delivered: the
    backend receives the payload and stores it without any change to the
    priority engine.
    """

    incident_id: str
    predicted_tactic: str
    confidence: float = Field(ge=0.0, le=1.0)
    top_predictions: List[TopPrediction] = Field(default_factory=list)
    model_name: str
    model_version: str
    inference_time_ms: Optional[int] = Field(default=None, ge=0)