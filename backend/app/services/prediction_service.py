from typing import Any, Dict, List, Sequence

from sqlalchemy.orm import Session

from app.models.prediction import Prediction
from app.services.prediction_provider import (
    BasePredictionService,
    MockPredictionService,
    MLPredictionService,
)

# Concrete defaults re-exported for convenient imports.
PredictionService = MockPredictionService

UNKNOWN_BACKEND = "Unknown prediction backend: {backend!r}"


def get_prediction_service(backend: str = "mock") -> BasePredictionService:
    """
    Factory returning the configured prediction backend.

    backend="mock" -> deterministic stand-in used during development.
    backend="ml"   -> in-process Random Forest model (ml/predict.py).
    """
    if backend == "mock":
        return MockPredictionService()
    if backend == "ml":
        return MLPredictionService()
    raise ValueError(UNKNOWN_BACKEND.format(backend=backend))


def save_prediction(
    db: Session, incident_db_id: int, prediction_data: Dict[str, Any]
) -> Prediction:
    """Persist a prediction. Multiple rows per incident are supported."""
    db_prediction = Prediction(
        incident_id=incident_db_id,
        predicted_tactic=prediction_data["predicted_tactic"],
        confidence=float(prediction_data["confidence"]),
        model_name=prediction_data.get("model_name"),
        model_version=prediction_data.get("model_version"),
        inference_time_ms=prediction_data.get("inference_time_ms"),
    )
    db.add(db_prediction)
    db.commit()
    db.refresh(db_prediction)
    return db_prediction


def get_predictions_for_incident(db: Session, incident_db_id: int) -> List[Prediction]:
    """Return every prediction stored for an incident, oldest first."""
    return (
        db.query(Prediction)
        .filter(Prediction.incident_id == incident_db_id)
        .order_by(Prediction.id.asc())
        .all()
    )