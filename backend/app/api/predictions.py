from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List

from app.config import settings
from app.core.rbac import require_analyst
from app.db.database import get_db
from app.models.user import User
from app.schemas.prediction import PredictionResponse
from app.services import prediction_service, incident_service, event_service, audit_service

router = APIRouter()


@router.post(
    "/incidents/{incident_id}/predict",
    response_model=PredictionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Request and store an ATT&CK tactic prediction",
)
async def predict_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """
    Obtain a tactic prediction for an incident and persist it.

    Uses the PredictionProvider abstraction, so switching from the deterministic
    mock to the real ML service requires no change to this endpoint.
    """
    incident = incident_service.get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    events = event_service.get_events_for_incident(db, incident.id)
    provider = prediction_service.get_prediction_service(settings.prediction_backend)
    pred_data = provider.predict_from_events(incident_id, events)
    saved = prediction_service.save_prediction(db, incident.id, pred_data)

    audit_service.create_audit_log(
        db=db,
        user_id=current_user.id,
        incident_id=incident.id,
        action="GENERATE_PREDICTION",
        details=(
            f"predicted_tactic={pred_data['predicted_tactic']}, "
            f"confidence={pred_data['confidence']}, "
            f"model={pred_data.get('model_name')}@{pred_data.get('model_version')}"
        ),
    )
    return saved


@router.get(
    "/incidents/{incident_id}/predictions",
    response_model=List[PredictionResponse],
    summary="Prediction history for an incident",
)
async def get_predictions(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    """Return all stored predictions for an incident (oldest first)."""
    incident = incident_service.get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return prediction_service.get_predictions_for_incident(db, incident.id)