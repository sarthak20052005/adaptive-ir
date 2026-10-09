"""
POST /api/predict - stateless tactic prediction (spec section 5).

Accepts dataset-shaped events (Module 1 field names) and runs them through
the configured prediction provider without touching the database.
"""

from typing import Any, Dict

from fastapi import APIRouter, Depends

from app.config import settings
from app.core.rbac import require_analyst
from app.models.user import User
from app.schemas.dashboard import PredictRequest, PredictResponse, PredictEvent
from app.services import prediction_service

router = APIRouter()


def to_backend_payload(event: PredictEvent) -> Dict[str, Any]:
    """Map dataset field names onto the backend event contract."""
    return {
        "timestamp": event.timestamp,
        "host": event.asset_id,
        "event_type": event.event_type,
        "username": event.user,
        "process_name": event.process,
        "command_line": event.command,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "technique_id": event.technique,
        "tactic": None,
    }


@router.post(
    "/predict",
    response_model=PredictResponse,
    summary="Predict the ATT&CK tactic for a raw event sequence",
)
async def predict_tactic(
    request: PredictRequest,
    current_user: User = Depends(require_analyst),
) -> Dict[str, Any]:
    """
    Run the prediction provider (mock or trained Random Forest) over the
    supplied events. Pure inference: nothing is persisted.
    """
    provider = prediction_service.get_prediction_service(
        settings.prediction_backend
    )
    payloads = [to_backend_payload(event) for event in request.events]
    prediction = provider.predict(request.incident_id, payloads)
    return prediction.to_dict()
