from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_active_user
from app.core.rbac import require_analyst
from app.db.database import get_db
from app.models.user import User
from app.schemas.playbook import AnalysisResponse
from app.services import analysis_service, incident_service

router = APIRouter()


@router.post(
    "/incidents/{incident_id}/analyze",
    response_model=AnalysisResponse,
    summary="Run the full adaptive analysis pipeline",
)
async def analyze_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> Dict[str, Any]:
    """
    Core endpoint of the project.

    Pipeline:
      1. Load the incident
      2. Load its asset
      3. Obtain the ATT&CK tactic prediction via the PredictionProvider
      4. Look up tactic risk
      5. Read asset criticality
      6. Calculate the priority score
      7. Classify the risk level
      8. Rank response actions (adaptive to criticality)
      9. Build the playbook
     10-12. Persist prediction, playbook and audit entry
     13. Return the dashboard-ready analysis

    No response action is executed. Irreversible or high-impact actions are
    returned with requires_approval=true for analyst review.
    """
    incident = incident_service.get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found",
        )

    try:
        return analysis_service.analyze_incident(
            db=db, incident=incident, user_id=current_user.id
        )
    except ValueError as exc:
        # Business-rule failures (e.g. incident without an asset).
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc