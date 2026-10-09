from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.rbac import require_analyst, require_any_user
from app.db.database import get_db
from app.models.user import User
from app.schemas.dashboard import PlaybookComparisonResponse
from app.schemas.playbook import PlaybookGenerateResponse, PlaybookResponse
from app.schemas.response_action import ActionStatusUpdate, ResponseActionResponse
from app.services import (
    analysis_service,
    audit_service,
    incident_service,
    investigation_service,
    playbook_service,
)

router = APIRouter()

ACTION_APPROVE = "APPROVE_ACTION"
ACTION_REJECT = "REJECT_ACTION"

APPROVED = "APPROVED"
REJECTED = "REJECTED"


@router.post(
    "/incidents/{incident_id}/playbook/generate",
    response_model=PlaybookGenerateResponse,
    summary="Generate (or regenerate) the adaptive playbook",
)
async def generate_playbook(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> Dict[str, Any]:
    """
    Thin wrapper around the analysis pipeline. Each call produces a new
    playbook version so revisions can be compared.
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
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc


@router.get(
    "/incidents/{incident_id}/playbook",
    response_model=PlaybookResponse,
    summary="Fetch the latest stored playbook",
)
async def get_playbook(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> Any:
    incident = incident_service.get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found",
        )

    playbook = playbook_service.get_latest_playbook(db, incident.id)
    if playbook is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                f"No playbook for '{incident_id}'. "
                f"Call POST /api/incidents/{incident_id}/playbook/generate first."
            ),
        )
    return playbook


@router.get(
    "/playbooks/{incident_id}",
    response_model=PlaybookComparisonResponse,
    summary="Static vs adaptive playbook comparison (spec section 10)",
)
async def get_playbook_comparison(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_user),
) -> Dict[str, Any]:
    """
    One response holding both the fixed static SOP and the priority-adjusted
    adaptive playbook for the same incident, plus the reasoning narrative.
    """
    incident = incident_service.get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found",
        )

    investigation = investigation_service.build_investigation(db, incident)
    return {
        "incident_id": investigation["incident_id"],
        "predicted_tactic": investigation.get("predicted_tactic"),
        "static_playbook": investigation.get("static_playbook", []),
        "adaptive_playbook": investigation.get("adaptive_playbook", []),
        "reasoning": investigation.get("reasoning", []),
        "explanation": investigation.get("explanation"),
    }


@router.patch(
    "/incidents/{incident_id}/playbook/actions/{action_id}",
    response_model=ResponseActionResponse,
    summary="Record an analyst approval decision (human-in-the-loop)",
)
async def update_action_status(
    incident_id: str,
    action_id: int,
    payload: ActionStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> Any:
    """
    Human-in-the-loop checkpoint.

    The analyst approves or rejects a recommended action. The backend records
    the decision in the audit trail; it does NOT perform the action.
    """
    incident = incident_service.get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found",
        )

    try:
        action = playbook_service.update_action_status(
            db=db,
            incident_db_id=incident.id,
            action_id=action_id,
            update=payload,
        )
    except playbook_service.PlaybookNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    audit_name = ACTION_APPROVE if action.execution_status == APPROVED else ACTION_REJECT
    audit_service.create_audit_log(
        db=db,
        user_id=current_user.id,
        incident_id=incident.id,
        action=audit_name,
        details=(
            f"action_id={action.id}, action='{action.action_name}', "
            f"status={action.execution_status}"
        ),
    )
    return action