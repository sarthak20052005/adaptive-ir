from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import Any, Dict, List

from app.core.dependencies import get_current_active_user
from app.core.rbac import require_analyst, require_any_user
from app.db.database import get_db
from app.models.user import User
from app.schemas.dashboard import InvestigationResponse
from app.schemas.incident import (
    IncidentCreate,
    IncidentListResponse,
    IncidentResponse,
    IncidentUpdate,
)
from app.services import asset_service, audit_service, incident_service, investigation_service

router = APIRouter()

# Audit action names
ACTION_CREATE_INCIDENT = "CREATE_INCIDENT"
ACTION_UPDATE_INCIDENT = "UPDATE_INCIDENT"


@router.post(
    "",
    response_model=IncidentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create an incident",
)
async def create_incident(
    incident: IncidentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> IncidentResponse:
    if incident_service.get_incident(db, incident.incident_id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Incident '{incident.incident_id}' already exists",
        )

    if incident.asset_id is not None and asset_service.get_asset_by_id(
        db, incident.asset_id
    ) is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"asset_id {incident.asset_id} does not exist",
        )

    created = incident_service.create_incident(db=db, incident=incident)

    audit_service.create_audit_log(
        db=db,
        user_id=current_user.id,
        incident_id=created.id,
        action=ACTION_CREATE_INCIDENT,
        details=f"incident_id={created.incident_id}, status={created.status}",
    )
    return created


@router.get(
    "",
    response_model=IncidentListResponse,
    summary="List incidents (dashboard-ready)",
)
async def list_incidents(
    skip: int = 0,
    limit: int = 100,
    status_filter: str | None = None,
    risk_level: str | None = None,
    severity: str | None = None,
    tactic: str | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_user),
) -> IncidentListResponse:
    incidents = incident_service.list_incidents(
        db,
        skip=skip,
        limit=limit,
        status=status_filter,
        risk_level=risk_level,
        severity=severity,
        tactic=tactic,
    )
    return IncidentListResponse(total=len(incidents), incidents=incidents)


@router.get(
    "/{incident_id}",
    response_model=IncidentResponse,
    summary="Get a single incident",
)
async def get_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
) -> IncidentResponse:
    incident = incident_service.get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.get(
    "/{incident_id}/investigation",
    response_model=InvestigationResponse,
    summary="Full investigation view (events, playbooks, reasoning)",
)
async def get_investigation(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_user),
) -> Dict[str, Any]:
    """
    The canonical investigation object behind the Incident Investigation page:
    prediction, priority score, severity, static vs adaptive playbooks,
    reasoning narrative and the event timeline.
    """
    incident = incident_service.get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return investigation_service.build_investigation(db, incident)


@router.patch(
    "/{incident_id}",
    response_model=IncidentResponse,
    summary="Update an incident",
)
async def update_incident(
    incident_id: str,
    payload: IncidentUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> IncidentResponse:
    incident = incident_service.update_incident(db, incident_id, payload)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    audit_service.create_audit_log(
        db=db,
        user_id=current_user.id,
        incident_id=incident.id,
        action=ACTION_UPDATE_INCIDENT,
        details="fields=" + ",".join(sorted(payload.model_dump(exclude_unset=True))),
    )
    return incident