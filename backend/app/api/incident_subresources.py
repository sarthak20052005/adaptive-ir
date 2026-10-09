"""Nested sub-resources of an incident (events, audit trail)."""

from typing import List

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.rbac import require_analyst
from app.db.database import get_db
from app.models.user import User
from app.schemas.audit_log import AuditLogListResponse
from app.schemas.event import SecurityEventResponse
from app.services import audit_service, event_service, incident_service

router = APIRouter()

EVENT_TIMELINE_QUERY = Query(
    1000, ge=1, le=5000, description="Max events to return for the timeline"
)


@router.get(
    "/{incident_id}/events",
    response_model=List[SecurityEventResponse],
    summary="Event timeline for an incident (chronological)",
)
def get_incident_events(
    incident_id: str,
    skip: int = Query(0, ge=0),
    limit: int = EVENT_TIMELINE_QUERY,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> List[SecurityEventResponse]:
    incident = incident_service.get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found",
        )

    return event_service.get_events_for_incident(
        db, incident.id, skip=skip, limit=limit
    )


@router.get(
    "/{incident_id}/audit",
    response_model=AuditLogListResponse,
    summary="Audit history for an incident (newest first)",
)
def get_incident_audit(
    incident_id: str,
    skip: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AuditLogListResponse:
    incident = incident_service.get_incident(db, incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found",
        )

    entries = audit_service.get_audit_logs(
        db, incident_db_id=incident.id, skip=skip, limit=limit
    )
    return AuditLogListResponse(total=len(entries), entries=entries)