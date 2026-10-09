from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.rbac import require_analyst
from app.db.database import get_db
from app.models.user import User
from app.schemas.event import (
    SecurityEventBulkCreate,
    SecurityEventCreate,
    SecurityEventResponse,
)
from app.services import audit_service, event_service, incident_service

router = APIRouter()

ACTION_INGEST_EVENTS = "INGEST_EVENTS"


def _resolve_incident_db_ids(db: Session, events: List[SecurityEventCreate]):
    """Validate that every referenced incident exists, returning their db ids."""
    db_ids = {event.incident_id for event in events if event.incident_id is not None}
    resolved = {}
    for db_id in db_ids:
        incident = incident_service.get_incident_by_id(db, db_id)
        if incident is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"incident_id {db_id} does not exist",
            )
        resolved[db_id] = incident.incident_id
    return resolved


@router.post(
    "",
    response_model=SecurityEventResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a single normalised security event",
)
async def create_event(
    event: SecurityEventCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> SecurityEventResponse:
    if event.incident_id is not None and incident_service.get_incident_by_id(
        db, event.incident_id
    ) is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"incident_id {event.incident_id} does not exist",
        )

    return event_service.create_event(db=db, event=event)


@router.post(
    "/bulk",
    response_model=List[SecurityEventResponse],
    status_code=status.HTTP_201_CREATED,
    summary="Bulk-ingest normalised security events",
)
async def create_events_bulk(
    payload: SecurityEventBulkCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> List[SecurityEventResponse]:
    """
    Ingestion contract for the attack-simulation / event pipeline
    (team member 1). Accepts either:
      {"events": [ {...}, {...} ]}   or   a bare JSON array [ {...} ]
    """
    events = payload.events
    if not events:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="events list must not be empty",
        )

    _resolve_incident_db_ids(db, events)
    stored = event_service.create_events_bulk(db=db, events=events)

    incident_ids = sorted({e.incident_id for e in events if e.incident_id is not None})
    audit_service.create_audit_log(
        db=db,
        user_id=current_user.id,
        incident_id=incident_ids[0] if len(incident_ids) == 1 else None,
        action=ACTION_INGEST_EVENTS,
        details=f"count={len(stored)}",
    )
    return stored


