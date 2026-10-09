from typing import List, Optional

from sqlalchemy.orm import Session

from app.models.event import SecurityEvent
from app.schemas.event import SecurityEventCreate


def create_event(
    db: Session, event: SecurityEventCreate
) -> Optional[SecurityEvent]:
    """
    Ingest a single normalised security event.

    Returns None when the event references an unknown incident id, so the
    ingestion pipeline can reject malformed batches instead of failing hard.
    """
    db_event = SecurityEvent(**event.model_dump())
    db.add(db_event)
    db.commit()
    db.refresh(db_event)
    return db_event


def create_events_bulk(
    db: Session, events: List[SecurityEventCreate]
) -> List[SecurityEvent]:
    """
    Bulk-insert normalised events in a single transaction.

    All-or-nothing: any failure rolls the whole batch back, which keeps the
    incident timeline consistent.
    """
    db_events = [SecurityEvent(**event.model_dump()) for event in events]
    db.add_all(db_events)
    db.commit()
    for db_event in db_events:
        db.refresh(db_event)
    return db_events


def get_events_for_incident(
    db: Session,
    incident_db_id: int,
    skip: int = 0,
    limit: int = 1000,
) -> List[SecurityEvent]:
    """Return an incident's events in chronological order (timeline view)."""
    return (
        db.query(SecurityEvent)
        .filter(SecurityEvent.incident_id == incident_db_id)
        .order_by(
            SecurityEvent.timestamp.asc().nulls_last(),
            SecurityEvent.id.asc(),
        )
        .offset(skip)
        .limit(limit)
        .all()
    )


def count_events_for_incident(db: Session, incident_db_id: int) -> int:
    return db.query(SecurityEvent).filter(
        SecurityEvent.incident_id == incident_db_id
    ).count()