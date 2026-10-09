from typing import List, Optional

from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from app.core.constants import INCIDENT_STATUSES
from app.models.asset import Asset
from app.models.incident import Incident
from app.schemas.incident import IncidentCreate, IncidentUpdate


class AssetNotFoundError(Exception):
    """Raised when a referenced asset does not exist."""


def create_incident(db: Session, incident: IncidentCreate) -> Incident:
    """Persist a new incident."""
    db_incident = Incident(
        incident_id=incident.incident_id,
        scenario_id=incident.scenario_id,
        title=incident.title,
        description=incident.description,
        severity=incident.severity,
        status=incident.status,
        asset_id=incident.asset_id,
    )
    db.add(db_incident)
    db.commit()
    db.refresh(db_incident)
    return db_incident


def get_incident(db: Session, incident_id: str) -> Optional[Incident]:
    """Fetch an incident by its human-readable id."""
    return (
        db.query(Incident).filter(Incident.incident_id == incident_id).first()
    )


def get_incident_by_id(db: Session, db_id: int) -> Optional[Incident]:
    return db.query(Incident).filter(Incident.id == db_id).first()


def list_incidents(
    db: Session,
    skip: int = 0,
    limit: int = 100,
    status: Optional[str] = None,
    risk_level: Optional[str] = None,
    severity: Optional[str] = None,
    tactic: Optional[str] = None,
) -> List[Incident]:
    """
    List incidents, newest first, with optional exact-match filters.

    `severity` matches either the priority-engine risk level or the stored
    severity column (case-insensitive); `tactic` matches the predicted tactic.

    All filters use bound parameters via the ORM, so values are never
    interpolated into SQL.
    """
    query = db.query(Incident)

    if status:
        if status not in INCIDENT_STATUSES:
            return []
        query = query.filter(Incident.status == status)
    if risk_level:
        query = query.filter(Incident.risk_level == risk_level)
    if severity:
        value = severity.strip().upper()
        query = query.filter(
            or_(
                func.upper(Incident.risk_level) == value,
                func.upper(Incident.severity) == value,
            )
        )
    if tactic:
        query = query.filter(
            func.upper(Incident.predicted_tactic) == tactic.strip().upper()
        )

    return query.order_by(Incident.created_at.desc()).offset(skip).limit(limit).all()


def update_incident(
    db: Session, incident_id: str, payload: IncidentUpdate
) -> Optional[Incident]:
    """Apply a partial update. Returns None when the incident is unknown."""
    db_incident = get_incident(db, incident_id)
    if db_incident is None:
        return None

    changes = payload.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(db_incident, field, value)

    db.commit()
    db.refresh(db_incident)
    return db_incident


def get_asset_for_incident(db: Session, incident: Incident) -> Optional[Asset]:
    """Return the asset an incident is scoped to, if any."""
    if incident.asset_id is None:
        return None
    return db.query(Asset).filter(Asset.id == incident.asset_id).first()