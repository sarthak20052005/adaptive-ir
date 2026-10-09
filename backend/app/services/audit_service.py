from typing import List, Optional

from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.models.asset import utcnow

MAX_DETAILS_LENGTH = 2000


def create_audit_log(
    db: Session,
    user_id: Optional[int] = None,
    incident_id: Optional[int] = None,
    action: str = "",
    details: str = "",
) -> AuditLog:
    """
    Append an audit entry.

    Records intent and outcome only. Never pass passwords, tokens or API keys as
    `details`.
    """
    entry = build_audit_entry(
        user_id=user_id,
        incident_id=incident_id,
        action=action,
        details=details,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def build_audit_entry(
    user_id: Optional[int] = None,
    incident_id: Optional[int] = None,
    action: str = "",
    details: str = "",
) -> AuditLog:
    """
    Build an audit row WITHOUT adding or committing it.

    Used when an operation must persist several records atomically; the caller
    owns the transaction.
    """
    return AuditLog(
        user_id=user_id,
        incident_id=incident_id,
        action=action[:200],
        details=(details or "")[:MAX_DETAILS_LENGTH],
        timestamp=utcnow(),
    )


def get_audit_logs(
    db: Session,
    incident_db_id: Optional[int] = None,
    skip: int = 0,
    limit: int = 200,
) -> List[AuditLog]:
    """Return audit entries, optionally scoped to one incident (newest first)."""
    query = db.query(AuditLog)
    if incident_db_id is not None:
        query = query.filter(AuditLog.incident_id == incident_db_id)
    return (
        query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )