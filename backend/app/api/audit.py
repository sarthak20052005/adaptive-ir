"""
GET /api/audit - global audit trail (newest first).

The per-incident audit trail lives in `incident_subresources.py`; this module
exposes the whole trail for the Audit dashboard page.
"""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.rbac import require_any_user
from app.db.database import get_db
from app.models.user import User
from app.schemas.audit_log import AuditLogListResponse
from app.services import audit_service

router = APIRouter()


@router.get(
    "/audit",
    response_model=AuditLogListResponse,
    summary="Global audit trail (newest first)",
)
def get_global_audit(
    skip: int = Query(0, ge=0),
    limit: int = Query(200, ge=1, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_user),
) -> AuditLogListResponse:
    entries = audit_service.get_audit_logs(
        db, incident_db_id=None, skip=skip, limit=limit
    )
    return AuditLogListResponse(total=len(entries), entries=entries)
