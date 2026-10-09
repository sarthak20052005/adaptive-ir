from typing import Any, List, Optional

from pydantic import BaseModel, ConfigDict


class AuditLogResponse(BaseModel):
    """An audit entry as returned by the audit API."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: Optional[int] = None
    incident_id: Optional[int] = None
    action: str
    details: Optional[str] = None
    timestamp: Any


class AuditLogListResponse(BaseModel):
    total: int
    entries: List[AuditLogResponse]