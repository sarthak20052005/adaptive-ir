from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field


class ORMModel(BaseModel):
    """Base schema enabling ``from_attributes`` for SQLAlchemy rows."""

    model_config = ConfigDict(from_attributes=True)


class SecurityEventBase(BaseModel):
    incident_id: int | None = Field(
        default=None,
        description="Internal incident DB id this event belongs to",
    )
    timestamp: datetime | None = Field(
        default=None,
        description="Event time as produced by the ingestion pipeline (UTC)",
    )
    host: str | None = None
    username: str | None = None
    event_id: str | None = Field(
        default=None, description="Stable id from the source log/EDR agent"
    )
    event_type: str | None = Field(default=None, max_length=100)
    process_name: str | None = Field(default=None, max_length=200)
    parent_process: str | None = Field(default=None, max_length=200)
    command_line: str | None = None
    source_ip: str | None = Field(default=None, max_length=45)
    destination_ip: str | None = Field(default=None, max_length=45)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    technique_id: str | None = Field(
        default=None,
        pattern=r"^T\d{4}(\.\d{3})?$",
        description="MITRE ATT&CK technique id, e.g. T1003 or T1003.001",
    )
    tactic: str | None = Field(
        default=None, description="MITRE ATT&CK tactic name for the technique"
    )
    raw_data: str | None = Field(
        default=None, description="Original event payload (JSON string)"
    )


class SecurityEventCreate(SecurityEventBase):
    pass


class SecurityEventBulkCreate(BaseModel):
    """Bulk ingestion contract for the event pipeline (team member 1)."""

    events: list[SecurityEventCreate]


class SecurityEventResponse(SecurityEventBase, ORMModel):
    id: int
    created_at: datetime