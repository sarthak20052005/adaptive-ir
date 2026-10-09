"""
Aggregated database exports.

Importing this module registers every ORM model on `Base.metadata`, which is
required by both `create_all_tables()` and Alembic autogeneration.
"""

from app.db.database import Base, SessionLocal, engine, get_db
from app.models import (
    Asset,
    AuditLog,
    Incident,
    Playbook,
    Prediction,
    ResponseAction,
    SecurityEvent,
    User,
)


def create_all_tables() -> None:
    """
    Create every table from the ORM metadata.

    Intended for local development and tests. Use Alembic migrations for
    PostgreSQL and any shared environment:
        alembic upgrade head
    """
    Base.metadata.create_all(bind=engine)


__all__ = [
    "Asset",
    "AuditLog",
    "Base",
    "Incident",
    "Playbook",
    "Prediction",
    "ResponseAction",
    "SecurityEvent",
    "SessionLocal",
    "User",
    "create_all_tables",
    "engine",
    "get_db",
]