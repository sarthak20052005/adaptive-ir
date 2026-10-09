"""Create tables directly from ORM metadata (development / tests only).

Usage:
    python -m app.db.init_db

For PostgreSQL or any shared environment, use Alembic instead:
    alembic upgrade head
"""

import structlog

from app.db.base import Base, engine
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


def main() -> None:
    logger = structlog.get_logger("db.init")
    logger.info("creating_tables", dialect=engine.dialect.name)

    Base.metadata.create_all(bind=engine)

    tables = ", ".join(sorted(Base.metadata.tables))
    logger.info("tables_ready", tables=tables)


if __name__ == "__main__":
    main()