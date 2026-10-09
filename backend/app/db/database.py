"""
Database session and engine configuration.

The engine is built from `settings.database_url`, so the same code runs against
PostgreSQL (deployment) and SQLite (local development and tests) without
changes.
"""

import logging
from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import settings

logger = logging.getLogger(__name__)

SQLALCHEMY_DATABASE_URL = settings.database_url
IS_SQLITE = SQLALCHEMY_DATABASE_URL.startswith("sqlite")


def build_engine(database_url: str) -> Engine:
    """Create an engine with driver-appropriate options."""
    if database_url.startswith("sqlite"):
        # SQLite needs check_same_thread=False for FastAPI's threadpool.
        return create_engine(
            database_url,
            connect_args={"check_same_thread": False},
            pool_pre_ping=True,
        )
    return create_engine(
        database_url,
        pool_pre_ping=True,
        pool_size=5,
        max_overflow=10,
    )


engine: Engine = build_engine(SQLALCHEMY_DATABASE_URL)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


def get_db() -> Generator[Session, None, None]:
    """
    FastAPI dependency yielding a request-scoped session.

    The session is always closed, including when the handler raises.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()