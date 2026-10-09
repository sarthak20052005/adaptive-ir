"""
Shared pytest fixtures.

Every test module gets an isolated SQLite database, so tests are independent and
repeatable regardless of execution order.

Environment variables are configured at import time, BEFORE `app.config` is
imported, because Settings is instantiated once at module import.
"""

import os

os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-tests-only")
os.environ.setdefault("DATABASE_URL", "sqlite:///./test_suite.db")
os.environ.setdefault("LOG_LEVEL", "WARNING")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker, Session  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.db.base import Base  # noqa: E402
from app.db import database as database_module  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def db_session() -> Session:
    """Provide a session bound to a fresh in-memory SQLite database."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    testing_session_factory = sessionmaker(
        autocommit=False, autoflush=False, bind=engine
    )
    Base.metadata.create_all(bind=engine)

    session = testing_session_factory()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def client(db_session: Session) -> TestClient:
    """FastAPI test client whose DB dependency uses the isolated test database."""

    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[database_module.get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def _register_and_login(client: TestClient, username: str, role: str) -> dict:
    credentials = {
        "username": username,
        "email": f"{username}@example.com",
        "password": "StrongPass123",
        "role": role,
    }
    registration = client.post("/api/auth/register", json=credentials)
    assert registration.status_code == 201, registration.text

    login = client.post(
        "/api/auth/login",
        data={"username": username, "password": credentials["password"]},
    )
    assert login.status_code == 200, login.text
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


@pytest.fixture()
def auth_headers(client: TestClient) -> dict:
    """Analyst user + Authorization header."""
    return _register_and_login(client, "analyst_test", "analyst")


@pytest.fixture()
def admin_headers(client: TestClient) -> dict:
    """Admin user + Authorization header."""
    return _register_and_login(client, "admin_test", "admin")


@pytest.fixture()
def viewer_headers(client: TestClient) -> dict:
    """Read-only viewer user + Authorization header."""
    return _register_and_login(client, "viewer_test", "viewer")


@pytest.fixture()
def critical_asset(client: TestClient, auth_headers: dict) -> dict:
    """A CRITICAL asset (criticality 4) - a domain controller."""
    response = client.post(
        "/api/assets",
        headers=auth_headers,
        json={
            "asset_id": "DC-01",
            "hostname": "DC-01",
            "asset_type": "Domain Controller",
            "business_role": "Active Directory",
            "owner": "identity-team",
            "environment": "production",
            "criticality": 4,
            "location": "datacenter-1",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


@pytest.fixture()
def low_asset(client: TestClient, auth_headers: dict) -> dict:
    """A LOW criticality asset (criticality 1) - a workstation."""
    response = client.post(
        "/api/assets",
        headers=auth_headers,
        json={
            "asset_id": "WS-01",
            "hostname": "WS-01",
            "asset_type": "Workstation",
            "business_role": "End user",
            "owner": "it-support",
            "environment": "production",
            "criticality": 1,
            "location": "office-floor-2",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


@pytest.fixture()
def critical_incident(
    client: TestClient, auth_headers: dict, critical_asset: dict
) -> dict:
    """Incident INC-001 attached to the CRITICAL domain controller."""
    response = client.post(
        "/api/incidents",
        headers=auth_headers,
        json={
            "incident_id": "INC-001",
            "title": "Suspicious authentication activity on DC-01",
            "description": "Failed logons followed by successful access.",
            "severity": "HIGH",
            "status": "NEW",
            "asset_id": critical_asset["id"],
        },
    )
    assert response.status_code == 201, response.text
    return response.json()