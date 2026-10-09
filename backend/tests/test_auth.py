"""Authentication, JWT and role-based access control tests."""

import time

from datetime import datetime, timedelta, timezone

from jose import jwt

from app.config import settings
from app.core.security import create_access_token, decode_token


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def test_register_creates_a_user(client):
    response = client.post(
        "/api/auth/register",
        json={
            "username": "soc_analyst",
            "email": "soc@example.com",
            "password": "StrongPass123",
            "role": "analyst",
        },
    )

    assert response.status_code == 201
    body = response.json()
    assert body["username"] == "soc_analyst"
    assert body["role"] == "analyst"
    assert body["is_active"] is True
    assert "password" not in body
    assert "password_hash" not in body


def test_register_never_echoes_the_password(client):
    response = client.post(
        "/api/auth/register",
        json={
            "username": "echo_test",
            "email": "echo@example.com",
            "password": "SuperSecret123",
            "role": "viewer",
        },
    )

    assert "SuperSecret123" not in response.text


def test_register_rejects_a_duplicate_username(client):
    payload = {
        "username": "duplicate_user",
        "email": "first@example.com",
        "password": "StrongPass123",
        "role": "analyst",
    }
    client.post("/api/auth/register", json=payload)

    response = client.post(
        "/api/auth/register",
        json={**payload, "email": "second@example.com"},
    )

    assert response.status_code == 409
    assert "already registered" in response.json()["detail"].lower()


def test_register_rejects_a_duplicate_email(client):
    payload = {
        "username": "user_one",
        "email": "shared@example.com",
        "password": "StrongPass123",
        "role": "analyst",
    }
    client.post("/api/auth/register", json=payload)

    response = client.post(
        "/api/auth/register",
        json={**payload, "username": "user_two"},
    )

    assert response.status_code == 409


def test_register_rejects_a_short_password(client):
    response = client.post(
        "/api/auth/register",
        json={
            "username": "weak",
            "email": "weak@example.com",
            "password": "short",
            "role": "viewer",
        },
    )

    assert response.status_code == 422


def test_register_rejects_an_invalid_role(client):
    response = client.post(
        "/api/auth/register",
        json={
            "username": "bad_role",
            "email": "bad@example.com",
            "password": "StrongPass123",
            "role": "superuser",
        },
    )

    assert response.status_code == 422


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------

def test_login_returns_a_bearer_token(client):
    client.post(
        "/api/auth/register",
        json={
            "username": "login_user",
            "email": "login@example.com",
            "password": "StrongPass123",
            "role": "analyst",
        },
    )

    response = client.post(
        "/api/auth/login",
        data={"username": "login_user", "password": "StrongPass123"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"]


def test_login_rejects_a_wrong_password(client):
    client.post(
        "/api/auth/register",
        json={
            "username": "pw_user",
            "email": "pw@example.com",
            "password": "StrongPass123",
            "role": "analyst",
        },
    )

    response = client.post(
        "/api/auth/login",
        data={"username": "pw_user", "password": "WrongPass999"},
    )

    assert response.status_code == 401
    assert "incorrect" in response.json()["detail"].lower()


def test_login_rejects_an_unknown_user(client):
    response = client.post(
        "/api/auth/login",
        data={"username": "ghost", "password": "StrongPass123"},
    )

    assert response.status_code == 401


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------

def test_token_is_accepted_by_protected_endpoint(client, auth_headers):
    response = client.get("/api/auth/me", headers=auth_headers)
    assert response.status_code == 200


def test_protected_endpoint_requires_a_token(client):
    response = client.get("/api/auth/me")
    assert response.status_code == 401


def test_malformed_token_is_rejected(client):
    response = client.get(
        "/api/auth/me", headers={"Authorization": "Bearer not-a-real-token"}
    )
    assert response.status_code == 401


def test_token_signed_with_the_wrong_secret_is_rejected(client):
    forged = jwt.encode(
        {"sub": "analyst_test", "exp": datetime.now(timezone.utc) + timedelta(hours=1)},
        "attacker-secret-key",
        algorithm="HS256",
    )
    response = client.get("/api/auth/me", headers={"Authorization": f"Bearer {forged}"})
    assert response.status_code == 401


def test_expired_token_is_rejected(client, auth_headers, db_session):
    from app.models.user import User

    user = db_session.query(User).filter_by(username="analyst_test").first()
    expired = jwt.encode(
        {
            "sub": user.username,
            "exp": datetime.now(timezone.utc) - timedelta(minutes=5),
        },
        settings.secret_key,
        algorithm=settings.algorithm,
    )

    response = client.get(
        "/api/auth/me", headers={"Authorization": f"Bearer {expired}"}
    )
    assert response.status_code == 401


def test_create_access_token_round_trips(client, auth_headers, db_session):
    from app.models.user import User

    user = db_session.query(User).filter_by(username="analyst_test").first()
    token = create_access_token({"sub": user.username}, timedelta(minutes=5))
    claims = decode_token(token)

    assert claims["sub"] == user.username
    assert "exp" in claims


def test_password_is_never_stored_in_plaintext(client, db_session):
    from app.models.user import User

    client.post(
        "/api/auth/register",
        json={
            "username": "hash_check",
            "email": "hash@example.com",
            "password": "PlainTextSecret123",
            "role": "analyst",
        },
    )
    user = db_session.query(User).filter_by(username="hash_check").first()

    assert "PlainTextSecret123" not in user.password_hash
    assert user.password_hash.startswith("$2")


# ---------------------------------------------------------------------------
# Role-based access control
# ---------------------------------------------------------------------------

def test_viewer_cannot_create_an_incident(client, viewer_headers, critical_asset):
    response = client.post(
        "/api/incidents",
        headers=viewer_headers,
        json={"incident_id": "INC-VIEW", "title": "Viewer attempt"},
    )

    assert response.status_code == 403
    assert "not permitted" in response.json()["detail"]


def test_viewer_can_read_incidents(client, viewer_headers, critical_incident):
    response = client.get("/api/incidents", headers=viewer_headers)
    assert response.status_code == 200


def test_viewer_cannot_run_analysis(client, viewer_headers, critical_incident):
    response = client.post(
        f"/api/incidents/{critical_incident['incident_id']}/analyze",
        headers=viewer_headers,
    )
    assert response.status_code == 403


def test_analyst_can_run_analysis(client, auth_headers, critical_incident):
    response = client.post(
        f"/api/incidents/{critical_incident['incident_id']}/analyze",
        headers=auth_headers,
    )
    assert response.status_code == 200


def test_inactive_user_is_rejected(client, auth_headers, db_session):
    """A token issued before deactivation must stop working."""
    from app.models.user import User

    analyst = db_session.query(User).filter_by(username="analyst_test").first()
    analyst.is_active = False
    db_session.commit()

    response = client.get("/api/auth/me", headers=auth_headers)
    assert response.status_code == 403


# ---------------------------------------------------------------------------
# Error hygiene
# ---------------------------------------------------------------------------

def test_login_failure_does_not_leak_password_or_token(client):
    response = client.post(
        "/api/auth/login",
        data={"username": "nobody", "password": "GuessMe12345"},
    )

    assert response.status_code == 401
    assert "GuessMe12345" not in response.text
    assert "eyJ" not in response.text