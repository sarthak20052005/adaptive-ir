"""
Password hashing and JWT issuance.

Uses the `bcrypt` library directly rather than passlib: passlib 1.7.x is
unmaintained and breaks against bcrypt >= 4.1, while bcrypt is the reference
implementation of the algorithm. Passwords are only ever stored as bcrypt
hashes; plaintext is never persisted or logged.
"""

import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import bcrypt
from jose import jwt

from app.config import settings

# bcrypt silently truncates input beyond 72 bytes; reject rather than truncate.
MAX_PASSWORD_BYTES = 72

# Cost factor 12 is a reasonable academic-prototype default.
BCRYPT_ROUNDS = 12

SUBJECT_CLAIM = "sub"
ROLE_CLAIM = "role"
TOKEN_TYPE_CLAIM = "type"
ACCESS_TOKEN_TYPE = "access"


def _hash_password(password: str) -> bytes:
    return bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt(rounds=BCRYPT_ROUNDS),
    )


def get_password_hash(password: str) -> str:
    """Hash a plaintext password with bcrypt."""
    encoded = password.encode("utf-8")
    if len(encoded) > MAX_PASSWORD_BYTES:
        raise ValueError(
            f"Password must not exceed {MAX_PASSWORD_BYTES} bytes when UTF-8 encoded"
        )
    return _hash_password(password).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a plaintext password against a bcrypt hash.

    Uses a constant-time comparison via bcrypt itself, and returns False rather
    than raising when the stored hash is malformed.
    """
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"), hashed_password.encode("utf-8")
        )
    except (ValueError, TypeError):
        return False


def dummy_verify() -> None:
    """
    Perform a throwaway hash comparison.

    Called when a login is attempted for an unknown username so that response
    timing does not reveal which usernames exist.
    """
    _hash_password(secrets.token_urlsafe(16))
    verify_password(
        "dummy-password",
        "$2b$12$C6UzMDM.H6dfI/f/IKcEe.7Ct1Jtqk1Z0MvY5rLYjOwx3L1T5k4m",
    )


def password_matches_constant_time(plain: str, hashed: str) -> bool:
    """Compare a password to a hash and normalise the result to a bool."""
    try:
        return bool(verify_password(plain, hashed))
    except Exception:  # pragma: no cover - defensive
        return False


def create_access_token(
    data: Dict[str, Any],
    expires_delta: Optional[timedelta] = None,
) -> str:
    """
    Create a signed JWT access token.

    `sub` identifies the user and `exp` (UTC) is always set.
    """
    to_encode: Dict[str, Any] = dict(data)
    to_encode.setdefault(TOKEN_TYPE_CLAIM, ACCESS_TOKEN_TYPE)

    lifetime = expires_delta or timedelta(
        minutes=settings.access_token_expire_minutes
    )
    to_encode["exp"] = datetime.now(timezone.utc) + lifetime

    return jwt.encode(to_encode, settings.secret_key, algorithm=settings.algorithm)


def decode_token(token: str) -> Dict[str, Any]:
    """Decode and verify a JWT. Raises JWTError when invalid or expired."""
    return jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])


def constant_time_equals(left: str, right: str) -> bool:
    """Timing-safe string comparison helper."""
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))