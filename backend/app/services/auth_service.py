from typing import Any, Optional

from sqlalchemy.orm import Session

from app.core import security
from app.core.security import get_password_hash, verify_password
from app.models.user import User
from app.schemas.auth import UserCreate

DUPLICATE_USERNAME = "Username already registered"
DUPLICATE_EMAIL = "Email already registered"
INVALID_CREDENTIALS = "Incorrect username or password"


class DuplicateUsernameError(Exception):
    """Raised when a username is already taken."""


class DuplicateEmailError(Exception):
    """Raised when an email is already registered."""


class InvalidCredentialsError(Exception):
    """Raised when login credentials do not match a user."""


def get_user_by_username(db: Session, username: str) -> Optional[User]:
    """Fetch a user by username (parameterised query, injection-safe)."""
    return db.query(User).filter(User.username == username).first()


def get_user_by_email(db: Session, email: str) -> Optional[User]:
    return db.query(User).filter(User.email == email).first()


def get_user_by_id(db: Session, user_id: int) -> Optional[User]:
    return db.query(User).filter(User.id == user_id).first()


def create_user(db: Session, user: UserCreate) -> User:
    """
    Create a user, storing only a bcrypt hash of the password.

    Raises DuplicateUsernameError / DuplicateEmailError when the identity is
    already taken, so routes can map them to 409 responses.
    """
    if get_user_by_username(db, user.username):
        raise DuplicateUsernameError(DUPLICATE_USERNAME)
    if get_user_by_email(db, user.email):
        raise DuplicateEmailError(DUPLICATE_EMAIL)

    db_user = User(
        username=user.username,
        email=user.email,
        password_hash=get_password_hash(user.password),
        role=user.role,
        is_active=True,
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user


def authenticate_user(db: Session, username: str, password: str) -> User:
    """
    Verify credentials and return the user.

    Raises InvalidCredentialsError on any failure. A dummy hash is verified when
    the user does not exist so response timing does not reveal valid usernames.
    """
    user = get_user_by_username(db, username)

    if user is None:
        # Equalise timing so response time does not reveal valid usernames.
        security.dummy_verify()
        raise InvalidCredentialsError(INVALID_CREDENTIALS)

    if not verify_password(password, user.password_hash):
        raise InvalidCredentialsError(INVALID_CREDENTIALS)

    if not user.is_active:
        raise InvalidCredentialsError("User account is inactive")

    return user


def set_user_active(db: Session, user_id: int, is_active: bool) -> Optional[User]:
    user = get_user_by_id(db, user_id)
    if user is None:
        return None
    user.is_active = is_active
    db.commit()
    db.refresh(user)
    return user