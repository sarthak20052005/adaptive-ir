from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.config import settings
from app.core.dependencies import get_current_active_user
from app.core.security import create_access_token
from app.db.database import get_db
from app.models.user import User
from app.schemas.auth import Token, UserCreate, UserResponse
from app.services import auth_service

router = APIRouter()

CREDENTIALS_HEADERS = {"WWW-Authenticate": "Bearer"}


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
)
async def register(user: UserCreate, db: Session = Depends(get_db)) -> User:
    """
    Create an account.

    Open registration is enabled for this research prototype so the team can
    create analyst accounts quickly. For any real deployment this route should
    be restricted to administrators.
    """
    try:
        return auth_service.create_user(db=db, user=user)
    except auth_service.DuplicateUsernameError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except auth_service.DuplicateEmailError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post("/login", response_model=Token, summary="Exchange credentials for a JWT")
async def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
) -> Token:
    """
    Authenticate with OAuth2 password flow (Swagger "Authorize" button works).
    """
    try:
        user = auth_service.authenticate_user(
            db, form_data.username, form_data.password
        )
    except auth_service.InvalidCredentialsError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers=CREDENTIALS_HEADERS,
        ) from exc

    expires_minutes: Optional[int] = settings.access_token_expire_minutes
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role},
        expires_delta=timedelta(minutes=expires_minutes),
    )
    return Token(access_token=access_token, expires_in=expires_minutes)


@router.get("/me", response_model=UserResponse, summary="Current user profile")
async def read_current_user(current_user: User = Depends(get_current_active_user)) -> User:
    return current_user