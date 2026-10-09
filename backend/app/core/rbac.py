from typing import Callable

from fastapi import Depends, HTTPException, status

from app.core.dependencies import get_current_active_user
from app.models.user import User


def require_roles(*allowed_roles: str) -> Callable[..., User]:
    """
    Build a dependency that enforces role-based access control.

    Usage:
        @router.post("/", dependencies=[Depends(require_roles("admin", "analyst"))])

    Denied requests receive 403 with the caller's role and the required roles so
    the frontend can explain the failure (never the password or token).
    """

    async def role_checker(current_user: User = Depends(get_current_active_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Role '{current_user.role}' is not permitted for this operation. "
                    f"Required role(s): {', '.join(allowed_roles)}"
                ),
            )
        return current_user

    return role_checker


require_admin = require_roles("admin")
require_analyst = require_roles("admin", "analyst")
require_any_user = require_roles("admin", "analyst", "viewer")