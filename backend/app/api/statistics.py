"""
GET /api/statistics - dashboard overview numbers (spec section 11).
"""

from typing import Any, Dict

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.rbac import require_any_user
from app.db.database import get_db
from app.models.user import User
from app.services import statistics_service

router = APIRouter()


@router.get(
    "/statistics",
    response_model=Dict[str, Any],
    summary="Overview statistics (all computed from the database)",
)
async def get_statistics(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_user),
) -> Dict[str, Any]:
    return statistics_service.compute_statistics(db)
