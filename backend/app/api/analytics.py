"""
GET /api/analytics - ML evaluation + static-vs-adaptive analysis
(spec section 12).
"""

from typing import Any, Dict

from fastapi import APIRouter, Depends

from app.core.rbac import require_any_user
from app.models.user import User
from app.services import analytics_service

router = APIRouter()


@router.get(
    "/analytics",
    response_model=Dict[str, Any],
    summary="Model metrics, confusion matrix, feature importance, comparison",
)
async def get_analytics(
    current_user: User = Depends(require_any_user),
) -> Dict[str, Any]:
    return analytics_service.compute_analytics()
