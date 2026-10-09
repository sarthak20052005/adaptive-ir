"""
GET /api/configuration - engine configuration shown on the Configuration page
(spec section 11).
"""

from typing import Any, Dict

from fastapi import APIRouter, Depends

from app.config import settings
from app.core.constants import (
    ASSET_CRITICALITY_MAPPING,
    DEFAULT_PRIORITY_WEIGHTS,
    HUMAN_IN_THE_LOOP_NOTE,
    SUPPORTED_TACTICS,
    TACTIC_IDS,
)
from app.core.rbac import require_any_user
from app.models.user import User
from app.services import priority_engine, static_playbook

router = APIRouter()


@router.get(
    "/configuration",
    response_model=Dict[str, Any],
    summary="Priority weights, tactic risk table, supported tactics",
)
async def get_configuration(
    current_user: User = Depends(require_any_user),
) -> Dict[str, Any]:
    tactic_risk = priority_engine.load_tactic_risk()
    return {
        "priority_weights": dict(DEFAULT_PRIORITY_WEIGHTS),
        "priority_formula": (
            "0.45 x Tactic Risk + 0.40 x Asset Criticality "
            "+ 0.15 x Prediction Confidence"
        ),
        "risk_ranges": [
            {"min": low, "max": high, "label": label}
            for low, high, label in priority_engine.RISK_LABELS
        ],
        "asset_criticality_mapping": {
            str(key): value for key, value in ASSET_CRITICALITY_MAPPING.items()
        },
        "tactic_risk": {
            tactic: priority_engine.get_tactic_risk(tactic)
            for tactic in SUPPORTED_TACTICS
        },
        "tactic_risk_table": tactic_risk,
        "supported_tactics": list(SUPPORTED_TACTICS),
        "tactic_ids": dict(TACTIC_IDS),
        "static_playbooks": {
            tactic: static_playbook.static_order(tactic)
            for tactic in SUPPORTED_TACTICS
        },
        "prediction_backend": settings.prediction_backend,
        "human_in_the_loop_note": HUMAN_IN_THE_LOOP_NOTE,
    }
