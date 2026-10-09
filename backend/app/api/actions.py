from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query

from app.core.constants import SUPPORTED_TACTICS
from app.core.rbac import require_analyst
from app.models.user import User
from app.services import action_ranker, priority_engine

router = APIRouter()


@router.get("/actions", summary="Response-action library (optionally filtered)")
def list_actions(
    tactic: Optional[str] = Query(
        default=None, description="Filter by MITRE ATT&CK tactic"
    ),
    current_user: User = Depends(require_analyst),
) -> Dict[str, Any]:
    """
    Expose the curated response-action library so the frontend can render the
    available actions and their approval requirements per tactic.

    These are RECOMMENDATIONS for analyst review. Nothing here is executed by
    the backend.
    """
    library = action_ranker.load_response_actions()

    if tactic:
        return {"tactic": tactic, "actions": list(library.get(tactic, []))}

    return {
        "tactics": list(library.keys()) or SUPPORTED_TACTICS,
        "actions": [
            {"tactic": tactic_name, **action}
            for tactic_name, tactic_actions in library.items()
            for action in tactic_actions
        ],
    }


@router.get("/actions/tactics", summary="Supported tactics with configured risk")
def list_tactic_risks(
    current_user: User = Depends(require_analyst),
) -> Dict[str, Any]:
    """Return each supported tactic with its configured prototype risk value."""
    risks = priority_engine.load_tactic_risk()
    return {
        "tactics": [
            {
                "tactic": name,
                "risk": risks.get(name),
                "action_count": len(
                    action_ranker.load_response_actions().get(name, [])
                ),
            }
            for name in SUPPORTED_TACTICS
        ],
        "note": (
            "Tactic risk values are experimental prototype parameters for this "
            "academic project, not universal cybersecurity risk scores."
        ),
    }