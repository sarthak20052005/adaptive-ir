"""
Scenario Simulator API (spec sections 6 and 39).

GET  /api/scenarios                 - list the ten demonstration scenarios
GET  /api/scenarios/{id}            - one scenario with its event sequence
POST /api/scenarios/{id}/run        - execute it through the real pipeline
"""

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.rbac import require_analyst, require_any_user
from app.db.database import get_db
from app.models.user import User
from app.schemas.dashboard import (
    InvestigationResponse,
    ScenarioDetail,
    ScenarioListResponse,
    ScenarioSummary,
)
from app.services import (
    audit_service,
    incident_service,
    scenario_service,
)

router = APIRouter()


def _not_found(scenario_id: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=f"Unknown scenario: '{scenario_id}'",
    )


@router.get(
    "/scenarios",
    response_model=ScenarioListResponse,
    summary="List demonstration scenarios",
)
async def list_scenarios(
    current_user: User = Depends(require_any_user),
) -> ScenarioListResponse:
    scenarios = scenario_service.list_scenarios()
    return ScenarioListResponse(total=len(scenarios), scenarios=scenarios)


@router.get(
    "/scenarios/{scenario_id}",
    response_model=ScenarioDetail,
    summary="Get one scenario with its event sequence",
)
async def get_scenario(
    scenario_id: str,
    current_user: User = Depends(require_any_user),
) -> Dict[str, Any]:
    try:
        return scenario_service.get_scenario(scenario_id)
    except scenario_service.ScenarioNotFoundError as exc:
        raise _not_found(scenario_id) from exc


@router.post(
    "/scenarios/{scenario_id}/run",
    response_model=InvestigationResponse,
    summary="Execute a scenario end to end (predict, prioritize, playbook)",
)
async def run_scenario(
    scenario_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> Dict[str, Any]:
    """
    Run (or re-fetch) one demonstration scenario.

    The scenario's events are ingested as a real incident and pushed through
    the same prediction -> priority -> action ranker -> playbook pipeline as
    any other incident. Idempotent: an already analyzed scenario returns its
    existing investigation.
    """
    try:
        investigation = scenario_service.run_scenario(
            db, scenario_id, user_id=current_user.id
        )
    except scenario_service.ScenarioNotFoundError as exc:
        raise _not_found(scenario_id) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    incident = incident_service.get_incident(
        db, investigation["incident_id"]
    )
    if incident is not None:
        audit_service.create_audit_log(
            db=db,
            user_id=current_user.id,
            incident_id=incident.id,
            action="RUN_SCENARIO",
            details=(
                f"scenario_id={investigation.get('scenario_id')}, "
                f"predicted_tactic={investigation.get('predicted_tactic')}, "
                f"priority_score={investigation.get('priority_score')}"
            ),
        )
    return investigation
