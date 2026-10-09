from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy.orm import Session

from app.core.constants import (
    ACTION_EXECUTION_STATUS_PENDING,
    ACTION_EXECUTION_STATUSES,
)
from app.models.incident import Incident
from app.models.playbook import Playbook
from app.models.response_action import ResponseAction
from app.schemas.response_action import ActionStatusUpdate


class AssetNotFoundError(Exception):
    """Raised when an incident has no usable associated asset."""


class PlaybookNotFoundError(Exception):
    """Raised when no playbook exists yet for an incident."""


def get_latest_playbook(db: Session, incident_db_id: int) -> Optional[Playbook]:
    """Return the newest playbook for an incident, or None."""
    playbook = (
        db.query(Playbook)
        .filter(Playbook.incident_id == incident_db_id)
        .order_by(Playbook.version.desc())
        .first()
    )
    if playbook is not None:
        # Ensure the lazily-loaded actions collection is available after commit.
        db.refresh(playbook)
    return playbook


def get_playbook_action(
    db: Session, incident_db_id: int, action_id: int
) -> Optional[ResponseAction]:
    """Fetch a single action belonging to the latest playbook of an incident."""
    return (
        db.query(ResponseAction)
        .join(Playbook, ResponseAction.playbook_id == Playbook.id)
        .filter(
            Playbook.incident_id == incident_db_id,
            ResponseAction.id == action_id,
        )
        .first()
    )


def update_action_status(
    db: Session,
    incident_db_id: int,
    action_id: int,
    update: ActionStatusUpdate,
    user_id: Optional[int] = None,
) -> ResponseAction:
    """
    Record an analyst decision on a recommended action.

    This is the human-in-the-loop checkpoint: the system records approval or
    rejection, it never performs the action itself.

    Raises PlaybookNotFoundError when the action does not exist.
    """
    if update.execution_status not in ACTION_EXECUTION_STATUSES:
        raise ValueError(
            f"execution_status must be one of: "
            f"{', '.join(ACTION_EXECUTION_STATUSES)}"
        )

    action = get_playbook_action(db, incident_db_id, action_id)
    if action is None:
        raise PlaybookNotFoundError("Response action not found for this incident")

    # An action that requires approval cannot jump straight to COMPLETED.
    if (
        action.requires_approval
        and update.execution_status == ACTION_EXECUTION_STATUS_PENDING
        and action.execution_status == "APPROVED"
    ):
        raise ValueError("An approved action cannot be reset to PENDING")

    action.execution_status = update.execution_status
    db.commit()
    db.refresh(action)

    return action