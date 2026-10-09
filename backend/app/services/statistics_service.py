"""
Dashboard statistics.

Everything is computed from the database - no values are hard-coded, so the
dashboard reflects whatever the prediction + decision engines actually produced.
"""

from typing import Any, Dict

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.constants import ACTIVE_INCIDENT_STATUSES, INCIDENT_STATUSES
from app.models.asset import Asset
from app.models.incident import Incident
from app.services import playbook_service, static_playbook

INACTIVE_STATUSES = tuple(
    status for status in INCIDENT_STATUSES if status not in ACTIVE_INCIDENT_STATUSES
)

SEVERITY_KEYS = ("critical_incidents", "high_incidents", "medium_incidents", "low_incidents")
SEVERITY_LABELS = {"CRITICAL": "critical_incidents", "HIGH": "high_incidents",
                   "MEDIUM": "medium_incidents", "LOW": "low_incidents"}


def compute_statistics(db: Session) -> Dict[str, Any]:
    """Return the statistics payload consumed by the overview dashboard."""
    incidents = db.query(Incident).all()
    active = [i for i in incidents if i.status not in INACTIVE_STATUSES]

    analyzed = [i for i in incidents if i.risk_level]
    confidences = [
        i.prediction_confidence
        for i in incidents
        if i.prediction_confidence is not None
    ]

    severity_counts = {key: 0 for key in SEVERITY_KEYS}
    for incident in analyzed:
        key = SEVERITY_LABELS.get((incident.risk_level or "").upper())
        if key:
            severity_counts[key] += 1

    active_severity_counts = {
        label: sum(1 for i in active if (i.risk_level or "").upper() == label)
        for label in SEVERITY_LABELS
    }

    tactic_distribution: Dict[str, int] = {}
    for incident in analyzed:
        tactic = incident.predicted_tactic or "Unknown"
        tactic_distribution[tactic] = tactic_distribution.get(tactic, 0) + 1

    severity_distribution = {
        label.title(): count for label, count in active_severity_counts.items()
    }

    active_assets = db.query(func.count(Asset.id)).filter(Asset.is_active.is_(True)).scalar() or 0

    # Assets currently carrying at least one active incident.
    assets_under_investigation = (
        db.query(func.count(func.distinct(Incident.asset_id)))
        .filter(
            Incident.asset_id.isnot(None),
            Incident.status.notin_(INACTIVE_STATUSES),
        )
        .scalar()
        or 0
    )

    average_confidence = (
        round(sum(confidences) / len(confidences), 4) if confidences else 0.0
    )

    adaptive_rate = _adaptive_response_rate(db, analyzed)

    return {
        "active_incidents": len(active),
        "critical_incidents": active_severity_counts["CRITICAL"],
        "high_incidents": active_severity_counts["HIGH"],
        "medium_incidents": active_severity_counts["MEDIUM"],
        "low_incidents": active_severity_counts["LOW"],
        "total_incidents": len(incidents),
        "analyzed_incidents": len(analyzed),
        "active_assets": active_assets,
        "assets_under_investigation": assets_under_investigation,
        "average_confidence": average_confidence,
        "adaptive_response_rate": adaptive_rate,
        "tactic_distribution": tactic_distribution,
        "severity_distribution": severity_distribution,
    }


def _adaptive_response_rate(db: Session, analyzed_incidents) -> float:
    """
    Fraction of analyzed incidents whose adaptive ordering actually differs
    from the static SOP. 0.0 when nothing has been analyzed yet.
    """
    if not analyzed_incidents:
        return 0.0

    changed = 0
    evaluated = 0
    for incident in analyzed_incidents:
        if not incident.predicted_tactic:
            continue
        playbook = playbook_service.get_latest_playbook(db, incident.id)
        if playbook is None or not playbook.response_actions:
            continue
        evaluated += 1
        adaptive = [action.action_name for action in
                    sorted(playbook.response_actions, key=lambda a: a.rank)]
        static = static_playbook.static_order(incident.predicted_tactic)
        if static and adaptive != static:
            changed += 1

    if not evaluated:
        return 0.0
    return round(changed / evaluated, 4)
