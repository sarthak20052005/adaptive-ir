"""
Investigation view: the single canonical object behind the Incident
Investigation page, the Scenario Simulator result and GET /api/playbooks/{id}.

Everything comes from actual engine output (prediction provider, priority
engine, action ranker, static SOP) - no value is hard-coded per scenario.
"""

from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.config import settings
from app.models.incident import Incident
from app.models.prediction import Prediction
from app.services import (
    asset_service,
    event_service,
    playbook_service,
    prediction_service,
    priority_engine,
    reasoning as reasoning_service,
    static_playbook,
)
from app.services.prediction_provider import BasePredictionService

HUMAN_IN_THE_LOOP_NOTE = (
    "Recommendations only. This research prototype does not perform "
    "autonomous response. Irreversible or high-impact actions require "
    "explicit analyst approval."
)

CRITICALITY_BUSINESS_IMPACT = {
    1: "Low",
    2: "Medium",
    3: "High",
    4: "Very High",
}


def _severity_label(incident: Incident) -> Optional[str]:
    """Severity as displayed (title case), sourced from the priority engine."""
    if incident.risk_level:
        return incident.risk_level.title()
    if incident.severity:
        return incident.severity.title()
    return None


def _event_payload(event: Any) -> Dict[str, Any]:
    return {
        "event_id": event.event_id,
        "timestamp": event.timestamp.isoformat() if event.timestamp else None,
        "host": event.host,
        "event_type": event.event_type,
        "username": event.username,
        "process_name": event.process_name,
        "parent_process": event.parent_process,
        "command_line": event.command_line,
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "technique_id": event.technique_id,
        "tactic": event.tactic,
    }


def _techniques(events: List[Any]) -> List[str]:
    """Unique technique ids in first-seen order."""
    seen: List[str] = []
    for event in events:
        technique = event.technique_id
        if technique and technique not in seen:
            seen.append(technique)
    return seen


def _top_predictions(incident: Incident, events: List[Any]) -> List[Dict[str, Any]]:
    """
    Alternative predictions for the ML card.

    Recomputed on read (inference is ~1 ms and deterministic); returns an
    empty list if the provider cannot produce alternatives.
    """
    if not events:
        return []
    try:
        provider = prediction_service.get_prediction_service(
            settings.prediction_backend
        )
        result = provider.predict(
            incident.incident_id,
            [BasePredictionService._to_payload(e) for e in events],
        )
        return result.top_predictions
    except Exception:  # noqa: BLE001 - the investigation must never fail here
        return []


def build_investigation(db: Session, incident: Incident) -> Dict[str, Any]:
    """Assemble the full investigation object for one incident."""
    asset = asset_service.get_asset_by_id(db, incident.asset_id) if incident.asset_id else None
    events = event_service.get_events_for_incident(db, incident.id)
    playbook = playbook_service.get_latest_playbook(db, incident.id)

    predicted_tactic = incident.predicted_tactic
    analyzed = bool(predicted_tactic and incident.risk_level)

    asset_ctx: Optional[Dict[str, Any]] = None
    if asset is not None:
        asset_ctx = {
            "asset_id": asset.asset_id,
            "name": asset.hostname or asset.asset_id,
            "hostname": asset.hostname,
            "type": asset.asset_type,
            "asset_type": asset.asset_type,
            "business_role": asset.business_role,
            "criticality": asset.criticality,
            "criticality_normalized": asset.criticality_normalized,
            "business_impact": CRITICALITY_BUSINESS_IMPACT.get(asset.criticality, "Unknown"),
        }

    static_steps: List[Dict[str, Any]] = []
    adaptive_steps: List[Dict[str, Any]] = []
    points: List[str] = []
    explanation: Optional[str] = None
    tactic_risk: Optional[float] = None

    if analyzed and predicted_tactic:
        tactic_risk = priority_engine.get_tactic_risk(predicted_tactic)

        static_steps = static_playbook.generate_static_playbook(
            predicted_tactic,
            asset_ctx or {},
            {"incident_id": incident.incident_id},
        )

        if playbook is not None:
            adaptive_steps = [
                {
                    "id": action.id,
                    "rank": action.rank,
                    "action": action.action_name,
                    "description": action.description,
                    "priority": action.priority,
                    "severity": action.severity,
                    "category": action.category,
                    "reason": action.reason,
                    "requires_approval": action.requires_approval,
                    "execution_status": action.execution_status,
                }
                for action in sorted(
                    playbook.response_actions, key=lambda a: a.rank
                )
            ]

        points, explanation = reasoning_service.build_reasoning(
            tactic=predicted_tactic,
            confidence=incident.prediction_confidence or 0.0,
            tactic_risk=tactic_risk,
            asset_criticality=asset.criticality if asset else 1,
            priority_score=incident.priority_score or 0.0,
            severity=_severity_label(incident) or "Unknown",
            static_steps=static_steps,
            adaptive_steps=adaptive_steps,
            asset=asset_ctx or {},
        )

    latest_prediction = (
        db.query(Prediction)
        .filter(Prediction.incident_id == incident.id)
        .order_by(Prediction.id.desc())
        .first()
    )

    return {
        "incident_id": incident.incident_id,
        "scenario_id": incident.scenario_id,
        "title": incident.title,
        "description": incident.description,
        "status": incident.status,
        "created_at": incident.created_at.isoformat() if incident.created_at else None,
        "analyzed": analyzed,
        "predicted_tactic": predicted_tactic,
        "prediction_confidence": incident.prediction_confidence,
        "confidence": incident.prediction_confidence,
        "tactic_risk": tactic_risk,
        "priority_score": incident.priority_score,
        "severity": _severity_label(incident),
        "risk_level": incident.risk_level,
        "asset": asset_ctx,
        "events": [_event_payload(event) for event in events],
        "techniques": _techniques(events),
        "static_playbook": static_steps,
        "adaptive_playbook": adaptive_steps,
        "reasoning": points,
        "explanation": explanation,
        "top_predictions": _top_predictions(incident, events),
        "prediction_meta": {
            "model_name": latest_prediction.model_name if latest_prediction else None,
            "model_version": latest_prediction.model_version if latest_prediction else None,
            "inference_time_ms": latest_prediction.inference_time_ms if latest_prediction else None,
        },
        "playbook_version": playbook.version if playbook else None,
        "human_in_the_loop": HUMAN_IN_THE_LOOP_NOTE,
    }
