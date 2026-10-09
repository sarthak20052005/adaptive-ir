from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.config import settings
from app.core.constants import (
    ACTION_EXECUTION_STATUS_PENDING,
    HUMAN_IN_THE_LOOP_NOTE,
    INCIDENT_STATUS_NEW,
    INCIDENT_STATUS_TRIAGED,
    PLAYBOOK_STATUS_DRAFT,
)
from app.models.incident import Incident
from app.models.playbook import Playbook
from app.models.response_action import ResponseAction
from app.services import (
    asset_service,
    audit_service,
    event_service,
    playbook_generator,
    playbook_service,
    prediction_service,
    priority_engine,
)


ACTION_ANALYZE_INCIDENT = "ANALYZE_INCIDENT"

ACTION_NOT_FOUND = "Incident has no associated asset"

ASSET_NOT_FOUND = "Asset not found for incident"


def _next_playbook_version(db: Session, incident_db_id: int) -> int:
    """Next sequential playbook version for an incident."""
    latest = (
        db.query(Playbook)
        .filter(Playbook.incident_id == incident_db_id)
        .order_by(Playbook.version.desc())
        .first()
    )
    return 1 if latest is None else latest.version + 1


def analyze_incident(db: Session, incident: Incident, user_id: int) -> Dict[str, Any]:
    """
    Full adaptive analysis pipeline.

    Incident -> Prediction -> Tactic Risk -> Asset Criticality ->
    Priority Score -> Risk Level -> Action Ranking -> Playbook

    Persists prediction, playbook, ranked actions, incident summary and an
    audit entry. Returns the dashboard-ready analysis payload.

    This service is deliberately independent of the ML implementation: it only
    depends on the PredictionService interface.
    """
    if incident.asset_id is None:
        raise ValueError(ACTION_NOT_FOUND)

    asset = asset_service.get_asset_by_id(db, incident.asset_id)
    if asset is None:
        raise ValueError(ASSET_NOT_FOUND)

    # 1. ML prediction via the PredictionProvider abstraction.
    #    Swap `settings.prediction_backend` to "ml" once the real model lands.
    events = event_service.get_events_for_incident(db, incident.id)
    provider = prediction_service.get_prediction_service(settings.prediction_backend)
    pred_data = provider.predict_from_events(incident.incident_id, events)
    predicted_tactic = pred_data["predicted_tactic"]
    confidence = pred_data["confidence"]

    # 2. Tactic risk + priority score + risk level
    tactic_risk = priority_engine.get_tactic_risk(predicted_tactic)
    priority_score, risk_level = priority_engine.calculate_priority_score(
        tactic_risk=tactic_risk,
        asset_criticality=asset.criticality,
        prediction_confidence=confidence,
    )

    # 3. Adaptive action ranking + playbook content
    asset_data = {
        "asset_id": asset.asset_id,
        "hostname": asset.hostname,
        "asset_type": asset.asset_type,
        "criticality": asset.criticality,
        "criticality_normalized": asset.criticality_normalized,
        "business_role": asset.business_role,
    }
    incident_data = {"incident_id": incident.incident_id, "title": incident.title}

    playbook_data = playbook_generator.generate_playbook(
        predicted_tactic=predicted_tactic,
        confidence=confidence,
        asset=asset_data,
        incident=incident_data,
    )

    # 4. Persist prediction
    prediction_service.save_prediction(db, incident.id, pred_data)

    # 5. Persist playbook + ranked actions
    version = _next_playbook_version(db, incident.id)
    db_playbook = Playbook(
        incident_id=incident.id,
        version=version,
        priority_score=priority_score,
        risk_level=risk_level,
        status=PLAYBOOK_STATUS_DRAFT,
    )
    db.add(db_playbook)
    db.flush()

    for action in playbook_data["recommended_actions"]:
        db.add(
            ResponseAction(
                playbook_id=db_playbook.id,
                action_name=action["action"],
                description=action.get("description"),
                rank=action["rank"],
                priority=action["priority"],
                severity=action.get("severity"),
                category=action.get("category"),
                reason=action["reason"],
                requires_approval=action["requires_approval"],
                execution_status=ACTION_EXECUTION_STATUS_PENDING,
            )
        )

    # 6. Update incident summary so dashboard reads stay cheap
    incident.predicted_tactic = predicted_tactic
    incident.prediction_confidence = confidence
    incident.priority_score = priority_score
    incident.risk_level = risk_level
    if incident.status == INCIDENT_STATUS_NEW:
        incident.status = INCIDENT_STATUS_TRIAGED

    # 7. Audit entry (added to the same transaction, then committed once)
    db.add(
        audit_service.build_audit_entry(
            user_id=user_id,
            incident_id=incident.id,
            action=ACTION_ANALYZE_INCIDENT,
            details=(
                f"tactic={predicted_tactic}, confidence={confidence}, "
                f"priority={priority_score}, risk={risk_level}"
            ),
        )
    )
    db.commit()

    return {
        "incident_id": incident.incident_id,
        "predicted_tactic": predicted_tactic,
        "confidence": confidence,
        "model_name": pred_data.get("model_name"),
        "model_version": pred_data.get("model_version"),
        "inference_time_ms": pred_data.get("inference_time_ms"),
        "asset_criticality": asset.criticality,
        "asset": {
            "asset_id": asset.asset_id,
            "hostname": asset.hostname,
            "type": asset.asset_type,
            "criticality": asset.criticality,
            "criticality_normalized": asset.criticality_normalized,
        },
        "tactic_risk": tactic_risk,
        "priority_score": priority_score,
        "risk_level": risk_level,
        "playbook_version": version,
        "recommended_actions": playbook_data["recommended_actions"],
        "actions_requiring_approval": playbook_data["actions_requiring_approval"],
        "explanation": playbook_data["explanation"],
        "human_in_the_loop": HUMAN_IN_THE_LOOP_NOTE,
    }