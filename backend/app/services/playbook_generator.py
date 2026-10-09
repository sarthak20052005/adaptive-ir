"""
Adaptive playbook generator.

Combines the predicted ATT&CK tactic, model confidence and asset criticality
into a ranked, human-approval-gated playbook for a SOC analyst.

IMPORTANT (research prototype):
The generator only RECOMMENDS actions. It never executes anything, and every
irreversible or high-impact action is flagged with requires_approval=True.
"""

from typing import Any, Dict

from app.services import action_ranker, priority_engine

HUMAN_IN_THE_LOOP_NOTE = (
    "Recommendations only. This research prototype does not perform "
    "autonomous response. Irreversible or high-impact actions require "
    "explicit analyst approval."
)


def build_asset_context(asset: Dict[str, Any]) -> Dict[str, Any]:
    """Normalise asset input into the structure used by the generator."""
    return {
        "asset_id": asset.get("asset_id", "UNKNOWN"),
        "hostname": asset.get("hostname", "UNKNOWN"),
        "asset_type": asset.get("asset_type", "UNKNOWN"),
        "criticality": int(asset.get("criticality", 1)),
        "criticality_normalized": asset.get(
            "criticality_normalized",
            priority_engine.get_asset_criticality_normalized(
                int(asset.get("criticality", 1))
            ),
        ),
        "business_role": asset.get("business_role"),
    }


def generate_playbook(
    predicted_tactic: str,
    confidence: float,
    asset: Dict[str, Any],
    incident: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Generate an adaptive playbook.

    PURE + DETERMINISTIC: identical inputs always yield an identical playbook.
    No timestamps, randomness or I/O are involved, so the output can be
    asserted directly in tests. Persistence timestamps are applied by the
    caller.
    """
    asset_ctx = build_asset_context(asset)
    asset_criticality = asset_ctx["criticality"]

    tactic_risk = priority_engine.get_tactic_risk(predicted_tactic)

    priority_score, risk_level = priority_engine.calculate_priority_score(
        tactic_risk=tactic_risk,
        asset_criticality=asset_criticality,
        prediction_confidence=confidence,
    )

    ranked_actions = action_ranker.rank_actions(
        tactic=predicted_tactic,
        asset_criticality=asset_criticality,
        confidence=confidence,
        priority_score=priority_score,
        asset_type=asset_ctx["asset_type"],
        asset_business_role=asset_ctx["business_role"],
    )

    criticality_label = action_ranker.CRITICALITY_LABELS.get(
        asset_criticality, "unknown"
    )

    return {
        "incident_id": incident.get("incident_id"),
        "predicted_tactic": predicted_tactic,
        "confidence": confidence,
        "tactic_risk": tactic_risk,
        "asset": {
            "asset_id": asset_ctx["asset_id"],
            "hostname": asset_ctx["hostname"],
            "type": asset_ctx["asset_type"],
            "criticality": asset_criticality,
            "criticality_normalized": asset_ctx["criticality_normalized"],
        },
        "asset_criticality": asset_criticality,
        "priority_score": priority_score,
        "risk_level": risk_level,
        "recommended_actions": ranked_actions,
        "actions_requiring_approval": sum(
            1 for action in ranked_actions if action["requires_approval"]
        ),
        "explanation": (
            f"Predicted tactic '{predicted_tactic}' "
            f"(confidence {confidence:.2f}, tactic risk {tactic_risk:.2f}) on asset "
            f"{asset_ctx['asset_id']} "
            f"(criticality {asset_criticality}/4 = {criticality_label}). "
            f"Priority score {priority_score} classifies as {risk_level}. "
            f"Action ordering is adapted to asset criticality, so the same tactic "
            f"produces a different sequence on different assets."
        ),
        "human_in_the_loop": HUMAN_IN_THE_LOOP_NOTE,
    }