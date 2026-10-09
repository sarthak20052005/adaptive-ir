"""
Human-readable reasoning for the adaptive decision.

Produces the checklist shown on the incident investigation page ("why did the
playbook change?") plus a short narrative summary. Every line is derived from
actual engine values - nothing is hard-coded per scenario.

Deterministic: identical inputs always produce identical text.
"""

from typing import Any, Dict, List, Tuple

CRITICALITY_LABELS = {1: "low", 2: "medium", 3: "high", 4: "critical"}
CRITICALITY_BUSINESS_IMPACT = {
    1: "Low",
    2: "Medium",
    3: "High",
    4: "Very High",
}


def build_reasoning(
    tactic: str,
    confidence: float,
    tactic_risk: float,
    asset_criticality: int,
    priority_score: float,
    severity: str,
    static_steps: List[Dict[str, Any]],
    adaptive_steps: List[Dict[str, Any]],
    asset: Dict[str, Any] | None = None,
) -> Tuple[List[str], str]:
    """
    Return (checklist_points, narrative_summary).

    checklist_points -> rendered as check-marked lines on the investigation page
    narrative_summary -> the "Because ..." paragraph of the explanation card
    """
    asset = asset or {}
    asset_id = asset.get("asset_id", "the affected asset")
    criticality_label = CRITICALITY_LABELS.get(asset_criticality, "unknown")
    confidence_pct = round(confidence * 100)

    points = [
        f"{tactic} detected (predicted tactic)",
        f"Asset criticality = {asset_criticality}/4 ({criticality_label})",
        f"Prediction confidence = {confidence_pct}%",
        f"Tactic risk = {tactic_risk:.2f}",
        f"Priority score = {priority_score:.4f} → severity {severity}",
    ]

    static_names = [step["action"] for step in static_steps]
    adaptive_names = [step["action"] for step in adaptive_steps]
    changed = bool(static_names) and static_names != adaptive_names

    if not changed:
        points.append(
            "Adaptive ordering matches the static SOP - no reordering applied"
        )
        summary = (
            f"{tactic} on {asset_id} (criticality {asset_criticality}/4) with "
            f"{confidence_pct}% confidence scored {priority_score:.4f} "
            f"({severity}). The adaptive playbook keeps the static SOP order "
            "because nothing in the context justified moving containment or "
            "evidence collection."
        )
        return points, summary

    # Describe WHAT moved, derived from the two orderings.
    static_first_category = static_steps[0]["category"]
    adaptive_first_category = adaptive_steps[0]["category"]

    category_labels = {
        "evidence": "evidence collection",
        "containment": "containment",
        "escalation": "escalation",
    }
    moved_up = category_labels.get(adaptive_first_category, adaptive_first_category)
    moved_down = category_labels.get(static_first_category, static_first_category)

    if adaptive_first_category == static_first_category:
        points.append(
            "Action order refined within categories for this context"
        )
        movement = (
            "individual steps were re-sequenced for this context"
        )
    else:
        points.append(
            f"Reordered: {moved_up} now precedes {moved_down}"
        )
        movement = (
            f"{moved_up} was prioritised above {moved_down}"
        )

    if asset_criticality >= 3:
        context_reason = (
            f"the affected asset {asset_id} is highly critical "
            f"({asset_criticality}/4 = {criticality_label})"
        )
    elif asset_criticality == 2:
        context_reason = (
            f"the affected asset {asset_id} has medium criticality "
            f"({asset_criticality}/4)"
        )
    else:
        context_reason = (
            f"the affected asset {asset_id} has low criticality "
            f"({asset_criticality}/4), so evidence gathering stays cheap and safe"
        )

    if confidence < 0.60:
        confidence_reason = (
            f"model confidence is only {confidence_pct}%, so acting "
            "destructively on an uncertain prediction is unsafe"
        )
    else:
        confidence_reason = (
            f"model confidence is {confidence_pct}% for the predicted tactic"
        )

    summary = (
        f"Because {context_reason} and {confidence_reason}, {movement}. "
        f"Static response treats similar incidents similarly; the adaptive "
        f"playbook changed the recommended action order for this context."
    )
    return points, summary
