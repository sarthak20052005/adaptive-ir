"""
Static playbook: the fixed, context-free response ordering.

The static playbook answers "what would a standard operating procedure do?"
It uses the SAME action library as the adaptive ranker, but with a fixed
category precedence:

    evidence -> containment -> escalation

Asset criticality, prediction confidence and priority score are deliberately
IGNORED. Comparing this ordering against `action_ranker.rank_actions()` shows
exactly what the Adaptive Priority Engine changed - which is the core research
claim of the project.

Deterministic: identical inputs always yield an identical ordering.
"""

from typing import Any, Dict, List

from app.services import action_ranker

# Fixed category order for the static SOP.
STATIC_CATEGORY_ORDER = (
    action_ranker.CATEGORY_EVIDENCE,
    action_ranker.CATEGORY_CONTAINMENT,
    action_ranker.CATEGORY_ESCALATION,
)

STATIC_PRECEDENCE = {
    category: position for position, category in enumerate(STATIC_CATEGORY_ORDER)
}

STATIC_REASON = (
    "Static SOP ordering: evidence collection always precedes containment, "
    "regardless of asset criticality, tactic risk or model confidence."
)


def generate_static_playbook(
    tactic: str, asset: Dict[str, Any], incident: Dict[str, Any]
) -> List[Dict[str, Any]]:
    """
    Fixed response ordering for a tactic.

    Returns the same action shape as the adaptive ranker so the frontend can
    render both columns side by side without adapters.
    """
    actions = action_ranker.load_response_actions().get(tactic, [])
    if not actions:
        return []

    scored = []
    for index, action in enumerate(actions):
        category = action_ranker._categorise(action["action_name"])
        sort_key = (
            STATIC_PRECEDENCE[category],
            action_ranker._evidence_tier(action["action_name"])
            if category == action_ranker.CATEGORY_EVIDENCE
            else 0,
            action_ranker.PRIORITY_ORDER.get(action.get("priority", "LOW"), 3),
            action_ranker.SEVERITY_ORDER.get(action.get("severity", "low"), 3),
            index,
        )
        scored.append((sort_key, action))

    scored.sort(key=lambda item: item[0])

    return [
        {
            "rank": position,
            "action": action["action_name"],
            "description": action["description"],
            "priority": action["priority"],
            "severity": action["severity"],
            "category": action_ranker._categorise(action["action_name"]),
            "reason": STATIC_REASON,
            "requires_approval": action["requires_approval"],
        }
        for position, (_, action) in enumerate(scored, start=1)
    ]


def static_order(tactic: str) -> List[str]:
    """Action names in static order (used for change detection)."""
    return [step["action"] for step in generate_static_playbook(tactic, {}, {})]
