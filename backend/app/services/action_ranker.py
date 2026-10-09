import json
import os
from typing import List, Dict, Any

# Below this confidence the pipeline recommends evidence collection and
# analyst review rather than containment.
LOW_CONFIDENCE_THRESHOLD = 0.60

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")


def load_response_actions():
    """Load response actions from JSON file"""
    file_path = os.path.join(DATA_DIR, "response_actions.json")
    try:
        with open(file_path, "r") as f:
            return json.load(f)
    except Exception as e:
        return {}


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}

# Within the evidence category, cheaper and less intrusive steps come first:
# collect/preserve -> review/search -> investigate/identify.
EVIDENCE_TIERS = (
    ("collect", "preserve"),
    ("review", "search"),
    ("investigate", "identify"),
)


def _evidence_tier(action_name: str) -> int:
    lowered = action_name.lower()
    for index, keywords in enumerate(EVIDENCE_TIERS):
        if any(keyword in lowered for keyword in keywords):
            return index
    return len(EVIDENCE_TIERS)

PRIORITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

EVIDENCE_KEYWORDS = (
    "collect",
    "review",
    "search",
    "investigate",
    "identify",
    "preserve",
    "telemetry",
)

CONTAINMENT_KEYWORDS = ("revoke", "disable", "isolate", "block", "quarantine")

ESCALATION_KEYWORDS = ("escalate",)

CATEGORY_EVIDENCE = "evidence"
CATEGORY_CONTAINMENT = "containment"
CATEGORY_ESCALATION = "escalation"


def _is_evidence_action(action_name: str) -> bool:
    lowered = action_name.lower()
    return any(keyword in lowered for keyword in EVIDENCE_KEYWORDS)


def _categorise(action_name: str) -> str:
    """Classify an action into evidence / containment / escalation."""
    lowered = action_name.lower()

    # Containment is checked before evidence because actions such as
    # "Revoke suspicious sessions" also contain investigation-like wording.
    if any(keyword in lowered for keyword in CONTAINMENT_KEYWORDS):
        return CATEGORY_CONTAINMENT
    if any(keyword in lowered for keyword in ESCALATION_KEYWORDS):
        return CATEGORY_ESCALATION
    if _is_evidence_action(lowered):
        return CATEGORY_EVIDENCE
    return CATEGORY_EVIDENCE


def _category_precedence(
    asset_criticality: int, low_confidence: bool
) -> Dict[str, int]:
    """
    Determine the order of action CATEGORIES for the current context.

    This is where adaptivity is expressed explicitly and readably:

      * LOW-criticality assets -> gather evidence first, contain last.
      * HIGH/CRITICAL assets   -> contain first, then investigate.
      * Low model confidence   -> always investigate first, because acting
                                 destructively on an uncertain prediction is
                                 unsafe (human-in-the-loop principle).
    """
    if low_confidence:
        order = (
            CATEGORY_EVIDENCE,
            CATEGORY_ESCALATION,
            CATEGORY_CONTAINMENT,
        )
    elif asset_criticality >= 3:
        order = (
            CATEGORY_CONTAINMENT,
            CATEGORY_EVIDENCE,
            CATEGORY_ESCALATION,
        )
    elif asset_criticality == 2:
        order = (
            CATEGORY_EVIDENCE,
            CATEGORY_CONTAINMENT,
            CATEGORY_ESCALATION,
        )
    else:  # criticality == 1 (LOW)
        order = (
            CATEGORY_EVIDENCE,
            CATEGORY_ESCALATION,
            CATEGORY_CONTAINMENT,
        )

    return {category: position for position, category in enumerate(order)}


def rank_actions(
    tactic: str,
    asset_criticality: int,
    confidence: float,
    priority_score: float,
    asset_type: str = None,
    asset_business_role: str = None,
) -> List[Dict[str, Any]]:
    """
    Deterministically rank the response actions for a tactic.

    Ranking inputs:
      1. Predicted tactic
      2. Asset criticality (1-4)      <- primary adaptive signal
      3. Prediction confidence
      4. Priority score
      5. Action severity
      6. Action priority + approval requirement

    The same tactic yields a DIFFERENT ordering depending on asset criticality.
    This adaptivity is the core research contribution of the project.
    """
    library = load_response_actions()
    actions = library.get(tactic, [])
    if not actions:
        return []

    low_confidence = confidence < LOW_CONFIDENCE_THRESHOLD
    precedence = _category_precedence(asset_criticality, low_confidence)

    scored = []
    for index, action in enumerate(actions):
        category = _categorise(action["action_name"])
        sort_key = (
            precedence[category],
            # Evidence actions follow the collect -> review -> investigate tier.
            _evidence_tier(action["action_name"])
            if category == CATEGORY_EVIDENCE
            else 0,
            PRIORITY_ORDER.get(action.get("priority", "LOW"), 3),
            SEVERITY_ORDER.get(action.get("severity", "low"), 3),
            # library order is the stable final tiebreaker -> deterministic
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
            "category": _categorise(action["action_name"]),
            "reason": generate_reason(
                tactic=tactic,
                asset_criticality=asset_criticality,
                confidence=confidence,
                action=action,
            ),
            "requires_approval": action["requires_approval"],
        }
        for position, (_, action) in enumerate(scored, start=1)
    ]


CRITICALITY_LABELS = {1: "low", 2: "medium", 3: "high", 4: "critical"}


def generate_reason(
    tactic: str,
    asset_criticality: int,
    confidence: float,
    action: Dict[str, Any],
) -> str:
    """
    Build a human-readable justification for a recommended action.

    Reasons must stay deterministic: identical inputs produce identical text.
    """
    criticality_label = CRITICALITY_LABELS.get(asset_criticality, "unknown")
    action_name = action["action_name"]

    if action["requires_approval"]:
        approval_clause = (
            "This action requires analyst approval because it is "
            "irreversible or high-impact."
        )
    else:
        approval_clause = (
            "This is a safe evidence-collection step and needs no approval."
        )

    if confidence < LOW_CONFIDENCE_THRESHOLD:
        confidence_clause = (
            f"Model confidence is low ({confidence:.2f}), so evidence "
            "collection is prioritised before containment."
        )
    else:
        confidence_clause = (
            f"Model confidence is {confidence:.2f} for the predicted tactic."
        )

    if _is_evidence_action(action_name):
        purpose = f"Collects or reviews evidence relevant to {tactic}."
    elif "isolate" in action_name.lower() or "revoke" in action_name.lower():
        purpose = (
            f"Limits attacker access for {tactic} activity on a "
            f"{criticality_label}-criticality asset."
        )
    elif "disable" in action_name.lower():
        purpose = (
            f"Prevents further account misuse associated with {tactic}."
        )
    elif "escalate" in action_name.lower():
        purpose = f"Broadens response effort because {tactic} has high risk."
    else:
        purpose = f"Recommended response step for {tactic}."

    return (
        f"{purpose} Asset criticality is {asset_criticality}/4 "
        f"({criticality_label}). {confidence_clause} {approval_clause}"
    )
