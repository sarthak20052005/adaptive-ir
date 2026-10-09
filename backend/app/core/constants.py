"""Centralised domain constants.

Everything here is EXPERIMENTAL PROTOTYPE CONFIGURATION for an academic PBL
project. Values are configurable and must not be presented as industry-standard
or universal cybersecurity scores.
"""

from typing import Dict, List, Tuple

# ---------------------------------------------------------------------------
# MITRE ATT&CK tactics
# ---------------------------------------------------------------------------

SUPPORTED_TACTICS: List[str] = [
    "Execution",
    "Persistence",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Exfiltration",
    "Impact",
]

TACTIC_IDS: Dict[str, str] = {
    "Execution": "TA0002",
    "Persistence": "TA0003",
    "Credential Access": "TA0006",
    "Discovery": "TA0007",
    "Lateral Movement": "TA0008",
    "Collection": "TA0009",
    "Exfiltration": "TA0010",
    "Impact": "TA0040",
}

# Default tactic risk used when a tactic is not present in tactic_risk.json.
DEFAULT_TACTIC_RISK: float = 0.50

# ---------------------------------------------------------------------------
# Incident lifecycle
# ---------------------------------------------------------------------------

INCIDENT_STATUSES: List[str] = [
    "NEW",
    "ANALYZING",
    "TRIAGED",
    "INVESTIGATING",
    "CONTAINMENT_PENDING",
    "RESOLVED",
    "CLOSED",
]

INCIDENT_STATUS_NEW = "NEW"
INCIDENT_STATUS_TRIAGED = "TRIAGED"
INCIDENT_STATUS_CLOSED = "CLOSED"

# Statuses considered "still active" for dashboard counters.
ACTIVE_INCIDENT_STATUSES: List[str] = [
    "NEW",
    "ANALYZING",
    "TRIAGED",
    "INVESTIGATING",
    "CONTAINMENT_PENDING",
]

# ---------------------------------------------------------------------------
# Access control
# ---------------------------------------------------------------------------

ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_VIEWER = "viewer"

ROLES: List[str] = [ROLE_ADMIN, ROLE_ANALYST, ROLE_VIEWER]

# ---------------------------------------------------------------------------
# Risk classification
# ---------------------------------------------------------------------------

RISK_LOW = "LOW"
RISK_MEDIUM = "MEDIUM"
RISK_HIGH = "HIGH"
RISK_CRITICAL = "CRITICAL"

RISK_LEVELS: List[str] = [RISK_LOW, RISK_MEDIUM, RISK_HIGH, RISK_CRITICAL]

# (inclusive_low, inclusive_high) -> label
RISK_RANGES: List[Tuple[float, float, str]] = [
    (0.00, 0.29, RISK_LOW),
    (0.30, 0.49, RISK_MEDIUM),
    (0.50, 0.74, RISK_HIGH),
    (0.75, 1.00, RISK_CRITICAL),
]

# ---------------------------------------------------------------------------
# Priority engine
# ---------------------------------------------------------------------------

# Prototype weights. Must sum to 1.0.
DEFAULT_PRIORITY_WEIGHTS: Dict[str, float] = {
    "tactic_risk": 0.45,
    "asset_criticality": 0.40,
    "prediction_confidence": 0.15,
}

PRIORITY_WEIGHT_KEYS = tuple(DEFAULT_PRIORITY_WEIGHTS.keys())

PRIORITY_DECIMAL_PLACES = 3

# ---------------------------------------------------------------------------
# Asset criticality
# ---------------------------------------------------------------------------

CRITICALITY_LOW = 1
CRITICALITY_MEDIUM = 2
CRITICALITY_HIGH = 3
CRITICALITY_CRITICAL = 4

ASSET_CRITICALITY_MAPPING: Dict[int, float] = {
    CRITICALITY_LOW: 0.25,
    CRITICALITY_MEDIUM: 0.50,
    CRITICALITY_HIGH: 0.75,
    CRITICALITY_CRITICAL: 1.00,
}

CRITICALITY_LABELS: Dict[int, str] = {
    CRITICALITY_LOW: RISK_LOW,
    CRITICALITY_MEDIUM: RISK_MEDIUM,
    CRITICALITY_HIGH: RISK_HIGH,
    CRITICALITY_CRITICAL: RISK_CRITICAL,
}

# Assets at or above this criticality are treated as high-value targets.
HIGH_CRITICALITY_THRESHOLD = 3

# ---------------------------------------------------------------------------
# Action ranking / human-in-the-loop
# ---------------------------------------------------------------------------

# Below this prediction confidence the pipeline recommends evidence collection
# and analyst review instead of containment.
LOW_CONFIDENCE_THRESHOLD = 0.60

ACTION_EXECUTION_STATUS_PENDING = "PENDING"
ACTION_EXECUTION_STATUSES: List[str] = [
    "PENDING",
    "APPROVED",
    "REJECTED",
    "SKIPPED",
    "COMPLETED",
]

# ---------------------------------------------------------------------------
# Playbooks
# ---------------------------------------------------------------------------

PLAYBOOK_STATUS_DRAFT = "DRAFT"
PLAYBOOK_STATUSES: List[str] = [
    "DRAFT",
    "PENDING_APPROVAL",
    "APPROVED",
    "SUPERSEDED",
]

HUMAN_IN_THE_LOOP_NOTE = (
    "Recommendations only. This research prototype does not perform autonomous "
    "response. Irreversible or high-impact actions require analyst approval."
)