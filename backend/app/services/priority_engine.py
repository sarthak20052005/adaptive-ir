"""
Adaptive incident-response priority engine.

Priority Score =
    W_tactic   * Tactic Risk
  + W_critical * Asset Criticality (normalised)
  + W_conf     * Prediction Confidence

All three terms are normalised to the 0-1 range. The default weights
(0.45 / 0.40 / 0.15) are configurable so the model can be re-tuned for the
research experiments without touching business logic.

IMPORTANT: tactic risk values are EXPERIMENTAL PROTOTYPE PARAMETERS for this
academic project. They are not universal, industry-standard risk scores and
must not be presented as such.
"""

import json
import os
from functools import lru_cache
from typing import Dict, Tuple

from app.core.constants import (
    ASSET_CRITICALITY_MAPPING,
    DEFAULT_PRIORITY_WEIGHTS,
    DEFAULT_TACTIC_RISK,
    PRIORITY_DECIMAL_PLACES,
    RISK_LOW,
    RISK_RANGES,
)

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
TACTIC_RISK_FILE = os.path.join(DATA_DIR, "tactic_risk.json")

FALLBACK_TACTIC_RISK = DEFAULT_TACTIC_RISK

# (inclusive_low, inclusive_high, label) - owned by the priority engine so the
# classification contract lives in exactly one place.
RISK_LABELS = tuple((low, high, label) for low, high, label in RISK_RANGES)


@lru_cache(maxsize=1)
def load_tactic_risk() -> Dict[str, float]:
    """Load (and cache) the configurable tactic risk table."""
    try:
        with open(TACTIC_RISK_FILE, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {}

    if not isinstance(data, dict):
        return {}

    return {str(k): float(v) for k, v in data.items()}


def get_tactic_risk(tactic: str) -> float:
    """Return the configured risk for a tactic, clamped to 0-1."""
    risk = load_tactic_risk().get(tactic)
    if risk is None:
        return FALLBACK_TACTIC_RISK
    return clamp(normalize_confidence(risk))


def normalize_confidence(value: float) -> float:
    """Clamp a 0-1 confidence/risk value into the valid range."""
    return min(1.0, max(0.0, float(value)))


def get_asset_criticality_normalized(criticality: int) -> float:
    """Map asset criticality 1-4 to the 0-1 range."""
    """Map asset criticality 1-4 to the 0-1 range."""
    if criticality not in ASSET_CRITICALITY_MAPPING:
        raise ValueError(
            f"asset_criticality must be one of "
            f"{sorted(ASSET_CRITICALITY_MAPPING)}, got {criticality!r}"
        )
    return ASSET_CRITICALITY_MAPPING[criticality]


def classify_risk(priority_score: float) -> str:
    """
    Classify a priority score into a risk level.

    0.00-0.29 = LOW, 0.30-0.49 = MEDIUM,
    0.50-0.74 = HIGH, 0.75-1.00 = CRITICAL
    """
    score = clamp(normalize_confidence(priority_score))
    for low, high, label in RISK_LABELS:
        if low <= score <= high:
            return label
    return RISK_LOW


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return min(high, max(low, float(value)))


def validate_weights(weights: Dict[str, float]) -> Dict[str, float]:
    """Ensure weights are non-negative and sum to 1.0."""
    total = sum(weights.values())
    if total <= 0:
        raise ValueError("Priority weights must sum to a positive value")
    if abs(total - 1.0) > 1e-6:
        raise ValueError(f"Priority weights must sum to 1.0, got {total}")
    return weights


def calculate_priority_score(
    tactic_risk: float,
    asset_criticality: int,
    prediction_confidence: float,
    weights: Dict[str, float] | None = None,
) -> Tuple[float, str]:
    """
    Calculate the adaptive priority score and its risk classification.

    Args:
        tactic_risk: Tactic risk in 0-1 (from app/data/tactic_risk.json).
        asset_criticality: Asset criticality 1-4.
        prediction_confidence: Model confidence in 0-1.
        weights: Optional weight overrides (must sum to 1.0).

    Returns:
        (priority_score rounded to 3 decimals, risk_level)
    """
    active_weights = validate_weights(weights or DEFAULT_PRIORITY_WEIGHTS)

    # Normalisation of each term into 0-1 before weighting.
    normalized_risk_value = clamp(normalize_confidence(tactic_risk))
    normalized_criticality = get_asset_criticality_normalized(asset_criticality)
    normalized_confidence = normalize_confidence(prediction_confidence)

    priority_score = (
        active_weights["tactic_risk"] * normalized_risk_value
        + active_weights["asset_criticality"] * normalized_criticality
        + active_weights["prediction_confidence"] * normalized_confidence
    )

    priority_score = round(priority_score, PRIORITY_DECIMAL_PLACES)
    return priority_score, classify_risk(priority_score)