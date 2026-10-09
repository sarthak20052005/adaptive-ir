"""Unit tests for the adaptive priority engine and risk classification."""

import pytest

from app.core.constants import ASSET_CRITICALITY_MAPPING, DEFAULT_PRIORITY_WEIGHTS
from app.services import priority_engine as pe


# ---------------------------------------------------------------------------
# Priority formula
# ---------------------------------------------------------------------------

def test_default_weights_match_the_specification():
    assert DEFAULT_PRIORITY_WEIGHTS == {
        "tactic_risk": 0.45,
        "asset_criticality": 0.40,
        "prediction_confidence": 0.15,
    }
    assert sum(DEFAULT_PRIORITY_WEIGHTS.values()) == pytest.approx(1.0)


def test_credential_access_critical_asset_reference_case():
    """
    Reference case from the project brief.

    Tactic Risk = 0.90, Asset Criticality = 4 -> 1.00, Confidence = 0.91

    0.45*0.90 + 0.40*1.00 + 0.15*0.91
      = 0.405 + 0.400 + 0.1365
      = 0.9415 -> 0.942

    NOTE: the brief states 0.944; that is an arithmetic slip in the brief.
    0.405 + 0.400 + 0.1365 = 0.9415, which rounds to 0.942. The engine
    implements the formula, not the typo.
    """
    score, risk = pe.calculate_priority_score(
        tactic_risk=0.90, asset_criticality=4, prediction_confidence=0.91
    )

    assert score == 0.942
    assert risk == "CRITICAL"


def test_priority_score_is_rounded_to_three_decimals():
    score, _ = pe.calculate_priority_score(
        tactic_risk=0.65, asset_criticality=3, prediction_confidence=0.5
    )

    assert score == round(score, 3)
    assert len(str(score).split(".")[-1]) <= 3


def test_formula_is_additive_over_the_three_normalised_terms():
    score, _ = pe.calculate_priority_score(
        tactic_risk=0.50, asset_criticality=2, prediction_confidence=0.50
    )
    expected = round(0.45 * 0.50 + 0.40 * 0.50 + 0.15 * 0.50, 3)
    assert score == expected


def test_zero_inputs_produce_zero_score():
    score, risk = pe.calculate_priority_score(
        tactic_risk=0.0, asset_criticality=1, prediction_confidence=0.0
    )
    # Criticality 1 still contributes 0.40 * 0.25 = 0.10
    assert score == 0.1
    assert risk == "LOW"


def test_maximum_inputs_produce_score_of_one():
    score, risk = pe.calculate_priority_score(
        tactic_risk=1.0, asset_criticality=4, prediction_confidence=1.0
    )
    assert score == 1.0
    assert risk == "CRITICAL"


def test_higher_asset_criticality_raises_priority():
    low, _ = pe.calculate_priority_score(0.90, 1, 0.91)
    high, _ = pe.calculate_priority_score(0.90, 4, 0.91)

    assert high > low


def test_higher_confidence_raises_priority():
    low, _ = pe.calculate_priority_score(0.90, 4, 0.20)
    high, _ = pe.calculate_priority_score(0.90, 4, 0.95)

    assert high > low


def test_custom_weights_are_honoured():
    # Weight asset criticality far more heavily.
    custom = {
        "tactic_risk": 0.10,
        "asset_criticality": 0.80,
        "prediction_confidence": 0.10,
    }
    low, _ = pe.calculate_priority_score(0.90, 1, 0.50, weights=custom)
    high, _ = pe.calculate_priority_score(0.90, 4, 0.50, weights=custom)

    assert low == round(0.10 * 0.90 + 0.80 * 0.25 + 0.10 * 0.50, 3)
    assert high == round(0.10 * 0.90 + 0.80 * 1.00 + 0.10 * 0.50, 3)


def test_weights_that_do_not_sum_to_one_are_rejected():
    with pytest.raises(ValueError):
        pe.calculate_priority_score(
            0.9, 4, 0.9, weights={"tactic_risk": 0.5, "asset_criticality": 0.4, "prediction_confidence": 0.9}
        )


def test_engine_is_deterministic():
    results = {
        pe.calculate_priority_score(0.85, 3, 0.77) for _ in range(25)
    }
    assert len(results) == 1


# ---------------------------------------------------------------------------
# Asset criticality normalisation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("criticality", "expected"),
    [(1, 0.25), (2, 0.50), (3, 0.75), (4, 1.00)],
)
def test_asset_criticality_normalisation_mapping(criticality, expected):
    assert pe.get_asset_criticality_normalized(criticality) == expected
    assert ASSET_CRITICALITY_MAPPING[criticality] == expected


@pytest.mark.parametrize("criticality", [0, 5, -1, 99])
def test_invalid_asset_criticality_is_rejected(criticality):
    with pytest.raises(ValueError):
        pe.get_asset_criticality_normalized(criticality)


def test_criticality_normalisation_is_monotonic():
    values = [pe.get_asset_criticality_normalized(c) for c in (1, 2, 3, 4)]
    assert values == sorted(values)


# ---------------------------------------------------------------------------
# Risk classification bands
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.00, "LOW"), (0.10, "LOW"), (0.29, "LOW"),
        (0.30, "MEDIUM"), (0.40, "MEDIUM"), (0.49, "MEDIUM"),
        (0.50, "HIGH"), (0.60, "HIGH"), (0.74, "HIGH"),
        (0.75, "CRITICAL"), (0.90, "CRITICAL"), (1.00, "CRITICAL"),
    ],
)
def test_risk_classification_bands(score, expected):
    assert pe.classify_risk(score) == expected


def test_every_risk_level_is_reachable_from_the_engine():
    produced = {
        pe.calculate_priority_score(risk, crit, conf)[1]
        for risk in (0.45, 0.65, 0.85, 0.90, 1.00)
        for crit in (1, 2, 3, 4)
        for conf in (0.10, 0.40, 0.60, 0.80, 0.95)
    }
    assert produced == {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def test_scores_outside_the_unit_range_are_clamped():
    assert pe.classify_risk(1.5) == "CRITICAL"
    assert pe.classify_risk(-0.5) == "LOW"


# ---------------------------------------------------------------------------
# Tactic risk table
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("tactic", "risk"),
    [
        ("Execution", 0.65),
        ("Credential Access", 0.90),
        ("Discovery", 0.45),
        ("Lateral Movement", 0.85),
        ("Collection", 0.70),
        ("Impact", 1.00),
    ],
)
def test_configured_tactic_risk_values(tactic, risk):
    assert pe.get_tactic_risk(tactic) == risk


def test_unknown_tactic_falls_back_to_default_risk():
    assert pe.get_tactic_risk("Not A Real Tactic") == 0.50


def test_tactic_risk_is_clamped_to_unit_range():
    assert 0.0 <= pe.get_tactic_risk("Impact") <= 1.0


def test_impact_is_the_highest_risk_tactic_in_the_prototype_table():
    risks = pe.load_tactic_risk()
    assert max(risks, key=risks.get) == "Impact"