"""Tests for the action-ranking adaptivity rules in isolation."""

import pytest

from app.core.constants import LOW_CONFIDENCE_THRESHOLD, SUPPORTED_TACTICS
from app.services import action_ranker


def names(ranked: list[dict]) -> list[str]:
    return [action["action"] for action in ranked]


def rank(tactic: str, criticality: int, confidence: float = 0.91) -> list[dict]:
    return action_ranker.rank_actions(tactic, criticality, confidence, priority_score=0.9)


# ---------------------------------------------------------------------------
# Category classification
# ---------------------------------------------------------------------------

def test_containment_actions_are_classified_as_containment():
    assert action_ranker._categorise("Revoke suspicious sessions") == "containment"
    assert action_ranker._categorise("Disable compromised account") == "containment"
    assert action_ranker._categorise(
        "Isolate affected endpoint where operationally safe"
    ) == "containment"


def test_evidence_actions_are_classified_as_evidence():
    assert action_ranker._categorise("Collect authentication logs") == "evidence"
    assert action_ranker._categorise("Review suspicious account activity") == "evidence"
    assert action_ranker._categorise("Preserve forensic evidence") == "evidence"


def test_escalation_actions_are_classified_as_escalation():
    assert action_ranker._categorise("Escalate to SOC lead") == "escalation"


# ---------------------------------------------------------------------------
# Category precedence per criticality
# ---------------------------------------------------------------------------

def test_critical_assets_prefer_containment_first():
    order = action_ranker._category_precedence(4, low_confidence=False)
    assert order["containment"] < order["evidence"]


def test_high_criticality_also_prefers_containment_first():
    order = action_ranker._category_precedence(3, low_confidence=False)
    assert order["containment"] < order["evidence"]


def test_low_criticality_prefers_evidence_first():
    order = action_ranker._category_precedence(1, low_confidence=False)
    assert order["evidence"] < order["containment"]


def test_low_confidence_always_prefers_evidence_first():
    """Safety rule: uncertainty must suppress containment regardless of asset."""
    for criticality in (1, 2, 3, 4):
        order = action_ranker._category_precedence(criticality, low_confidence=True)
        assert order["evidence"] < order["containment"]


# ---------------------------------------------------------------------------
# Ordering guarantees per tactic
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("tactic", SUPPORTED_TACTICS)
def test_no_action_is_ever_lost_or_duplicated(tactic):
    for criticality in (1, 2, 3, 4):
        ranked = rank(tactic, criticality)
        assert len(names(ranked)) == len(set(names(ranked))), tactic
        assert names(ranked), tactic


@pytest.mark.parametrize("tactic", SUPPORTED_TACTICS)
def test_ranks_are_dense_and_ordered(tactic):
    ranked = rank(tactic, 4)
    assert [a["rank"] for a in ranked] == list(range(1, len(ranked) + 1))


@pytest.mark.parametrize("tactic", SUPPORTED_TACTICS)
def test_ranking_is_stable_across_repeated_calls(tactic):
    first = names(rank(tactic, 4))
    for _ in range(10):
        assert names(rank(tactic, 4)) == first


def test_impact_tactic_contains_containment_first_on_critical_assets():
    ranked = rank("Impact", 4)
    assert ranked[0]["category"] == "containment"
    assert ranked[0]["requires_approval"] is True


def test_discovery_tactic_leads_with_telemetry_on_low_assets():
    ranked = rank("Discovery", 1)
    assert ranked[0]["action"] == "Collect endpoint telemetry"


def test_execution_tactic_ranks_containment_only_after_confirmation():
    ranked = rank("Execution", 4)
    isolate = next(a for a in ranked if a["action"].startswith("Isolate"))
    assert isolate["requires_approval"] is True


# ---------------------------------------------------------------------------
# Confidence sensitivity
# ---------------------------------------------------------------------------

def test_low_confidence_defers_containment_for_every_tactic():
    for tactic in SUPPORTED_TACTICS:
        ranked = rank(tactic, 4, confidence=0.20)
        first = ranked[0]
        assert first["category"] == "evidence", tactic
        assert first["requires_approval"] is False, tactic


def test_high_confidence_allows_containment_to_surface_early():
    ranked = rank("Credential Access", 4, confidence=0.95)
    assert ranked[0]["category"] == "containment"


def test_confidence_threshold_boundary_behaves_consistently():
    just_below = rank("Credential Access", 4, LOW_CONFIDENCE_THRESHOLD - 0.01)
    just_above = rank("Credential Access", 4, LOW_CONFIDENCE_THRESHOLD + 0.01)

    assert just_below[0]["category"] == "evidence"
    assert just_above[0]["category"] == "containment"


# ---------------------------------------------------------------------------
# Reason quality
# ---------------------------------------------------------------------------

def test_reasons_differ_between_criticality_levels():
    low = rank("Credential Access", 1)
    critical = rank("Credential Access", 4)

    assert low[0]["reason"] != critical[0]["reason"]


def test_approval_clause_reflects_the_approval_flag():
    ranked = rank("Credential Access", 4)
    for action in ranked:
        if action["requires_approval"]:
            assert "requires analyst approval" in action["reason"]
        else:
            assert "needs no approval" in action["reason"]


def test_library_loads_every_tactic_with_actions():
    library = action_ranker.load_response_actions()
    assert set(library) == set(SUPPORTED_TACTICS)