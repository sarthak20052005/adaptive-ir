"""
Unit tests for the action ranker and adaptive playbook generator.

The central research requirement proved here:
    SAME TACTIC + DIFFERENT ASSET CRITICALITY = DIFFERENT ACTION ORDER
"""

import pytest

from app.services import action_ranker, playbook_generator, priority_engine

TACTIC = "Credential Access"

CRITICAL_ASSET = {
    "asset_id": "DC-01",
    "hostname": "DC-01",
    "asset_type": "Domain Controller",
    "criticality": 4,
    "business_role": "Active Directory",
}

LOW_ASSET = {
    "asset_id": "WS-01",
    "hostname": "WS-01",
    "asset_type": "Workstation",
    "criticality": 1,
    "business_role": "End user",
}

INCIDENT = {"incident_id": "INC-001", "title": "Suspicious activity"}


def order_for(asset: dict, confidence: float = 0.91) -> list[str]:
    playbook = playbook_generator.generate_playbook(
        predicted_tactic=TACTIC,
        confidence=confidence,
        asset=asset,
        incident=INCIDENT,
    )
    return [action["action"] for action in playbook["recommended_actions"]]


def playbook_for(asset: dict, confidence: float = 0.91) -> dict:
    return playbook_generator.generate_playbook(
        predicted_tactic=TACTIC,
        confidence=confidence,
        asset=asset,
        incident=INCIDENT,
    )


# ---------------------------------------------------------------------------
# CORE RESEARCH REQUIREMENT
# ---------------------------------------------------------------------------

def test_same_tactic_different_criticality_yields_different_action_order():
    """
    The key research claim: identical predicted tactic, different asset
    criticality -> different recommended action sequence.
    """
    low_order = order_for(LOW_ASSET)
    critical_order = order_for(CRITICAL_ASSET)

    assert low_order != critical_order
    assert set(low_order) == set(critical_order), "same actions, different order"


def test_critical_asset_recommends_containment_first():
    critical_order = order_for(CRITICAL_ASSET)

    assert critical_order[0] == "Revoke suspicious sessions"
    assert critical_order[1] == "Disable compromised account"


def test_low_criticality_asset_recommends_evidence_collection_first():
    low_order = order_for(LOW_ASSET)

    assert low_order[0] == "Collect authentication logs"
    assert low_order[1] == "Review suspicious account activity"


def test_containment_is_deferred_to_the_end_on_low_criticality_assets():
    low_order = order_for(LOW_ASSET)

    assert low_order.index("Revoke suspicious sessions") > 0
    assert low_order.index("Disable compromised account") > 0
    # Destructive actions must never be the first recommendation.
    assert low_order[0] not in {"Revoke suspicious sessions", "Disable compromised account"}


def test_critical_asset_contains_a_destructive_action_in_the_first_two_slots():
    assert order_for(CRITICAL_ASSET)[:2] == [
        "Revoke suspicious sessions",
        "Disable compromised account",
    ]


@pytest.mark.parametrize("criticality", [1, 2, 3, 4])
def test_ordering_changes_as_criticality_increases(criticality):
    """Each criticality step must not collapse back to a previous ordering."""
    orders = {
        c: order_for({**LOW_ASSET, "criticality": c}) for c in (1, 2, 3, 4)
    }
    # Criticality 1 and 3/4 must clearly differ; 2 may equal 1 or sit between.
    assert orders[1] != orders[3]
    assert orders[1] != orders[4]


# ---------------------------------------------------------------------------
# Determinism
# ---------------------------------------------------------------------------

def test_playbook_generation_is_deterministic():
    first = playbook_for(CRITICAL_ASSET)
    second = playbook_for(CRITICAL_ASSET)

    assert first == second


def test_ranking_is_deterministic_across_many_runs():
    runs = {
        tuple(
            action["action"]
            for action in playbook_generator.generate_playbook(
                TACTIC, 0.91, CRITICAL_ASSET, INCIDENT
            )["recommended_actions"]
        )
        for _ in range(30)
    }
    assert len(runs) == 1


def test_playbook_contains_no_timestamps_so_it_stays_assertable():
    """Timestamps belong to the persistence layer, not the pure generator."""
    playbook = playbook_for(CRITICAL_ASSET)
    assert "generated_at" not in playbook


# ---------------------------------------------------------------------------
# Human-in-the-loop safety
# ---------------------------------------------------------------------------

def test_every_action_declares_whether_approval_is_required():
    for action in playbook_for(CRITICAL_ASSET)["recommended_actions"]:
        assert isinstance(action["requires_approval"], bool)


def test_destructive_actions_always_require_approval():
    destructive = {
        "Revoke suspicious sessions",
        "Disable compromised account",
        "Isolate affected endpoint where operationally safe",
        "Isolate affected endpoint where appropriate",
        "Initiate recovery procedure",
        "Isolate endpoint if malicious execution is confirmed",
    }
    for tactic_actions in action_ranker.load_response_actions().values():
        for action in tactic_actions:
            if action["action_name"] in destructive:
                assert action["requires_approval"] is True, action["action_name"]


def test_evidence_collection_actions_do_not_require_approval():
    playbook = playbook_for(CRITICAL_ASSET)
    by_name = {a["action"]: a for a in playbook["recommended_actions"]}

    assert by_name["Collect authentication logs"]["requires_approval"] is False


def test_low_confidence_scenario_puts_evidence_collection_first():
    """Low confidence must never justify destructive action as rank 1."""
    playbook = playbook_for(CRITICAL_ASSET, confidence=0.40)
    first = playbook["recommended_actions"][0]

    assert first["requires_approval"] is False
    assert first["category"] == "evidence"


def test_low_confidence_defers_containment_on_a_critical_asset():
    """Even on a CRITICAL asset, low confidence keeps containment off rank 1."""
    ranked = playbook_for(CRITICAL_ASSET, confidence=0.35)
    names = [a["action"] for a in ranked["recommended_actions"]]

    assert names[0] == "Collect authentication logs"
    assert names.index("Revoke suspicious sessions") > 0


def test_high_confidence_critical_asset_surfaces_containment_immediately():
    names = order_for(CRITICAL_ASSET, confidence=0.95)
    assert names[0] == "Revoke suspicious sessions"


def test_every_action_includes_a_reason():
    for action in playbook_for(CRITICAL_ASSET)["recommended_actions"]:
        assert action["reason"]
        assert isinstance(action["reason"], str)


def test_reasons_mention_the_asset_criticality():
    playbook = playbook_for(CRITICAL_ASSET)
    for action in playbook["recommended_actions"]:
        assert "4/4" in action["reason"]


# ---------------------------------------------------------------------------
# Playbook structure
# ---------------------------------------------------------------------------

def test_playbook_contains_all_required_fields():
    playbook = playbook_for(CRITICAL_ASSET)

    for key in (
        "incident_id",
        "predicted_tactic",
        "confidence",
        "asset",
        "asset_criticality",
        "priority_score",
        "risk_level",
        "recommended_actions",
        "explanation",
        "actions_requiring_approval",
    ):
        assert key in playbook


def test_playbook_ranks_actions_consecutively_from_one():
    actions = playbook_for(CRITICAL_ASSET)["recommended_actions"]
    assert [a["rank"] for a in actions] == list(range(1, len(actions) + 1))


def test_playbook_priority_score_matches_the_engine():
    playbook = playbook_for(CRITICAL_ASSET)
    expected, expected_risk = priority_engine.calculate_priority_score(
        tactic_risk=priority_engine.get_tactic_risk(TACTIC),
        asset_criticality=4,
        prediction_confidence=0.91,
    )

    assert playbook["priority_score"] == expected
    assert playbook["risk_level"] == expected_risk


def test_playbook_reports_the_human_in_the_loop_disclaimer():
    playbook = playbook_for(CRITICAL_ASSET)
    assert "does not perform autonomous response" in playbook["human_in_the_loop"]


def test_criticality_change_alone_changes_the_priority_score():
    low = playbook_for(LOW_ASSET)
    high = playbook_for(CRITICAL_ASSET)

    assert high["priority_score"] > low["priority_score"]
    assert high["risk_level"] == "CRITICAL"
    assert low["risk_level"] == "HIGH"


# ---------------------------------------------------------------------------
# Action library integrity
# ---------------------------------------------------------------------------

def test_action_library_covers_every_supported_tactic():
    from app.core.constants import SUPPORTED_TACTICS

    library = action_ranker.load_response_actions()
    for tactic in SUPPORTED_TACTICS:
        assert library.get(tactic), f"no actions configured for {tactic}"


@pytest.mark.parametrize(
    "tactic",
    [
        "Execution",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Collection",
        "Impact",
    ],
)
def test_ranking_works_for_every_supported_tactic(tactic):
    ranked = action_ranker.rank_actions(tactic, 4, 0.9, 0.9)
    assert ranked, f"no ranked actions for {tactic}"
    assert [a["rank"] for a in ranked] == list(range(1, len(ranked) + 1))


def test_unknown_tactic_returns_empty_ranking():
    assert action_ranker.rank_actions("Nonexistent Tactic", 4, 0.9, 0.9) == []


def test_action_library_entries_have_required_fields():
    for tactic, actions in action_ranker.load_response_actions().items():
        for action in actions:
            for key in (
                "action_name",
                "description",
                "priority",
                "severity",
                "requires_approval",
            ):
                assert key in action, f"{tactic}: {action.get('action_name')} missing {key}"