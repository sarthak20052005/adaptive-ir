"""Incident, event, asset and /analyze endpoint tests."""

import pytest


# ---------------------------------------------------------------------------
# Asset management
# ---------------------------------------------------------------------------

def test_create_asset_normalises_criticality(client, auth_headers):
    response = client.post(
        "/api/assets",
        headers=auth_headers,
        json={
            "asset_id": "SRV-01",
            "hostname": "SRV-01",
            "asset_type": "Server",
            "criticality": 3,
        },
    )

    assert response.status_code == 201
    body = response.json()
    assert body["criticality"] == 3
    assert body["criticality_normalized"] == 0.75


@pytest.mark.parametrize(
    ("criticality", "normalized"),
    [(1, 0.25), (2, 0.5), (3, 0.75), (4, 1.0)],
)
def test_all_criticality_levels_are_normalised(
    client, auth_headers, criticality, normalized
):
    response = client.post(
        "/api/assets",
        headers=auth_headers,
        json={
            "asset_id": f"A-{criticality}",
            "hostname": f"host-{criticality}",
            "asset_type": "Server",
            "criticality": criticality,
        },
    )

    assert response.status_code == 201
    assert response.json()["criticality_normalized"] == normalized


@pytest.mark.parametrize("criticality", [0, 5, -1])
def test_invalid_criticality_is_rejected(client, auth_headers, criticality):
    response = client.post(
        "/api/assets",
        headers=auth_headers,
        json={
            "asset_id": f"BAD-{criticality}",
            "hostname": "bad",
            "asset_type": "Server",
            "criticality": criticality,
        },
    )

    assert response.status_code == 422


def test_get_asset_by_id(client, auth_headers, critical_asset):
    response = client.get(f"/api/assets/{critical_asset['asset_id']}", headers=auth_headers)
    assert response.status_code == 200
    assert response.json()["hostname"] == "DC-01"


def test_get_unknown_asset_returns_404(client, auth_headers):
    response = client.get("/api/assets/NOPE-99", headers=auth_headers)
    assert response.status_code == 404


def test_update_asset_recomputes_normalised_criticality(client, auth_headers, low_asset):
    response = client.patch(
        f"/api/assets/{low_asset['asset_id']}",
        headers=auth_headers,
        json={"criticality": 4},
    )

    assert response.status_code == 200
    assert response.json()["criticality_normalized"] == 1.0


# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------

def test_create_incident(client, auth_headers, critical_asset):
    response = client.post(
        "/api/incidents",
        headers=auth_headers,
        json={
            "incident_id": "INC-100",
            "title": "Malicious PowerShell execution",
            "description": "Encoded command observed on a file server.",
            "severity": "HIGH",
            "asset_id": critical_asset["id"],
        },
    )

    assert response.status_code == 201
    body = response.json()
    assert body["incident_id"] == "INC-100"
    assert body["status"] == "NEW"
    assert body["priority_score"] is None


def test_create_incident_rejects_a_duplicate_id(client, auth_headers, critical_incident):
    response = client.post(
        "/api/incidents",
        headers=auth_headers,
        json={
            "incident_id": critical_incident["incident_id"],
            "title": "Duplicate",
            "asset_id": critical_asset_id(client, auth_headers),
        },
    )

    assert response.status_code == 409


def critical_asset_id(client, auth_headers) -> int:
    return client.get("/api/assets/DC-01", headers=auth_headers).json()["id"]


def test_create_incident_rejects_an_unknown_asset(client, auth_headers):
    response = client.post(
        "/api/incidents",
        headers=auth_headers,
        json={"incident_id": "INC-BAD", "title": "Orphan", "asset_id": 999999},
    )

    assert response.status_code == 422


def test_create_incident_rejects_an_invalid_status(client, auth_headers):
    response = client.post(
        "/api/incidents",
        headers=auth_headers,
        json={"incident_id": "INC-X", "title": "Bad status", "status": "NOT_A_STATUS"},
    )

    assert response.status_code == 422


def test_list_incidents_is_dashboard_ready(client, auth_headers, critical_incident):
    response = client.get("/api/incidents", headers=auth_headers)

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 1
    assert body["incidents"][0]["incident_id"] == "INC-001"


def test_get_incident(client, auth_headers, critical_incident):
    response = client.get("/api/incidents/INC-001", headers=auth_headers)
    assert response.status_code == 200


def test_get_unknown_incident_returns_404(client, auth_headers):
    response = client.get("/api/incidents/INC-999", headers=auth_headers)
    assert response.status_code == 404


def test_patch_incident_status(client, auth_headers, critical_incident):
    response = client.patch(
        "/api/incidents/INC-001",
        headers=auth_headers,
        json={"status": "INVESTIGATING"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "INVESTIGATING"


# ---------------------------------------------------------------------------
# Event ingestion
# ---------------------------------------------------------------------------

def test_ingest_single_event(client, auth_headers, critical_incident):
    response = client.post(
        "/api/events",
        headers=auth_headers,
        json={
            "incident_id": critical_incident["id"],
            "timestamp": "2026-01-15T10:30:00Z",
            "host": "DC-01",
            "username": "svc_backup",
            "event_id": "evt-0001",
            "event_type": "logon_success",
            "source_ip": "10.0.0.15",
            "technique_id": "T1003",
            "tactic": "Credential Access",
            "command_line": "net user administrator P@ss",
        },
    )

    assert response.status_code == 201
    assert response.json()["technique_id"] == "T1003"


def test_bulk_ingest_events(client, auth_headers, critical_incident):
    events = [
        {
            "incident_id": critical_incident["id"],
            "timestamp": f"2026-01-15T10:{minute:02d}:00Z",
            "host": "DC-01",
            "event_id": f"evt-{minute}",
            "event_type": "logon_failure",
            "technique_id": "T1110",
            "tactic": "Credential Access",
        }
        for minute in (1, 2, 3)
    ]

    response = client.post(
        "/api/events/bulk",
        headers=auth_headers,
        json={"events": events},
    )

    assert response.status_code == 201
    assert len(response.json()) == 3


def test_event_timeline_is_chronological(client, auth_headers, critical_incident):
    events = [
        {
            "incident_id": critical_incident["id"],
            "timestamp": "2026-01-15T10:03:00Z",
            "event_id": "evt-late",
        },
        {
            "incident_id": critical_incident["id"],
            "timestamp": "2026-01-15T10:01:00Z",
            "event_id": "evt-early",
        },
    ]
    client.post("/api/events/bulk", headers=auth_headers, json={"events": events})

    response = client.get("/api/incidents/INC-001/events", headers=auth_headers)

    assert response.status_code == 200
    ids = [event["event_id"] for event in response.json()]
    assert ids == ["evt-early", "evt-late"]


def test_event_ingestion_rejects_an_unknown_incident(client, auth_headers):
    response = client.post(
        "/api/events",
        headers=auth_headers,
        json={"incident_id": 999999, "event_id": "evt-orphan"},
    )

    assert response.status_code == 422


def test_event_ingestion_rejects_an_invalid_technique_id(client, auth_headers, critical_incident):
    response = client.post(
        "/api/events",
        headers=auth_headers,
        json={
            "incident_id": critical_incident["id"],
            "technique_id": "NOT-A-TECHNIQUE",
        },
    )

    assert response.status_code == 422


def test_empty_bulk_payload_is_rejected(client, auth_headers):
    response = client.post(
        "/api/events/bulk", headers=auth_headers, json={"events": []}
    )
    assert response.status_code == 422


# ---------------------------------------------------------------------------
# Analysis endpoint (the core pipeline)
# ---------------------------------------------------------------------------

def test_analyze_returns_full_analysis(client, auth_headers, critical_incident):
    response = client.post("/api/incidents/INC-001/analyze", headers=auth_headers)

    assert response.status_code == 200
    body = response.json()

    assert body["incident_id"] == "INC-001"
    assert body["predicted_tactic"] == "Credential Access"
    assert body["confidence"] == 0.91
    assert body["priority_score"] == 0.942
    assert body["risk_level"] == "CRITICAL"
    assert body["asset"]["asset_id"] == "DC-01"
    assert body["asset"]["criticality"] == 4


def test_analyze_ranks_actions_with_reasons_and_approvals(client, auth_headers, critical_incident):
    body = client.post(
        "/api/incidents/INC-001/analyze", headers=auth_headers
    ).json()

    actions = body["recommended_actions"]
    assert actions
    assert [a["rank"] for a in actions] == list(range(1, len(actions) + 1))
    for action in actions:
        assert "reason" in action
        assert isinstance(action["requires_approval"], bool)


def test_analyze_marks_destructive_actions_as_requiring_approval(client, auth_headers, critical_incident):
    body = client.post(
        "/api/incidents/INC-001/analyze", headers=auth_headers
    ).json()

    by_name = {a["action"]: a for a in body["recommended_actions"]}
    assert by_name["Revoke suspicious sessions"]["requires_approval"] is True
    assert by_name["Disable compromised account"]["requires_approval"] is True


def test_analyze_includes_the_human_in_the_loop_notice(client, auth_headers, critical_incident):
    body = client.post(
        "/api/incidents/INC-001/analyze", headers=auth_headers
    ).json()

    assert "autonomous response" in body["human_in_the_loop"]


def test_analyze_persists_prediction_playbook_and_audit(client, auth_headers, critical_incident):
    client.post("/api/incidents/INC-001/analyze", headers=auth_headers)

    predictions = client.get(
        "/api/incidents/INC-001/predictions", headers=auth_headers
    ).json()
    assert len(predictions) == 1
    assert predictions[0]["model_name"] == "mock-tactic-classifier"

    playbook = client.get(
        "/api/incidents/INC-001/playbook", headers=auth_headers
    ).json()
    assert playbook["version"] == 1
    assert playbook["risk_level"] == "CRITICAL"
    assert playbook["response_actions"]

    audit = client.get("/api/incidents/INC-001/audit", headers=auth_headers).json()
    actions = [entry["action"] for entry in audit["entries"]]
    assert "ANALYZE_INCIDENT" in actions
    assert "CREATE_INCIDENT" in actions


def test_analyze_updates_the_incident_summary(client, auth_headers, critical_incident):
    client.post("/api/incidents/INC-001/analyze", headers=auth_headers)

    incident = client.get("/api/incidents/INC-001", headers=auth_headers).json()
    assert incident["predicted_tactic"] == "Credential Access"
    assert incident["priority_score"] == 0.942
    assert incident["risk_level"] == "CRITICAL"
    assert incident["status"] == "TRIAGED"


def test_repeated_analysis_increments_the_playbook_version(client, auth_headers, critical_incident):
    client.post("/api/incidents/INC-001/analyze", headers=auth_headers)
    body = client.post("/api/incidents/INC-001/analyze", headers=auth_headers).json()

    assert body["playbook_version"] == 2


def test_prediction_endpoint_stores_a_prediction(client, auth_headers, critical_incident):
    response = client.post("/api/incidents/INC-001/predict", headers=auth_headers)

    assert response.status_code == 201
    assert response.json()["predicted_tactic"] == "Credential Access"


def test_analyze_unknown_incident_returns_404(client, auth_headers):
    response = client.post("/api/incidents/INC-NOPE/analyze", headers=auth_headers)
    assert response.status_code == 404


def test_playbook_not_found_before_generation(client, auth_headers, critical_incident):
    response = client.get(
        "/api/incidents/INC-001/playbook", headers=auth_headers
    )
    assert response.status_code == 404


# ---------------------------------------------------------------------------
# CORE RESEARCH REQUIREMENT at the API level
# ---------------------------------------------------------------------------

def test_api_same_tactic_different_criticality_different_ordering(
    client, auth_headers, critical_asset, low_asset
):
    for suffix, asset in (("DC", critical_asset), ("WS", low_asset)):
        client.post(
            "/api/incidents",
            headers=auth_headers,
            json={
                "incident_id": f"INC-{suffix}",
                "title": f"Credential access on {asset['asset_id']}",
                "asset_id": asset["id"],
            },
        )

    critical = client.post(
        "/api/incidents/INC-DC/analyze", headers=auth_headers
    ).json()
    low = client.post("/api/incidents/INC-WS/analyze", headers=auth_headers).json()

    # Same predicted tactic and confidence for both.
    assert critical["predicted_tactic"] == low["predicted_tactic"]
    assert critical["confidence"] == low["confidence"]

    critical_order = [a["action"] for a in critical["recommended_actions"]]
    low_order = [a["action"] for a in low["recommended_actions"]]

    assert critical_order != low_order
    assert critical_order[0] == "Revoke suspicious sessions"
    assert low_order[0] == "Collect authentication logs"


def test_api_critical_asset_yields_higher_priority(client, auth_headers, critical_asset, low_asset):
    for suffix, asset in (("DC", critical_asset), ("WS", low_asset)):
        client.post(
            "/api/incidents",
            headers=auth_headers,
            json={
                "incident_id": f"INC-P-{suffix}",
                "title": f"Incident on {asset['asset_id']}",
                "asset_id": asset["id"],
            },
        )

    critical = client.post("/api/incidents/INC-P-DC/analyze", headers=auth_headers).json()
    low = client.post("/api/incidents/INC-P-WS/analyze", headers=auth_headers).json()

    assert critical["priority_score"] > low["priority_score"]
    assert critical["risk_level"] == "CRITICAL"
    assert low["risk_level"] == "HIGH"


# ---------------------------------------------------------------------------
# Human-in-the-loop approval flow
# ---------------------------------------------------------------------------

def test_analyst_can_approve_a_recommended_action(client, auth_headers, critical_incident):
    analysis = client.post(
        "/api/incidents/INC-001/analyze", headers=auth_headers
    ).json()

    target = analysis["recommended_actions"][0]
    assert target["requires_approval"] is True

    playbook = client.get(
        "/api/incidents/INC-001/playbook", headers=auth_headers
    ).json()
    action_id = playbook["response_actions"][0]["id"]

    response = client.patch(
        f"/api/incidents/INC-001/playbook/actions/{action_id}",
        headers=auth_headers,
        json={"execution_status": "APPROVED", "note": "Confirmed malicious"},
    )

    assert response.status_code == 200
    assert response.json()["execution_status"] == "APPROVED"


def test_approval_decision_is_audited(client, auth_headers, critical_incident):
    client.post("/api/incidents/INC-001/analyze", headers=auth_headers)
    playbook = client.get(
        "/api/incidents/INC-001/playbook", headers=auth_headers
    ).json()
    action_id = playbook["response_actions"][0]["id"]

    client.patch(
        f"/api/incidents/INC-001/playbook/actions/{action_id}",
        headers=auth_headers,
        json={"execution_status": "APPROVED"},
    )

    audit = client.get("/api/incidents/INC-001/audit", headers=auth_headers).json()
    assert "APPROVE_ACTION" in [entry["action"] for entry in audit["entries"]]


def test_rejecting_an_action_is_audited(client, auth_headers, critical_incident):
    client.post("/api/incidents/INC-001/analyze", headers=auth_headers)
    playbook = client.get(
        "/api/incidents/INC-001/playbook", headers=auth_headers
    ).json()
    action_id = playbook["response_actions"][0]["id"]

    client.patch(
        f"/api/incidents/INC-001/playbook/actions/{action_id}",
        headers=auth_headers,
        json={"execution_status": "REJECTED", "note": "False positive"},
    )

    audit = client.get("/api/incidents/INC-001/audit", headers=auth_headers).json()
    assert "REJECT_ACTION" in [entry["action"] for entry in audit["entries"]]


def test_invalid_action_status_is_rejected(client, auth_headers, critical_incident):
    client.post("/api/incidents/INC-001/analyze", headers=auth_headers)
    playbook = client.get(
        "/api/incidents/INC-001/playbook", headers=auth_headers
    ).json()

    response = client.patch(
        f"/api/incidents/INC-001/playbook/actions/{playbook['response_actions'][0]['id']}",
        headers=auth_headers,
        json={"execution_status": "EXECUTED"},
    )

    assert response.status_code == 422


# ---------------------------------------------------------------------------
# Action library
# ---------------------------------------------------------------------------

def test_action_library_is_exposed(client, auth_headers):
    response = client.get("/api/actions", headers=auth_headers)

    assert response.status_code == 200
    body = response.json()
    assert "Credential Access" in body["tactics"]
    assert body["actions"]


def test_action_library_filters_by_tactic(client, auth_headers):
    response = client.get(
        "/api/actions", params={"tactic": "Credential Access"}, headers=auth_headers
    )

    body = response.json()
    assert body["tactic"] == "Credential Access"
    assert all("requires_approval" in action for action in body["actions"])


def test_tactic_risks_are_exposed(client, auth_headers):
    response = client.get("/api/actions/tactics", headers=auth_headers)

    assert response.status_code == 200
    tactics = {t["tactic"]: t["risk"] for t in response.json()["tactics"]}
    assert tactics["Impact"] == 1.0
    assert tactics["Credential Access"] == 0.90