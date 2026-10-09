"""
Dashboard API tests (spec sections 5-12): predict, scenarios, statistics,
analytics, configuration, investigation filters and the playbook alias.

Everything runs against the real engines with the mock prediction provider,
which is the default in the test settings.
"""

from typing import Dict

import pytest
from fastapi.testclient import TestClient


# --- helpers ---------------------------------------------------------------

def run_scenario(client: TestClient, headers: Dict[str, str], sid: str = "S01"):
    response = client.post(f"/api/scenarios/{sid}/run", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def scenario_events(client: TestClient, headers: Dict[str, str], sid: str = "S01"):
    response = client.get(f"/api/scenarios/{sid}", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()["events"]


# --- GET /api/scenarios ----------------------------------------------------

def test_list_scenarios(client: TestClient, auth_headers: dict):
    response = client.get("/api/scenarios", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 10
    ids = [s["scenario_id"] for s in body["scenarios"]]
    assert ids == [f"S{i}" for i in range(1, 11)]
    for summary in body["scenarios"]:
        assert summary["expected_tactic"]
        assert summary["event_count"] > 0
        assert summary["asset_id"]


def test_get_scenario_detail_normalizes_id(client: TestClient, auth_headers: dict):
    response = client.get("/api/scenarios/s01", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["scenario_id"] == "S1"
    assert body["incident_id"] == "DEMO-S01"
    assert body["asset_id"] == "WS-01"
    assert len(body["events"]) == body["event_count"]
    # Timeline techniques come from demo_events.csv ground truth labels.
    assert body["techniques"]


def test_scenario_not_found(client: TestClient, auth_headers: dict):
    assert client.get("/api/scenarios/S99", headers=auth_headers).status_code == 404
    assert (
        client.post("/api/scenarios/S99/run", headers=auth_headers).status_code == 404
    )


def test_scenarios_require_auth(client: TestClient):
    assert client.get("/api/scenarios").status_code == 401


# --- POST /api/scenarios/{id}/run -----------------------------------------

def test_scenario_run_produces_full_investigation(
    client: TestClient, auth_headers: dict
):
    body = run_scenario(client, auth_headers, "S01")

    assert body["incident_id"] == "DEMO-S01"
    assert body["scenario_id"] == "S1"
    assert body["analyzed"] is True
    assert body["predicted_tactic"] == "Credential Access"  # mock provider
    assert 0.0 <= body["prediction_confidence"] <= 1.0
    assert body["tactic_risk"] is not None
    assert body["priority_score"] is not None
    assert body["severity"] in {"Low", "Medium", "High", "Critical"}

    # Asset context seeded from attack_scenarios.json.
    assert body["asset"]["asset_id"] == "WS-01"
    assert body["asset"]["criticality"] == 2

    # Events ingested with their ground-truth technique labels.
    assert len(body["events"]) == 3
    assert body["techniques"]

    # Both playbooks + reasoning present.
    assert body["static_playbook"], "static SOP should be generated"
    assert body["adaptive_playbook"], "adaptive playbook should be stored"
    assert body["reasoning"], "reasoning narrative should be present"
    assert body["explanation"]
    assert "ANALYST APPROVAL REQUIRED" in body["human_in_the_loop"].upper() or (
        "analyst approval" in body["human_in_the_loop"].lower()
    )

    # Adaptive entries carry rank/approval fields for the UI.
    first = body["adaptive_playbook"][0]
    assert first["rank"] == 1
    assert first["requires_approval"] in (True, False)
    assert first["execution_status"] == "PENDING"


def test_scenario_run_is_idempotent(client: TestClient, auth_headers: dict):
    first = run_scenario(client, auth_headers, "S01")
    second = run_scenario(client, auth_headers, "S01")
    assert first["incident_id"] == second["incident_id"]
    assert first["priority_score"] == second["priority_score"]

    incidents = client.get(
        "/api/incidents", headers=auth_headers
    ).json()["incidents"]
    assert sum(1 for i in incidents if i["incident_id"] == "DEMO-S01") == 1


def test_scenario_run_requires_analyst(client: TestClient, viewer_headers: dict):
    response = client.post("/api/scenarios/S01/run", headers=viewer_headers)
    assert response.status_code == 403


def test_scenario_run_derives_severity_from_engine_not_labels(
    client: TestClient, auth_headers: dict
):
    """Severity must come from the priority engine, not the dataset label."""
    s08 = run_scenario(client, auth_headers, "S08")
    s04 = run_scenario(client, auth_headers, "S04")
    # Different assets/priorities may still collide, but each severity must be
    # exactly the risk classification of its own priority score.
    for body in (s08, s04):
        score = body["priority_score"]
        severity = body["severity"].upper()
        if score < 0.30:
            assert severity == "LOW"
        elif score < 0.50:
            assert severity == "MEDIUM"
        elif score < 0.75:
            assert severity == "HIGH"
        else:
            assert severity == "CRITICAL"


# --- GET /api/incidents/{id}/investigation --------------------------------

def test_investigation_endpoint(client: TestClient, auth_headers: dict):
    run = run_scenario(client, auth_headers, "S03")
    response = client.get(
        "/api/incidents/DEMO-S03/investigation", headers=auth_headers
    )
    assert response.status_code == 200
    body = response.json()
    assert body["predicted_tactic"] == run["predicted_tactic"]
    assert body["asset"]["asset_id"] == "DC-01"
    assert body["static_playbook"]


def test_investigation_not_found(client: TestClient, auth_headers: dict):
    response = client.get(
        "/api/incidents/NOPE/investigation", headers=auth_headers
    )
    assert response.status_code == 404


# --- GET /api/playbooks/{incident_id} (spec alias) -------------------------

def test_playbook_comparison_alias(client: TestClient, auth_headers: dict):
    run = run_scenario(client, auth_headers, "S02")
    response = client.get("/api/playbooks/DEMO-S02", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["incident_id"] == "DEMO-S02"
    assert body["predicted_tactic"] == run["predicted_tactic"]
    assert body["static_playbook"]
    assert body["adaptive_playbook"]
    assert body["reasoning"]
    # Static SOP is ordered evidence -> containment -> escalation.
    assert [step["category"] for step in body["static_playbook"]] == sorted(
        [step["category"] for step in body["static_playbook"]],
        key=lambda c: {"evidence": 0, "containment": 1, "escalation": 2}.get(c, 3),
    )


def test_playbook_comparison_without_analysis(
    client: TestClient, auth_headers: dict, critical_asset: dict
):
    created = client.post(
        "/api/incidents",
        headers=auth_headers,
        json={"incident_id": "INC-NEW", "title": "Not analyzed", "status": "NEW"},
    )
    assert created.status_code == 201
    response = client.get("/api/playbooks/INC-NEW", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["static_playbook"] == []
    assert body["adaptive_playbook"] == []
    assert body["predicted_tactic"] is None


# --- GET /api/predict ------------------------------------------------------

def test_predict_with_dataset_shaped_events(
    client: TestClient, auth_headers: dict
):
    events = scenario_events(client, auth_headers, "S01")
    payload_events = [
        {
            "timestamp": event["timestamp"],
            "asset_id": event["asset_id"],
            "event_type": event["event_type"],
            "source": event["source"],
            "user": event["user"],
            "process": event["process"],
            "command": event["command"],
            "source_ip": event["source_ip"],
            "destination_ip": event.get("destination_ip"),
        }
        for event in events
    ]
    response = client.post(
        "/api/predict",
        headers=auth_headers,
        json={"incident_id": "PRED-1", "events": payload_events},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["incident_id"] == "PRED-1"
    assert body["predicted_tactic"]
    assert 0.0 <= body["confidence"] <= 1.0
    assert body["model_name"]
    assert body["top_predictions"]


def test_predict_requires_analyst(client: TestClient, viewer_headers: dict):
    response = client.post(
        "/api/predict",
        headers=viewer_headers,
        json={"incident_id": "P", "events": [{"event_type": "process"}]},
    )
    assert response.status_code == 403


def test_predict_rejects_empty_events(client: TestClient, auth_headers: dict):
    response = client.post(
        "/api/predict",
        headers=auth_headers,
        json={"incident_id": "P", "events": []},
    )
    assert response.status_code == 422


# --- Incident list filters -------------------------------------------------

def test_incident_list_filters(client: TestClient, auth_headers: dict):
    body = run_scenario(client, auth_headers, "S10")

    by_tactic = client.get(
        "/api/incidents",
        headers=auth_headers,
        params={"tactic": body["predicted_tactic"]},
    ).json()
    assert any(i["incident_id"] == "DEMO-S10" for i in by_tactic["incidents"])

    by_severity = client.get(
        "/api/incidents",
        headers=auth_headers,
        params={"severity": body["severity"]},
    ).json()
    assert any(i["incident_id"] == "DEMO-S10" for i in by_severity["incidents"])

    combined = client.get(
        "/api/incidents",
        headers=auth_headers,
        params={"severity": body["severity"], "tactic": body["predicted_tactic"]},
    ).json()
    assert any(i["incident_id"] == "DEMO-S10" for i in combined["incidents"])

    nothing = client.get(
        "/api/incidents", headers=auth_headers, params={"tactic": "No Such Tactic"}
    ).json()
    assert nothing["incidents"] == []


# --- GET /api/statistics ---------------------------------------------------

def test_statistics_shape(client: TestClient, auth_headers: dict):
    run_scenario(client, auth_headers, "S01")
    response = client.get("/api/statistics", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    for key in (
        "active_incidents",
        "critical_incidents",
        "high_incidents",
        "medium_incidents",
        "low_incidents",
        "total_incidents",
        "active_assets",
        "average_confidence",
        "adaptive_response_rate",
        "tactic_distribution",
        "severity_distribution",
    ):
        assert key in body
    assert body["total_incidents"] >= 1
    assert body["analyzed_incidents"] >= 1
    assert body["active_assets"] >= 1
    # The seeded scenario must show up in the tactic distribution.
    assert "Credential Access" in body["tactic_distribution"]


# --- GET /api/analytics ----------------------------------------------------

def test_analytics_shape(client: TestClient, auth_headers: dict):
    response = client.get("/api/analytics", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert body["model"]["name"]
    metrics = body["metrics"]
    assert metrics["accuracy"] is not None
    assert 0.0 <= metrics["accuracy"] <= 1.0
    assert metrics["classes"]
    assert body["confusion_matrix"]["matrix"]
    assert body["feature_importance"]
    assert body["static_vs_adaptive"]["combinations"] == 32  # 8 tactics x 4


# --- GET /api/configuration ------------------------------------------------

def test_configuration_shape(client: TestClient, auth_headers: dict):
    response = client.get("/api/configuration", headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    weights = body["priority_weights"]
    assert abs(sum(weights.values()) - 1.0) < 1e-6
    assert weights["tactic_risk"] == 0.45
    assert weights["asset_criticality"] == 0.40
    assert weights["prediction_confidence"] == 0.15
    assert len(body["supported_tactics"]) == 8
    assert set(body["tactic_risk"]) == set(body["supported_tactics"])
    assert len(body["risk_ranges"]) == 4
    assert body["prediction_backend"] in {"mock", "ml"}
    assert body["static_playbooks"]["Credential Access"]


# --- RBAC for read endpoints ----------------------------------------------

def test_viewer_can_read_dashboard_endpoints(
    client: TestClient, viewer_headers: dict
):
    for path in ("/api/statistics", "/api/analytics", "/api/configuration",
                 "/api/scenarios"):
        assert client.get(path, headers=viewer_headers).status_code == 200


@pytest.mark.parametrize("path", [
    "/api/statistics", "/api/analytics", "/api/configuration",
])
def test_dashboard_endpoints_require_auth(client: TestClient, path: str):
    assert client.get(path).status_code == 401
