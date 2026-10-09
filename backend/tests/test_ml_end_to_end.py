"""
End-to-end ML integration test.

Replays the DEMO-S01 timeline through the real HTTP API (register -> asset ->
incident -> bulk event ingestion -> predict) with PREDICTION_BACKEND=ml, so the
whole chain is exercised: API -> event_service -> ml_feature_builder ->
Random Forest -> prediction_service -> audit log.
"""

from pathlib import Path

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_EVENTS_FILE = REPO_ROOT / "data" / "demo_events.csv"


def _demo_s01_payloads(incident_db_id: int) -> list[dict]:
    rows = pd.read_csv(DEMO_EVENTS_FILE, dtype=str, keep_default_na=False)
    rows = rows[rows["sequence_id"] == "DEMO-S01"]
    assert not rows.empty, "DEMO-S01 missing from data/demo_events.csv"
    return [
        {
            "incident_id": incident_db_id,
            "event_id": row["event_id"],
            "timestamp": row["timestamp"],
            "host": row["asset_id"],
            "event_type": row["event_type"],
            "username": row["user"],
            "process_name": row["process"],
            "command_line": row["command"],
            "source_ip": row["source_ip"],
            "destination_ip": row["destination_ip"] or None,
            "technique_id": row["technique"] or None,
            "tactic": row["tactic"] or None,
        }
        for row in rows.to_dict("records")
    ]


def test_predict_endpoint_runs_the_real_model(
    client, auth_headers, low_asset, monkeypatch
):
    from app.config import settings

    monkeypatch.setattr(settings, "prediction_backend", "ml")

    incident = client.post(
        "/api/incidents",
        headers=auth_headers,
        json={
            "incident_id": "INC-ML-001",
            "title": "Suspicious process execution on WS-01",
            "description": "DEMO-S01 replayed through the API.",
            "severity": "HIGH",
            "status": "NEW",
            "asset_id": low_asset["id"],
        },
    )
    assert incident.status_code == 201, incident.text

    payloads = _demo_s01_payloads(incident.json()["id"])
    ingest = client.post(
        "/api/events/bulk", headers=auth_headers, json={"events": payloads}
    )
    assert ingest.status_code == 201, ingest.text
    assert len(ingest.json()) == len(payloads)

    response = client.post(
        "/api/incidents/INC-ML-001/predict", headers=auth_headers
    )
    assert response.status_code == 201, response.text

    body = response.json()
    assert body["predicted_tactic"] == "Execution"
    assert 0.0 < body["confidence"] <= 1.0
    assert body["model_name"] == "random-forest-tactic-classifier"
    assert body["model_version"] == "1.0"
    assert body["inference_time_ms"] is not None

    history = client.get(
        "/api/incidents/INC-ML-001/predictions", headers=auth_headers
    )
    assert history.status_code == 200
    assert len(history.json()) == 1
    assert history.json()[0]["predicted_tactic"] == "Execution"
