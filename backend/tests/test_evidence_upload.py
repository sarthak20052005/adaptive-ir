"""
POST /api/evidence/analyze - evidence/log file upload through the full engine.

Covers CSV / JSON / JSONL / plain-text parsing, asset reuse/matching/creation,
incident persistence and RBAC (analyst-only).
"""

CSV_LOGS = (
    "event_id,timestamp,sequence_id,asset_id,event_type,source,user,process,"
    "command,source_ip,destination_ip,technique,tactic\n"
    "EVT-1,2026-03-02 09:00:00,,WS-01,authentication,WindowsSecurity,"
    "CORP\\jdoe,lsass.exe,4624 logon type 2 for jdoe,10.10.20.11,,,Benign\n"
    "EVT-2,2026-03-02 09:08:07,,WS-01,process_creation,EDR,CORP\\jdoe,"
    "winword.exe,winword.exe /n Invoice_25.docm,10.10.20.11,,T1204.002,Execution\n"
    "EVT-3,2026-03-02 09:08:16,,WS-01,process_creation,Sysmon,CORP\\jdoe,"
    "powershell.exe,powershell.exe -nop -w hidden -enc <encoded>,"
    "10.10.20.11,,T1059.001,Execution\n"
)


def _assert_investigation(payload: dict, expected_events: int) -> None:
    assert payload["analyzed"] is True
    assert payload["predicted_tactic"]  # mock provider: "Credential Access"
    assert isinstance(payload["priority_score"], (int, float))
    assert payload["severity"]
    assert len(payload["events"]) == expected_events
    assert payload["static_playbook"], "static SOP must be produced"
    assert payload["adaptive_playbook"], "adaptive playbook must be produced"
    assert payload["reasoning"]


def test_upload_csv_analyzes_and_persists_incident(client, auth_headers):
    response = client.post(
        "/api/evidence/analyze",
        headers=auth_headers,
        files={"file": ("evidence.csv", CSV_LOGS, "text/csv")},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    _assert_investigation(payload, expected_events=3)

    assert payload["incident_id"].startswith("EV-")
    assert payload["title"].startswith("Uploaded evidence")

    # The upload auto-created an asset from the event host (WS-01 not seeded).
    assert payload["asset"]["asset_id"] == "WS-01"

    # Incident is persisted and visible through the list endpoint.
    listing = client.get("/api/incidents", headers=auth_headers)
    assert listing.status_code == 200
    ids = [item["incident_id"] for item in listing.json()["incidents"]]
    assert payload["incident_id"] in ids


def test_upload_json_events(client, auth_headers):
    json_log = (
        '[{"timestamp": "2026-03-03T10:00:00", "asset_id": "WS-01", '
        '"event_type": "process_creation", "username": "corp\\\\asmith", '
        '"process_name": "cmd.exe", "command_line": "cmd.exe /c whoami", '
        '"source_ip": "10.10.20.11"}, '
        '{"event_type": "network_connection", "process_name": "cmd.exe", '
        '"destination_ip": "185.10.10.10"}]'
    )
    response = client.post(
        "/api/evidence/analyze",
        headers=auth_headers,
        files={"file": ("evidence.json", json_log, "application/json")},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    _assert_investigation(payload, expected_events=2)
    assert len(payload["techniques"]) == 0  # no technique ids supplied


def test_upload_json_object_with_events_array(client, auth_headers):
    json_log = '{"events": [{"event_type": "authentication", "user": "SYSTEM"}]}'
    response = client.post(
        "/api/evidence/analyze",
        headers=auth_headers,
        files={"file": ("evidence.json", json_log, "application/json")},
    )
    assert response.status_code == 200, response.text
    assert len(response.json()["events"]) == 1


def test_upload_csv_uses_existing_asset_by_id(client, auth_headers, critical_asset):
    response = client.post(
        "/api/evidence/analyze",
        headers=auth_headers,
        files={"file": ("logs.csv", CSV_LOGS, "text/csv")},
        data={"asset_id": "DC-01", "incident_id": "EV-DC-TEST", "title": "Open SSH"},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["incident_id"] == "EV-DC-TEST"
    assert payload["title"] == "Open SSH"
    assert payload["asset"]["asset_id"] == "DC-01"
    assert payload["asset"]["criticality"] == 4  # critical domain controller
    assert payload["severity"]  # derived from the priority engine


def test_upload_plain_text_lines(client, auth_headers):
    logs = (
        "Listening event 4624 logon type 3 network for corp\\tsmith\n"
        "powershell.exe -enc SQBFAFgARQ==\n"
        "\\device\\harddisk volume shadow copy created\n"
    )
    response = client.post(
        "/api/evidence/analyze",
        headers=auth_headers,
        files={"file": ("edr-1.log", logs, "text/plain")},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    assert len(payload["events"]) == 3
    assert all(event["event_type"] == "log_line" for event in payload["events"])


def test_upload_jsonl_line_by_line(client, auth_headers):
    jsonl = "\n".join(
        [
            '{"timestamp": "2026-03-04 08:00:00", "event_type": "process_creation", "process": "rundll32.exe", "command": "rundll32.exe c:\\\\tmp\\\\x.dll"}',
            '{"event_type": "registry_set", "process": "rundll32.exe", "user": "CORP\\\\smalhotra"}',
        ]
    )
    response = client.post(
        "/api/evidence/analyze",
        headers=auth_headers,
        files={"file": ("evidence.ndjson", jsonl, "application/x-ndjson")},
    )
    assert response.status_code == 200, response.text
    assert len(response.json()["events"]) == 2


def test_upload_empty_file_rejected(client, auth_headers):
    response = client.post(
        "/api/evidence/analyze",
        headers=auth_headers,
        files={"file": ("empty.csv", "", "text/csv")},
    )
    assert response.status_code == 422, response.text
    assert "Empty file" in response.json()["detail"]


def test_upload_garbage_header_rejected(client, auth_headers):
    response = client.post(
        "/api/evidence/analyze",
        headers=auth_headers,
        files={"file": ("unknown.csv", "foo,bar,baz\n1,2,3\n", "text/csv")},
    )
    assert response.status_code == 422, response.text


def test_upload_invalid_json_rejected(client, auth_headers):
    response = client.post(
        "/api/evidence/analyze",
        headers=auth_headers,
        files={"file": ("bad.json", "{not json", "application/json")},
    )
    assert response.status_code == 422, response.text
    assert "not valid JSON" in response.json()["detail"]


def test_upload_duplicate_incident_id_rejected(client, auth_headers):
    first = client.post(
        "/api/evidence/analyze",
        headers=auth_headers,
        files={"file": ("a.csv", CSV_LOGS, "text/csv")},
        data={"incident_id": "EV-DUP"},
    )
    assert first.status_code == 200, first.text

    again = client.post(
        "/api/evidence/analyze",
        headers=auth_headers,
        files={"file": ("b.csv", CSV_LOGS, "text/csv")},
        data={"incident_id": "EV-DUP"},
    )
    assert again.status_code == 422, again.text
    assert "already exists" in again.json()["detail"]


def test_evidence_upload_requires_authentication(client):
    response = client.post(
        "/api/evidence/analyze",
        files={"file": ("logs.csv", CSV_LOGS, "text/csv")},
    )
    assert response.status_code in (401, 403)


def test_evidence_upload_denied_to_viewer(client, viewer_headers):
    response = client.post(
        "/api/evidence/analyze",
        headers=viewer_headers,
        files={"file": ("logs.csv", CSV_LOGS, "text/csv")},
    )
    assert response.status_code == 403