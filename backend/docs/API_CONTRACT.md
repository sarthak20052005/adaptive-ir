# API Contract

Interfaces for the team integrating with the Response & Application layer.

**Base URL:** `http://localhost:8000/api`
**Auth:** `Authorization: Bearer <JWT>` on every endpoint except `POST /api/auth/register`, `POST /api/auth/login` and `GET /api/health`.

**Roles:** `admin` (full access) · `analyst` (read + create/update/analyze) · `viewer` (read only)

> This is an academic research prototype. The system ranks and recommends
> response actions for analyst review. It never executes an action on its own.

---

## 1. Sarthak Anand — Security Event Ingestion

The backend accepts **normalised** event records. Post events against an
existing incident using its internal numeric `id`.

### 1.1 Ingest a single event

```
POST /api/events
```

```json
{
  "incident_id": 1,
  "timestamp": "2026-01-15T10:30:00Z",
  "host": "DC-01",
  "username": "svc_backup",
  "event_id": "evt-0001",
  "event_type": "logon_success",
  "process_name": "net.exe",
  "parent_process": "cmd.exe",
  "command_line": "net user administrator P@ss",
  "source_ip": "10.0.0.15",
  "destination_ip": "10.0.0.2",
  "source_port": 51234,
  "destination_port": 445,
  "technique_id": "T1003",
  "tactic": "Credential Access",
  "raw_data": "{\"original\":\"payload\"}"
}
```

`201 Created` → the created event. `422` if `incident_id` does not exist or
`technique_id` is malformed.

### 1.2 Bulk ingest

```
POST /api/events/bulk
```

```json
{
  "events": [
    { "incident_id": 1, "event_id": "evt-0001", "technique_id": "T1110" },
    { "incident_id": 1, "event_id": "evt-0002", "technique_id": "T1003" }
  ]
}
```

`201 Created` → array of stored events. The batch is **all-or-nothing**: if any
record fails, nothing is written.

### 1.3 Field reference

| Field | Type | Notes |
|---|---|---|
| `incident_id` | int | Internal incident DB id. Required in practice. |
| `timestamp` | ISO 8601 | Event time, UTC. Drives the timeline ordering. |
| `host`, `username` | string | Affected host / account. |
| `event_id` | string | Stable id from the source agent — used for de-duplication. |
| `event_type` | string | e.g. `logon_failure`. |
| `process_name`, `parent_process` | string | Process telemetry. |
| `command_line` | string | Full command line. |
| `source_ip`, `destination_ip` | string | IPv4/IPv6, max 45 chars. |
| `source_port`, `destination_port` | int | 0–65535. |
| `technique_id` | string | **Validated** against `^T\d{4}(\.\d{3})?$`, e.g. `T1003`, `T1003.001`. |
| `tactic` | string | One of the six supported tactics (informational). |
| `raw_data` | string | Original payload, stored verbatim for forensics. |

### 1.4 Reading back

```
GET /api/incidents/{incident_id}/events?skip=0&limit=1000
```

Returns events sorted by `timestamp` ascending, then `id` — ready to render as
a timeline.

---

## 2. Omprasad Tilak — ML Tactic Prediction

The backend consumes predictions through a single seam:
`services/prediction_provider.py`. Implement
`BasePredictionService.predict()` and nothing else changes.

### 2.1 Response contract the backend expects

```json
{
  "incident_id": "INC-001",
  "predicted_tactic": "Lateral Movement",
  "confidence": 0.87,
  "top_predictions": [
    { "tactic": "Lateral Movement", "confidence": 0.87 },
    { "tactic": "Credential Access", "confidence": 0.09 }
  ],
  "model_name": "LSTM",
  "model_version": "1.0",
  "inference_time_ms": 42
}
```

| Field | Type | Constraint |
|---|---|---|
| `incident_id` | string | The incident this prediction belongs to. |
| `predicted_tactic` | string | One of the supported tactics. |
| `confidence` | float | `0.0 <= confidence <= 1.0` (enforced by Pydantic). |
| `top_predictions` | array | Optional; kept for experimentation. |
| `model_name` | string | e.g. `LSTM`. |
| `model_version` | string | e.g. `1.0`. |
| `inference_time_ms` | int \| null | Optional latency metric. |

Supported tactics: `Execution`, `Credential Access`, `Discovery`,
`Lateral Movement`, `Collection`, `Impact`. Add more in
`app/core/constants.py::SUPPORTED_TACTICS` plus `app/data/tactic_risk.json`
and `app/data/response_actions.json`.

### 2.2 Requesting a prediction (mock today)

```
POST /api/incidents/{incident_id}/predict
```

The backend calls the configured provider, stores a `predictions` row, and
writes an audit entry. Multiple predictions per incident are supported, so model
versions can be compared.

```
GET /api/incidents/{incident_id}/predictions
```

Returns every stored prediction, oldest first.

### 2.3 Integration (implemented)

`PREDICTION_BACKEND=ml` selects `MLPredictionService`, which:

1. Loads `models/random_forest_tactic_model.joblib` lazily (path overridable
   with `ML_MODEL_PATH`).
2. Engineers the sequence features from the incident's raw events via
   `app/services/ml_feature_builder.py` — byte-identical to the feature
   columns in `data/sequences.csv` (covered by
   `tests/test_prediction_service.py`).
3. Returns the contract above; no other layer changes.

The model must be trained first: `py ml/train_random_forest.py`.
Until the model file exists, `PREDICTION_BACKEND=ml` raises
`FileNotFoundError` loudly rather than falling back to mock data.

---

## 3. Aman Gupta — Asset Criticality

### 3.1 Upsert-style registration

```
POST /api/assets
```

```json
{
  "asset_id": "DC-01",
  "hostname": "DC-01",
  "asset_type": "Domain Controller",
  "business_role": "Active Directory",
  "owner": "identity-team",
  "environment": "production",
  "criticality": 4,
  "location": "datacenter-1"
}
```

`criticality` is validated to `1..4`:

| Value | Label | Normalised |
|---|---|---|
| 1 | LOW | 0.25 |
| 2 | MEDIUM | 0.50 |
| 3 | HIGH | 0.75 |
| 4 | CRITICAL | 1.00 |

`criticality_normalized` is derived server-side. You may pass it explicitly to
override, but the default mapping is what the priority formula expects.

`409 Conflict` if `asset_id` already exists.

### 3.2 Reading and updating

```
GET  /api/assets?skip=0&limit=100&is_active=true
GET  /api/assets/{asset_id}
PATCH /api/assets/{asset_id}     {"criticality": 4}
```

A `PATCH` that changes `criticality` recomputes `criticality_normalized`
automatically.

No complex business-impact model is implemented — this is a plain criticality
input, as agreed for the prototype.

---

## 4. Shreyash — Response & Playbook Layer (my interface)

### 4.1 Core pipeline

```
POST /api/incidents/{incident_id}/analyze
```

This is the centrepiece. It runs, in order:

1. Load incident
2. Load asset
3. Obtain prediction via the provider abstraction
4. Look up tactic risk (`app/data/tactic_risk.json`)
5. Read asset criticality
6. `priority_score = 0.45×tactic_risk + 0.40×criticality + 0.15×confidence`
7. Classify risk level
8. Rank response actions (adaptive to criticality and confidence)
9. Build the playbook
10–12. Persist prediction, playbook, ranked actions, audit entry
13. Return the analysis

`422` if the incident has no associated asset.

### 4.2 Analysis response

```json
{
  "incident_id": "INC-001",
  "predicted_tactic": "Credential Access",
  "confidence": 0.91,
  "tactic_risk": 0.9,
  "asset_criticality": 4,
  "asset": {
    "asset_id": "DC-01",
    "hostname": "DC-01",
    "type": "Domain Controller",
    "criticality": 4,
    "criticality_normalized": 1.0
  },
  "priority_score": 0.942,
  "risk_level": "CRITICAL",
  "playbook_version": 1,
  "recommended_actions": [
    {
      "rank": 1,
      "action": "Revoke suspicious sessions",
      "description": "Revoke active sessions associated with suspicious activity",
      "priority": "CRITICAL",
      "severity": "high",
      "category": "containment",
      "reason": "Limits attacker access for Credential Access activity on a critical-criticality asset. Asset criticality is 4/4 (critical). Model confidence is 0.91 for the predicted tactic. This action requires analyst approval because it is irreversible or high-impact.",
      "requires_approval": true
    }
  ],
  "actions_requiring_approval": 2,
  "explanation": "Predicted tactic 'Credential Access' (confidence 0.91, tactic risk 0.90) on asset DC-01 (criticality 4/4 = critical). Priority score 0.942 classifies as CRITICAL. Action ordering is adapted to asset criticality, so the same tactic produces a different sequence on different assets.",
  "human_in_the_loop": "Recommendations only. This research prototype does not perform autonomous response. Irreversible or high-impact actions require analyst approval.",
  "model_name": "mock-tactic-classifier",
  "model_version": "0.1",
  "inference_time_ms": 12
}
```

> The brief states 0.944 for this case. The formula actually yields
> `0.405 + 0.400 + 0.1365 = 0.9415 → 0.942`; the brief's figure is an arithmetic
> slip. The implementation follows the formula.

### 4.3 Playbook endpoints

```
POST /api/incidents/{incident_id}/playbook/generate
GET  /api/incidents/{incident_id}/playbook
```

`generate` returns the same payload as `/analyze` and increments the version.
`GET` returns the latest **stored** playbook with its `response_actions` rows.

### 4.4 Human-in-the-loop approval

```
PATCH /api/incidents/{incident_id}/playbook/actions/{action_id}
```

```json
{ "execution_status": "APPROVED", "note": "Confirmed malicious" }
```

Valid statuses: `PENDING`, `APPROVED`, `REJECTED`, `SKIPPED`, `COMPLETED`.
Anything else returns `422`.

This records the **analyst's decision** and writes an `APPROVE_ACTION` /
`REJECT_ACTION` audit entry. It does not perform the action.

### 4.5 Action library and audit

```
GET /api/actions?tactic=Credential%20Access
GET /api/actions/tactics
GET /api/incidents/{incident_id}/audit
```

---

## 5. Authentication

```
POST /api/auth/register    {"username","email","password","role"}
POST /api/auth/login       (OAuth2 form: username, password)  -> {"access_token","token_type","expires_in"}
GET  /api/auth/me
```

Passwords: minimum 8 characters, must mix letters and numbers, stored as
bcrypt hashes (cost 12). Tokens are HS256 JWTs with a UTC `exp`.

`409` duplicate username/email · `422` weak password or bad role · `401` bad
credentials or token.

---

## 6. Error format

```json
{ "detail": "Incident 'INC-999' not found" }
```

| Status | Meaning |
|---|---|
| 400 | Malformed request |
| 401 | Missing/invalid/expired token, or bad credentials |
| 403 | Authenticated but insufficient role, or inactive account |
| 404 | Resource not found |
| 409 | Duplicate `incident_id` / `asset_id` / username / email |
| 422 | Validation or business-rule failure (includes Pydantic errors) |

---

## 7. End-to-end sequence

```bash
# 1. Analyst authenticates
TOKEN=$(curl -s -X POST localhost:8000/api/auth/login \
  -d "username=analyst&password=Passw0rd123" | jq -r .access_token)
AUTH="Authorization: Bearer $TOKEN"

# 2. Aman supplies asset criticality
curl -X POST localhost:8000/api/assets -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"asset_id":"DC-01","hostname":"DC-01","asset_type":"Domain Controller","criticality":4}'

# 3. Create the incident
curl -X POST localhost:8000/api/incidents -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"incident_id":"INC-001","title":"Suspicious logons on DC-01","asset_id":1}'

# 4. Sarthak ingests normalised events
curl -X POST localhost:8000/api/events/bulk -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"events":[{"incident_id":1,"event_id":"evt-1","technique_id":"T1003","tactic":"Credential Access"}]}'

# 5. Adaptive analysis
curl -X POST localhost:8000/api/incidents/INC-001/analyze -H "$AUTH"

# 6. Analyst approves a recommended action
curl -X PATCH localhost:8000/api/incidents/INC-001/playbook/actions/1 -H "$AUTH" \
  -H "Content-Type: application/json" \
  -d '{"execution_status":"APPROVED","note":"Confirmed malicious"}'
```

---

## 8. Data the backend owns

| Table | Purpose | Owner |
|---|---|---|
| `users` | AuthN/AuthZ | Backend |
| `assets` | Asset + criticality | Backend (populated by Aman) |
| `incidents` | Investigation unit + cached analysis summary | Backend |
| `security_events` | Normalised events | Backend (populated by Sarthak) |
| `predictions` | Prediction history per incident | Backend (populated by Omprasad) |
| `playbooks` | Versioned playbooks | Backend |
| `response_actions` | Ranked actions + approval state | Backend |
| `audit_logs` | Who did what, when | Backend |

---

## 9. Dashboard surface (brief sections 5-12)

Endpoints consumed by the SOC frontend. All require a bearer token.

### 9.1 Overview

```
GET /api/statistics
```

Returns live counters computed from the database:
`active_incidents`, `critical/high/medium/low_incidents`, `total_incidents`,
`analyzed_incidents`, `active_assets`, `assets_under_investigation`,
`average_confidence`, `adaptive_response_rate`, `tactic_distribution`,
`severity_distribution`.

### 9.2 Analytics

```
GET /api/analytics
```

Reads the artefacts produced by `ml/train_random_forest.py` from `results/`
(model metrics, classification report, confusion matrix, feature importance)
and computes a static-vs-adaptive comparison (8 tactics × 4 criticalities) by
actually running `action_ranker.rank_actions`.

### 9.3 Configuration

```
GET /api/configuration
```

`priority_weights`, `risk_ranges`, `asset_criticality_mapping`, `tactic_risk`
per supported tactic, `tactic_ids`, `static_playbooks`, `prediction_backend`.

### 9.4 Scenarios

```
GET  /api/scenarios
GET  /api/scenarios/{scenario_id}   # accepts S1 / s01 / S01
POST /api/scenarios/{scenario_id}/run
```

`run` seeds the scenario asset, creates/loads the incident, ingests its events
(technique labels enriched from `data/demo_events.csv`) and runs the exact same
pipeline as `POST /api/incidents/{id}/analyze`. Idempotent — re-running an
analyzed scenario returns its existing investigation. Response is the canonical
`InvestigationResponse`.

### 9.5 Investigation view

```
GET /api/incidents/{incident_id}/investigation
GET /api/playbooks/{incident_id}
```

One canonical object: prediction + confidence, tactic risk, priority score,
severity (from the priority engine — never a dataset label), asset, event
timeline, `static_playbook`, `adaptive_playbook` (with `execution_status` for
the approval UI), `reasoning`, `explanation`, `top_predictions`, model meta.

### 9.6 Stateless prediction

```
POST /api/predict
```

```json
{
  "incident_id": "PRED-1",
  "events": [
    { "event_type": "process_creation", "asset_id": "WS-01",
      "user": "CORP\\jdoe", "process": "powershell.exe",
      "command": "powershell.exe -enc <...>" }
  ]
}
```

Dataset-shaped input (Module 1 field names) mapped onto the provider contract
and run through the configured prediction backend. Nothing is persisted.

### 9.7 Incident list filters

```
GET /api/incidents?severity=Critical&tactic=Credential%20Access&status_filter=NEW
```

`severity` matches the engine risk level (case-insensitive) or the stored
severity column; `tactic` matches the predicted tactic; `status_filter` and
`risk_level` are exact matches.

### 9.8 Evidence log upload

```
POST /api/evidence/analyze        (multipart/form-data, analyst role)
```

Fields: `file` (required — csv / tsv / json / jsonl / ndjson / txt / log),
`incident_id`, `title`, `asset_id` (all optional).

The file is parsed into dataset-shaped events (host → asset, `user`, `process`,
`command`, `source_ip`, `destination_ip`, `technique`, `tactic`), the target
asset is resolved (named → matched by event host → created ad hoc at MEDIUM
criticality), events are ingested, and the **same pipeline as any other
incident** runs: model prediction → priority score → static SOP & adaptive
playbook. The response is the canonical `InvestigationResponse` above, with the
events now persisted as a real incident (ids autogenerated as `EV-<TS>-<rand>`
unless supplied). Uploads are limited to 5 MB and 2000 events; parsing
failures return `422 Unprocessable Entity` with a human-readable detail.