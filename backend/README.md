# Adaptive Incident Response Playbook Generation

**Using MITRE ATT&CK Tactic Prediction and Asset Criticality**

An academic PBL project backend that turns a predicted MITRE ATT&CK tactic, the
affected asset's criticality, and the model's confidence into a **prioritised,
ranked response playbook for human review**.

> **Scope statement.** This is a research prototype. It does **not** perform
> autonomous incident response and is not enterprise-grade IR automation. It
> computes priorities and explains recommendations; a human analyst approves
> anything irreversible. No endpoint executes a response action.

---

## 1. Purpose

SOC analysts face more alerts than time allows. Triage order matters, and the
most useful signal is usually a combination of *how dangerous the technique is*,
*how valuable the affected asset is*, and *how sure the model is*.

This backend formalises that combination:

```
Predicted ATT&CK Tactic + Asset Criticality + Model Confidence
        -> Adaptive Response Priority
        -> Dynamically Ranked Playbook
        -> Analyst Approval
```

The central research claim is **adaptivity**: the same predicted tactic produces
a *different action ordering* on a domain controller than on a workstation. That
behaviour is enforced in code and proven by tests.

### Ownership

| Person | Area |
|---|---|
| Sarthak Anand | Attack simulation, security-event dataset & pipeline |
| Omprasad Tilak | ML model, ATT&CK tactic prediction |
| Aman Gupta | Asset criticality, decision intelligence |
| Shreyash (me) | **Backend, priority engine, ranking, playbooks, HITL** |

---

## 2. Architecture

### 2.1 Request flow

```
Security Event  ─┐
Asset Criticality├─> Incident ─> Prediction ─> Tactic Risk
                 │                              │
                 │                              ▼
                 └────────────────────>  Priority Score + Risk Level
                                                │
                                                ▼
                                        Action Ranking
                                                │
                                                ▼
                                       Adaptive Playbook
                                                │
                                                ▼
                                       Analyst Review / Approval
                                                │
                                                ▼
                                          Dashboard / API
```

### 2.2 Layered structure

Clean architecture: dependencies point inward. Routes never contain business
logic; services never import FastAPI.

```
app/
├── main.py                  FastAPI app, CORS, lifespan
├── config.py                Pydantic Settings (env-driven)
├── logging_config.py        structlog JSON logging + redaction
│
├── api/                     HTTP layer — validate, delegate, translate
│   ├── router.py            Route aggregation
│   ├── auth.py              register / login / me
│   ├── incidents.py         incident CRUD
│   ├── incident_subresources.py  nested events timeline + audit
│   ├── events.py            event ingestion (single + bulk)
│   ├── assets.py            asset + criticality CRUD
│   ├── predictions.py       tactic prediction
│   ├── analysis.py          /analyze  (core pipeline)
│   ├── playbooks.py         playbook + approval endpoints
│   ├── actions.py           action library
│   └── health.py            liveness probe
│
├── schemas/                 Pydantic v2 request/response contracts
├── models/                  SQLAlchemy 2.x ORM models
├── services/                Business logic (framework-agnostic)
│   ├── analysis_service.py      orchestrates the pipeline
│   ├── priority_engine.py       priority formula + risk bands
│   ├── action_ranker.py         adaptive action ordering
│   ├── playbook_generator.py    pure, deterministic playbook builder
│   ├── prediction_provider.py   ML seam (Mock / ML)
│   ├── prediction_service.py    provider factory + persistence
│   ├── playbook_service.py      playbook read + approval state
│   ├── auth_service.py          users, hashing, login
│   ├── incident_service.py  asset_service.py  event_service.py
│   └── audit_service.py        audit trail
│
├── core/                    security, dependencies, RBAC, constants
├── db/                      engine, session, declarative base
└── data/                    tactic_risk.json, response_actions.json
```

### 2.3 Design decisions

**Prediction is an abstraction, not a dependency.** Everything downstream
depends on `BasePredictionService`, never on a concrete model. `MockPredictionService`
satisfies it today; `MLPredictionService` is the documented slot for the real
model.

**The playbook generator is a pure function.** No clock, no randomness, no I/O —
identical input always yields identical output, which is what makes the adaptive
ordering directly assertable in tests.

**Human-in-the-loop is a data property, not a comment.** Every action carries
`requires_approval`, persisted per action, enforced for destructive operations,
and recorded in the audit trail when an analyst decides.

---

## 3. Installation

Requires **Python 3.12+**.

```bash
cd backend

# Windows
py -3.12 -m venv .venv
.venv\Scripts\activate

# macOS / Linux
python3.12 -m venv .venv
source .venv/bin/activate

pip install --upgrade pip
pip install -r requirements.txt
```

---

## 4. Environment variables

Copy the template and edit it:

```bash
cp .env.example .env          # macOS / Linux
copy .env.example .env        # Windows
```

| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | `sqlite:///./incident_response.db` | SQLAlchemy URL. PostgreSQL in deployment. |
| `SECRET_KEY` | dev placeholder | JWT signing key. **Replace before deploying.** |
| `ALGORITHM` | `HS256` | JWT algorithm. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `30` | Token lifetime. |
| `ALLOWED_ORIGINS` | localhost:3000, localhost:5173 | Comma-separated CORS origins. |
| `ENVIRONMENT` | `development` | Runtime environment label. |
| `LOG_LEVEL` | `INFO` | Logging verbosity. |
| `API_PREFIX` | `/api` | Route prefix. |
| `PREDICTION_BACKEND` | `mock` | `mock` or `ml`. |
| `ML_SERVICE_URL` | *(empty)* | ML inference endpoint (future). |
| `ML_MODEL_PATH` | *(empty)* | Optional path to `random_forest_tactic_model.joblib`. Absolute paths and repo-root-relative paths both work (relative values are also resolved against the repo root, so the model can live outside `backend/`). |

Generate a strong key:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

No secrets are hardcoded. Database URLs are credential-stripped before logging.

---

## 5. Database setup

### 5.1 SQLite (no Docker)

Quickest start — creates the schema, seeds demo users + dataset assets, and runs
the ten demonstration scenarios end to end:

```bash
py -m app.db.seed --scenarios
```

Manual equivalent:

```bash
# Alembic (recommended, matches deployment)
alembic upgrade head

# or create tables straight from the ORM for a quick local start
python -m app.db.init_db
```

### 5.2 PostgreSQL via Docker

```bash
docker compose up -d db
```

The `db` service exposes `5432` with database `incident_response`.

### 5.3 PostgreSQL without Docker

```sql
CREATE DATABASE incident_response;
```

Then set `DATABASE_URL` in `.env`:

```env
DATABASE_URL=postgresql+psycopg://user:password@localhost:5432/incident_response
```

Apply migrations:

```bash
alembic upgrade head
```

### 5.4 Creating migrations

```bash
alembic revision --autogenerate -m "describe the change"
alembic upgrade head
```

---

## 6. Running the backend

### 6.1 Local (SQLite)

```bash
uvicorn app.main:app --reload --port 8000
```

### 6.2 Docker Compose (PostgreSQL + backend)

```bash
docker compose up --build
```

This runs migrations automatically, then starts Uvicorn.

### 6.3 Verify

| URL | What |
|---|---|
| <http://localhost:8000/api/health> | Liveness probe |
| <http://localhost:8000/docs> | Interactive Swagger UI |
| <http://localhost:8000/redoc> | ReDoc |

---

## 7. API endpoints

Base path `/api`.

### Auth
| Method | Path | Role |
|---|---|---|
| POST | `/api/auth/register` | public |
| POST | `/api/auth/login` | public |
| GET | `/api/auth/me` | any |

### Incidents
| Method | Path | Role |
|---|---|---|
| POST | `/api/incidents` | admin, analyst |
| GET | `/api/incidents` | any |
| GET | `/api/incidents/{incident_id}` | any |
| PATCH | `/api/incidents/{incident_id}` | admin, analyst |
| GET | `/api/incidents/{incident_id}/events` | any |
| GET | `/api/incidents/{incident_id}/audit` | any |

### Events
| Method | Path | Role |
|---|---|---|
| POST | `/api/events` | admin, analyst |
| POST | `/api/events/bulk` | admin, analyst |

### Assets
| Method | Path | Role |
|---|---|---|
| POST | `/api/assets` | admin, analyst |
| GET | `/api/assets` | any |
| GET | `/api/assets/{asset_id}` | any |
| PATCH | `/api/assets/{asset_id}` | admin, analyst |

### Predictions
| Method | Path | Role |
|---|---|---|
| POST | `/api/incidents/{incident_id}/predict` | admin, analyst |
| GET | `/api/incidents/{incident_id}/predictions` | any |

### Analysis and playbooks
| Method | Path | Role |
|---|---|---|
| **POST** | **`/api/incidents/{incident_id}/analyze`** | admin, analyst |
| POST | `/api/incidents/{incident_id}/playbook/generate` | admin, analyst |
| GET | `/api/incidents/{incident_id}/playbook` | any |
| PATCH | `/api/incidents/{incident_id}/playbook/actions/{action_id}` | admin, analyst |

### Library
| Method | Path | Role |
|---|---|---|
| GET | `/api/actions` | any |
| GET | `/api/actions/tactics` | any |
| GET | `/api/health` | public |

---

## 8. Authentication

```bash
# Register
curl -X POST localhost:8000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"analyst","email":"analyst@example.com","password":"Passw0rd123","role":"analyst"}'

# Login -> token
curl -X POST localhost:8000/api/auth/login \
  -d "username=analyst&password=Passw0rd123"
# {"access_token":"eyJ...","token_type":"bearer","expires_in":30}

# Use it
curl localhost:8000/api/auth/me -H "Authorization: Bearer $TOKEN"
```

**Security properties**

- Passwords hashed with **bcrypt** (cost 12). Plaintext is never stored or logged.
- Password policy: ≥ 8 characters, letters + numbers. bcrypt's 72-byte limit is enforced, not silently truncated.
- JWT: HS256, UTC `exp`, configurable lifetime.
- Unknown usernames trigger a dummy hash comparison so response timing does not reveal which accounts exist.
- **RBAC**: `admin` / `analyst` / `viewer`. Viewers can read but cannot create, mutate, or analyze.
- All queries go through the SQLAlchemy ORM with bound parameters — no string-built SQL.
- structlog emits JSON; a redaction filter strips password/token/API-key fields from both log events and log records.
- Deactivated users are rejected even with a valid token.
- Failures never echo credentials or tokens.

> Registered in `.gitignore`. `CORS` origins come from the environment.

---

## 9. Priority formula

```
Priority Score = 0.45 × Tactic Risk
               + 0.40 × Asset Criticality (normalised)
               + 0.15 × Prediction Confidence
```

All three terms are normalised to 0–1. Weights live in
`app/core/constants.py::DEFAULT_PRIORITY_WEIGHTS` and are validated to sum to
`1.0`; `calculate_priority_score(weights=...)` accepts overrides for experiments.

### Tactic risk — `app/data/tactic_risk.json`

| Tactic | Risk |
|---|---|
| Execution | 0.65 |
| Credential Access | 0.90 |
| Discovery | 0.45 |
| Lateral Movement | 0.85 |
| Collection | 0.70 |
| Impact | 1.00 |

> **These are experimental prototype parameters, not universal cybersecurity
> risk values.** They encode this project's assumptions and are meant to be
> tuned. Edit the JSON file — no code change required.

### Asset criticality

| Criticality | Label | Normalised |
|---|---|---|
| 1 | LOW | 0.25 |
| 2 | MEDIUM | 0.50 |
| 3 | HIGH | 0.75 |
| 4 | CRITICAL | 1.00 |

### Risk classification

| Score | Level |
|---|---|
| 0.00–0.29 | LOW |
| 0.30–0.49 | MEDIUM |
| 0.50–0.74 | HIGH |
| 0.75–1.00 | CRITICAL |

Scores are rounded to 3 decimals.

### Worked example

Tactic `Credential Access` (risk 0.90) on a CRITICAL asset (4 → 1.00) at
confidence 0.91:

```
0.45 × 0.90  = 0.4050
0.40 × 1.00  = 0.4000
0.15 × 0.91  = 0.1365
                ------
                0.9415  ->  0.942   =>  CRITICAL
```

> The project brief states `0.944` here. The formula yields `0.9415 → 0.942`;
> the brief's figure is an arithmetic slip. The code implements the formula, and
> `test_credential_access_critical_asset_reference_case` documents the
> discrepancy.

---

## 10. Playbook generation

```python
generate_playbook(predicted_tactic, confidence, asset, incident) -> dict
```

Pure and deterministic: identical input always produces identical output, so
results are directly assertable. Timestamps are applied by the persistence
layer, not the generator.

Ranking depends on: predicted tactic · asset criticality · prediction confidence
· priority score · action severity · priority · approval requirement.

Actions are grouped into three categories — `evidence`, `containment`,
`escalation` — and their precedence depends on context:

| Context | Order |
|---|---|
| Criticality 3–4 | containment → evidence → escalation |
| Criticality 2 | evidence → containment → escalation |
| Criticality 1 | evidence → escalation → containment |
| **Any** criticality, confidence < 0.60 | evidence → escalation → containment |

Within `evidence`, steps run cheapest-first: collect → review → investigate.

**The same tactic, different ordering:**

```
Credential Access + LOW criticality (WS-01)     Credential Access + CRITICAL (DC-01)
1. Collect authentication logs                 1. Revoke suspicious sessions
2. Review suspicious account activity          2. Disable compromised account
3. Search for credential-related indicators    3. Collect authentication logs
4. Escalate to SOC lead                        4. Review suspicious account activity
5. Revoke suspicious sessions                  5. Search for credential-related indicators
6. Disable compromised account                 6. Escalate to SOC lead
```

### Human-in-the-loop rules

1. High confidence + critical asset → urgent recommendation, approval required.
2. Low confidence (< 0.60) → evidence collection and analyst review first; containment is deferred regardless of asset criticality.
3. Irreversible or high-impact actions **always** require approval.
4. Safe evidence-collection actions do not.

The action library contains **no destructive or dangerous automatic actions** —
only investigation, evidence preservation, and approval-gated containment.

---

## 11. Mock ML integration

The mock provider (`app/services/prediction_provider.py`) returns a fixed,
deterministic result so the whole pipeline is testable before the model exists:

```json
{
  "incident_id": "INC-001",
  "predicted_tactic": "Credential Access",
  "confidence": 0.91,
  "top_predictions": [{ "tactic": "Credential Access", "confidence": 0.91 }],
  "model_name": "mock-tactic-classifier",
  "model_version": "0.1",
  "inference_time_ms": 12
}
```

It is deterministic by design (no randomness), so API tests are reproducible.

---

## 12. ML integration (implemented)

`PREDICTION_BACKEND=ml` selects `MLPredictionService`
(`app/services/prediction_provider.py`), which runs the repository's trained
Random Forest in-process:

1. Loads `models/random_forest_tactic_model.joblib` lazily on the first
   prediction (train it with `py ml/train_random_forest.py`).
2. Builds the sequence features from the incident's raw events with
   `app/services/ml_feature_builder.py` — the same feature engineering as
   `scripts/preprocessing.py`, using `data/encoders.json` for categorical
   encoding, so live events and `data/sequences.csv` encode identically.
3. Returns a `TacticPrediction`; everything downstream (priority engine,
   action ranker, playbook generator, audit log) is unchanged.

Setup:

```bash
pip install -r requirements.txt        # includes pandas / scikit-learn / joblib
py ml/train_random_forest.py           # from the repository root
PREDICTION_BACKEND=ml uvicorn app.main:app --reload --port 8000
```

Optional: `ML_MODEL_PATH=<path>` overrides the default model location.

Expected ML response contract:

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

Confidence is validated to `0.0–1.0`. Predictions are stored per incident, so
multiple model versions can be compared later.

---

## 13. Testing

```bash
pytest                      # whole suite
pytest -v                   # verbose
pytest tests/test_priority_engine.py
pytest -k adaptive          # by keyword
```

**254 tests, all passing.** Coverage:

| File | Focus |
|---|---|
| `test_priority_engine.py` | formula, weights, normalisation, risk bands, determinism |
| `test_action_ranker.py` | category classification, precedence per criticality, confidence sensitivity |
| `test_playbook_generator.py` | determinism, structure, safety rules |
| `test_incidents.py` | incidents, assets, events, `/analyze`, approvals, audit |
| `test_auth.py` | registration, login, JWT, RBAC, secret hygiene |
| `test_prediction_service.py` | provider contract and ML decoupling |
| `test_ml_end_to_end.py` | feature parity vs `data/sequences.csv`, real model through `/analyze` |
| `test_model_artefacts.py` | dynamic model path resolution (artefact outside `backend/`) |
| `test_dashboard_api.py` | statistics, analytics, configuration, scenarios, predict, investigation, filters, RBAC |
| `test_evidence_upload.py` | evidence/log upload: parsing, asset matching, playbooks, RBAC |
| `test_health.py` | health and OpenAPI schema |

**The key research test** — same tactic, different criticality, different order:

```python
def test_same_tactic_different_criticality_yields_different_action_order():
    assert order_for(LOW_ASSET) != order_for(CRITICAL_ASSET)
    assert set(order_for(LOW_ASSET)) == set(order_for(CRITICAL_ASSET))
```

Also covered: Credential Access + low criticality · Credential Access + critical
asset · low confidence · high confidence · critical-asset approval requirements ·
`/analyze` end to end.

Tests run on an isolated in-memory SQLite database, so they are independent of
your local `.env` and can run in any order.

---

## 14. Example requests and responses

### 14.1 Setup

```bash
BASE=http://localhost:8000/api

TOKEN=$(curl -s -X POST $BASE/auth/login \
  -d "username=analyst&password=Passw0rd123" | jq -r .access_token)
AUTH="Authorization: Bearer $TOKEN"
JSON="Content-Type: application/json"
```

### 14.2 Register an asset

```bash
curl -X POST $BASE/assets -H "$AUTH" -H "$JSON" -d '{
  "asset_id": "DC-01",
  "hostname": "DC-01",
  "asset_type": "Domain Controller",
  "business_role": "Active Directory",
  "criticality": 4
}'
```

```json
{
  "id": 1,
  "asset_id": "DC-01",
  "hostname": "DC-01",
  "asset_type": "Domain Controller",
  "business_role": "Active Directory",
  "criticality": 4,
  "criticality_normalized": 1.0,
  "is_active": true,
  "created_at": "2026-01-15T10:00:00Z",
  "updated_at": "2026-01-15T10:00:00Z"
}
```

### 14.3 Create an incident

```bash
curl -X POST $BASE/incidents -H "$AUTH" -H "$JSON" -d '{
  "incident_id": "INC-001",
  "title": "Suspicious authentication activity on DC-01",
  "description": "Multiple failed logons followed by successful access.",
  "severity": "HIGH",
  "asset_id": 1
}'
```

### 14.4 Ingest events

```bash
curl -X POST $BASE/events/bulk -H "$AUTH" -H "$JSON" -d '{
  "events": [
    { "incident_id": 1, "event_id": "evt-1", "timestamp": "2026-01-15T10:30:00Z",
      "host": "DC-01", "technique_id": "T1003", "tactic": "Credential Access" }
  ]
}'
```

### 14.5 Core endpoint — `/analyze`

**Postman:** `POST {{base_url}}/api/incidents/INC-001/analyze`, header
`Authorization: Bearer {{token}}`, empty body.

```bash
curl -X POST $BASE/incidents/INC-001/analyze -H "$AUTH"
```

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
    },
    {
      "rank": 2,
      "action": "Disable compromised account",
      "description": "Temporarily disable potentially compromised accounts",
      "priority": "CRITICAL",
      "severity": "high",
      "category": "containment",
      "reason": "Prevents further account misuse associated with Credential Access. Asset criticality is 4/4 (critical). Model confidence is 0.91 for the predicted tactic. This action requires analyst approval because it is irreversible or high-impact.",
      "requires_approval": true
    },
    {
      "rank": 3,
      "action": "Collect authentication logs",
      "description": "Collect authentication and session logs from affected hosts",
      "priority": "HIGH",
      "severity": "medium",
      "category": "evidence",
      "reason": "Collects or reviews evidence relevant to Credential Access. Asset criticality is 4/4 (critical). Model confidence is 0.91 for the predicted tactic. This is a safe evidence-collection step and needs no approval.",
      "requires_approval": false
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

Side effects: stores a prediction, creates playbook version 1 with its ranked
actions, updates the incident summary (`TRIAGED`), and writes an
`ANALYZE_INCIDENT` audit entry.

### 14.6 Approve an action

```bash
curl -X PATCH $BASE/incidents/INC-001/playbook/actions/1 \
  -H "$AUTH" -H "$JSON" \
  -d '{"execution_status":"APPROVED","note":"Confirmed malicious"}'
```

### 14.7 Read the audit trail

```bash
curl $BASE/incidents/INC-001/audit -H "$AUTH"
```

```json
{
  "total": 3,
  "entries": [
    { "id": 3, "user_id": 1, "incident_id": 1, "action": "APPROVE_ACTION",
      "details": "action_id=1, action='Revoke suspicious sessions', status=APPROVED",
      "timestamp": "2026-01-15T10:05:00Z" },
    { "id": 2, "user_id": 1, "incident_id": 1, "action": "ANALYZE_INCIDENT",
      "details": "tactic=Credential Access, confidence=0.91, priority=0.942, risk=CRITICAL",
      "timestamp": "2026-01-15T10:04:00Z" },
    { "id": 1, "user_id": 1, "incident_id": 1, "action": "CREATE_INCIDENT",
      "details": "incident_id=INC-001, status=NEW",
      "timestamp": "2026-01-15T10:03:00Z" }
  ]
}
```

---

## 15. Dashboard API surface (brief sections 5-12)

Endpoints the SOC dashboard is built on. All require a bearer token except
login/register/health.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/statistics` | Overview counters + tactic/severity distributions |
| GET | `/api/analytics` | Model metrics, confusion matrix, feature importance, static-vs-adaptive comparison |
| GET | `/api/configuration` | Priority weights, tactic risk table, risk ranges, static SOPs |
| GET | `/api/scenarios` | List the ten demonstration scenarios |
| GET | `/api/scenarios/{id}` | One scenario with its event sequence (id accepts `S1`/`S01`) |
| POST | `/api/scenarios/{id}/run` | Execute a scenario through the full pipeline |
| GET | `/api/incidents/{id}/investigation` | Canonical investigation view (prediction, priority, asset, timeline, static/adaptive playbooks, reasoning) |
| GET | `/api/playbooks/{id}` | Static-vs-adaptive comparison for one incident |
| POST | `/api/predict` | Stateless tactic prediction from dataset-shaped events |
| GET | `/api/incidents` | List with filters: `severity`, `tactic`, `status_filter`, `risk_level` |

The investigation and playbook payloads are produced by
`services/investigation_service.py` and always reflect actual engine output —
severity comes from the priority engine's risk classification, never from a
dataset label.

Scenarios live in `services/scenario_service.py`: they are loaded from
`../data/demo_incidents.json`, enriched with ground-truth technique labels from
`../data/demo_events.csv`, and run through the exact same `analysis_service`
pipeline as manually created incidents. Running one is idempotent.

---

## 16. TODOs owned by other members

### Omprasad — ML
- [ ] Implement `MLPredictionService.predict()` (currently raises `NotImplementedError`).
- [ ] Provide the inference endpoint URL for `ML_SERVICE_URL`.
- [ ] Confirm confidence calibration is on a 0–1 scale.
- [ ] Advise whether `top_predictions` should be persisted for research comparison.

### Sarthak — Event pipeline
- [ ] Finalise the normalised event field list.
- [ ] Confirm timezone handling — events are stored as UTC.
- [ ] Confirm `technique_id` granularity (`T1003` vs `T1003.001`).
- [ ] Decide on ingestion volume; bulk endpoint is all-or-nothing per batch.

### Aman — Asset criticality
- [ ] Confirm the criticality rubric backing the 1–4 scale.
- [ ] Confirm whether `criticality_normalized` should ever differ from the fixed mapping.
- [ ] Advise whether to add a business-impact dimension later.

### Shreyash (me) — next
- [x] Dashboard API surface: statistics, analytics, configuration, scenarios, investigation.
- [x] Scenario Simulator running the ten demo scenarios through the real pipeline.
- [ ] Export playbook as PDF/Markdown for shift handovers.
- [ ] Rate limiting and refresh tokens if the prototype graduates beyond coursework.

---

## 17. Limitations

- Tactic risk values are **prototype assumptions**, not validated risk scores.
- Weights (0.45/0.40/0.15) are unvalidated defaults for the experiments.
- The default `PREDICTION_BACKEND=mock` returns a fixed result; switch to `ml` (and train the model) for real inference.
- No automatic action execution — by design.
- The action library is static JSON; it does not learn from analyst feedback.
- SQLite fallback is for development; PostgreSQL is expected for concurrent use.
- Registration is open, which suits a coursework prototype but not production.

---

## 18. Project layout

```
backend/
├── app/
│   ├── main.py  config.py  logging_config.py
│   ├── api/         auth incidents incident_subresources events assets
│   │                predictions analysis playbooks actions health router
│   │                predict scenarios statistics analytics configuration
│   ├── models/      user incident event asset prediction playbook
│   │                response_action audit_log
│   ├── schemas/     auth incident event asset prediction playbook dashboard
│   │                response_action audit_log
│   ├── services/    auth incident event asset prediction prediction_provider
│   │                ml_feature_builder priority_engine action_ranker
│   │                static_playbook reasoning playbook_generator
│   │                playbook_service analysis_service scenario_service
│   │                investigation_service statistics_service analytics_service audit
│   ├── core/        security dependencies rbac constants
│   ├── db/          database base init_db seed
│   └── data/        tactic_risk.json  response_actions.json
├── tests/           test_health test_priority_engine test_playbook_generator
│                    test_action_ranker test_incidents test_auth
│                    test_prediction_service test_ml_end_to_end
│                    test_dashboard_api conftest
├── alembic/         env.py script.py.mako versions/ (incl. add_scenario_id)
├── docs/            API_CONTRACT.md
├── docker-compose.yml  Dockerfile
├── requirements.txt  pytest.ini  alembic.ini
├── .env.example  .gitignore
└── README.md
```