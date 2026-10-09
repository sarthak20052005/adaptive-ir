# 🛡️ NEXUS IR — Adaptive Incident Response Platform

<div align="center">

<img src="./assets/banner.png" alt="NEXUS IR — Adaptive Incident Response Platform" width="100%">

### AI-Powered Adaptive Incident Response Using MITRE ATT&CK

**Predict adversary tactics. Prioritize incidents intelligently. Generate context-aware incident response playbooks.**

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-000000?style=flat-square&logo=flask&logoColor=white)
![Machine Learning](https://img.shields.io/badge/ML-Random%20Forest-8A2BE2?style=flat-square)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=flat-square&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=flat-square&logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=flat-square&logo=javascript&logoColor=black)
![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red?style=flat-square)
![Status](https://img.shields.io/badge/Status-Academic%20Project-8A2BE2?style=flat-square)

</div>

---

## 🎯 About the Project

**NEXUS IR** is an adaptive incident response platform designed to assist security analysts in understanding security events, predicting likely MITRE ATT&CK tactics, prioritizing incidents based on contextual risk, and generating relevant incident response playbooks.

Traditional incident response workflows often depend on static severity levels and predefined response procedures. However, the appropriate response to a security event can vary depending on the predicted adversary behavior, the importance of the affected asset, and the confidence of the prediction.

NEXUS IR addresses this challenge by combining machine learning, asset criticality assessment, risk-based prioritization, and adaptive playbook generation in a unified platform.

### Core objectives

- Predict likely MITRE ATT&CK tactics using a Python-based Random Forest model.
- Estimate prediction confidence to support analyst decision-making.
- Evaluate incident priority using tactic risk and asset criticality.
- Generate context-aware incident response playbooks.
- Present incident details and recommendations through a web dashboard.
- Keep response actions subject to analyst review and approval.

> **Project principle:** Intelligent recommendations, contextual prioritization, and human-approved incident response.

---

## ✨ Key Features

### 🧠 1. Machine Learning Tactic Prediction

The prediction engine uses a **Random Forest classifier** to predict the likely MITRE ATT&CK tactic associated with an input security event.

The model can be trained and evaluated using labeled security-event data.

Potential output fields include:

- Predicted tactic
- Model prediction confidence
- Input event details
- Prediction status

Example output:

```json
{
  "predicted_tactic": "Credential Access",
  "confidence": 0.91
}
```

*Illustrative output only; actual predictions depend on the trained model and input data.*

### 🎯 2. MITRE ATT&CK Alignment

The platform organizes security events and response recommendations around the MITRE ATT&CK framework.

Example tactic categories for the demonstration environment include:

- Execution
- Credential Access
- Discovery
- Lateral Movement
- Collection
- Exfiltration
- Impact

This mapping helps analysts connect detected activity with recognizable adversary behavior and choose more relevant response procedures.

### 🏢 3. Asset Criticality Assessment

Not all assets have the same business importance.

NEXUS IR incorporates an asset criticality component to account for the importance and sensitivity of the affected system.

Potential asset attributes include:

- Asset identifier and name
- Asset type
- Business criticality
- Data sensitivity
- Associated incident

Criticality values should be normalized to a consistent scale before they are used in the priority calculation.

### ⚖️ 4. Adaptive Incident Priority Engine

The priority engine combines predicted tactic risk, asset criticality, and prediction confidence into a normalized priority score.

The proposed scoring model is:

\[
P = 0.45R + 0.40A + 0.15C
\]

Where:

- \(P\) = Overall priority score
- \(R\) = Normalized tactic risk
- \(A\) = Normalized asset criticality
- \(C\) = Model prediction confidence

All three inputs are normalized between 0 and 1.

The resulting score can be converted into priority categories, such as Low, Medium, High, and Critical, using configurable thresholds.

**Important:** The weights are the proposed project configuration, not independently validated risk coefficients. They should be evaluated against test scenarios and adjusted if necessary.

### 📋 5. Adaptive Incident Response Playbooks

The platform selects or generates response recommendations based on incident context.

A playbook may include:

- Incident summary
- Predicted MITRE ATT&CK tactic
- Priority and severity
- Affected asset information
- Recommended investigation steps
- Containment recommendations
- Eradication and recovery guidance
- Evidence preservation steps
- Analyst review checklist

The objective is to make response guidance more relevant to the incident instead of relying exclusively on a single static procedure.

### 📊 6. Security Operations Dashboard

The frontend uses standard HTML, CSS, and JavaScript to provide a browser-based analyst interface.

The dashboard can be organized around:

- Incident overview
- Incident priority distribution
- Predicted tactic distribution
- Incident investigation details
- Asset criticality
- Recommended playbooks
- Incident history and statistics

Dashboard widgets should reflect actual backend data once API integration is complete.

### 🧪 7. Scenario-Based Evaluation

The project can use a collection of labeled security scenarios to evaluate prediction and response workflows.

Example scenario categories include:

| Scenario | Example activity |
|---|---|
| Execution | Suspicious process execution |
| Credential Access | Possible credential dumping |
| Discovery | System or account enumeration |
| Lateral Movement | Suspicious remote access |
| Collection | Sensitive file collection |
| Exfiltration | Potential outbound data transfer |
| Impact | Destructive or disruptive activity |

These are demonstration categories, not claims that the platform independently detects every listed activity.

---

## 🏗️ System Architecture

```text
        Security Event / Test Scenario
                    |
                    v
        Event Preprocessing
                    |
                    v
       Random Forest Prediction Engine
                    |
          +---------+---------+
          |                   |
          v                   v
    Predicted Tactic     Confidence Score
          |                   |
          +---------+---------+
                    |
                    v
        Tactic Risk Assessment
                    |
                    v
          Asset Criticality
                    |
                    v
        Adaptive Priority Engine
                    |
                    v
         Incident Severity Score
                    |
                    v
       Adaptive Playbook Selection
                    |
                    v
          Flask REST API
                    |
                    v
      HTML / CSS / JavaScript UI
                    |
                    v
       Analyst Review and Approval
```

### Architecture overview

| Component | Responsibility |
|---|---|
| Event preprocessing | Prepares input data for the prediction model |
| Random Forest model | Predicts a likely MITRE ATT&CK tactic |
| Confidence evaluation | Provides model confidence information |
| Asset assessment | Supplies asset criticality and sensitivity |
| Priority engine | Calculates contextual incident priority |
| Playbook engine | Selects relevant response recommendations |
| Flask backend | Exposes application logic through HTTP endpoints |
| Web frontend | Displays incidents, predictions, and recommendations |
| Analyst | Reviews recommendations and approves response actions |

---

## 🔄 Incident Processing Workflow

1. **Input:** A security event or demonstration scenario is submitted.
2. **Preprocessing:** Input fields are transformed into the representation expected by the trained model.
3. **Prediction:** The Random Forest classifier predicts a likely MITRE ATT&CK tactic.
4. **Confidence:** The prediction engine produces a confidence estimate, where supported by the model.
5. **Risk assessment:** The system obtains tactic risk and affected-asset criticality.
6. **Prioritization:** The adaptive engine calculates the incident priority score.
7. **Playbook selection:** The system selects appropriate response guidance based on the incident context.
8. **Presentation:** Flask returns the result to the frontend for display.
9. **Analyst review:** A security analyst validates the recommendation before any operational response.

---

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python | Machine learning and application logic |
| scikit-learn | Random Forest classification and model evaluation |
| pandas | Tabular data preprocessing, if used |
| NumPy | Numerical processing, if used |
| Flask | Backend API and application routing |
| HTML5 | Frontend structure |
| CSS3 | Layout, styling, and dashboard design |
| JavaScript | API integration and frontend interactions |
| MITRE ATT&CK | Adversary tactic taxonomy and mapping |
| Git and GitHub | Version control and project collaboration |

*The optional libraries listed above should be retained in the README only if they are actually part of your implementation.*

---

## 🗂️ Project Structure

An example structure for the Python + Flask + HTML implementation is shown below. Adjust the names to match your actual repository.

```text
nexus-ir/
│
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
│
├── ml/
│   ├── train_model.py
│   ├── predict.py
│   ├── preprocessing.py
│   └── model/
│       └── random_forest_model.pkl
│
├── engine/
│   ├── priority_engine.py
│   ├── asset_criticality.py
│   └── playbook_engine.py
│
├── data/
│   └── sample_events.csv
│
├── templates/
│   ├── index.html
│   ├── incidents.html
│   ├── incident_detail.html
│   └── playbooks.html
│
├── static/
│   ├── css/
│   │   └── style.css
│   ├── js/
│   │   └── app.js
│   └── assets/
│
└── tests/
    ├── test_prediction.py
    └── test_priority.py
```

### Core files

| File | Purpose |
|---|---|
| `app.py` | Flask application entry point |
| `ml/train_model.py` | Model training workflow |
| `ml/predict.py` | Prediction interface |
| `ml/preprocessing.py` | Input preparation |
| `engine/priority_engine.py` | Incident priority calculation |
| `engine/asset_criticality.py` | Asset risk and criticality logic |
| `engine/playbook_engine.py` | Playbook selection logic |
| `templates/` | HTML templates |
| `static/css/style.css` | Dashboard styles |
| `static/js/app.js` | Frontend interactions and API calls |
| `requirements.txt` | Python dependencies |

The structure is a suggested organization. Use the actual filenames and directories from your repository when publishing.

---

## 🚀 Getting Started

### Prerequisites

Install the following before running the project:

- Python 3.10 or a compatible version supported by your dependencies
- pip
- Git
- A modern web browser

### 1. Clone the repository

```bash
git clone https://github.com/<your-username>/<your-repository>.git
cd <your-repository>
```

Replace the repository URL and directory with your actual values.

### 2. Create a virtual environment

**Windows — PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux / macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

If your repository contains `requirements.txt`:

```bash
pip install -r requirements.txt
```

Otherwise, install the dependencies listed in your actual project configuration.

For a minimal Flask and scikit-learn application, the relevant packages commonly include:

```bash
pip install Flask scikit-learn
```

Add pandas, NumPy, or other packages only if your code imports them.

### 4. Configure the model

Ensure that the trained Random Forest model is available at the path expected by the prediction module.

If your application requires model training first, run the training script specified by your implementation.

For example:

```bash
python ml/train_model.py
```

This command applies only if that script exists and is configured to train and save the model.

### 5. Start the Flask application

For an application whose entry point is `app.py`:

```bash
python app.py
```

Open the local URL printed by Flask in your browser, commonly:

```text
http://127.0.0.1:5000/
```

The exact URL depends on your Flask route and server configuration.

---

## 🔌 Backend API Design

The following endpoints represent the proposed API contract. Implemented routes, HTTP methods, request fields, and response formats should be verified against the actual Flask application.

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/predict` | Predict the likely tactic for an event |
| `POST` | `/incident` | Submit or create an incident |
| `GET` | `/incidents` | Retrieve incident records |
| `GET` | `/assets` | Retrieve asset information |
| `GET` | `/playbook/<id>` | Retrieve a playbook associated with an incident |
| `GET` | `/statistics` | Retrieve dashboard statistics |

### Example: Tactic prediction

**Request**

```http
POST /predict
Content-Type: application/json
```

```json
{
  "event": "Multiple failed logins followed by a successful login",
  "asset_id": "ASSET-001"
}
```

**Illustrative response**

```json
{
  "predicted_tactic": "Credential Access",
  "confidence": 0.91,
  "status": "success"
}
```

The example is illustrative. The actual model may require structured features rather than a free-text event, and the predicted tactic must be determined by the trained model.

---

## 📐 Adaptive Priority Calculation

The priority engine uses three normalized inputs:

```python
priority_score = (
    0.45 * tactic_risk +
    0.40 * asset_criticality +
    0.15 * prediction_confidence
)
```

Each input must be in the range `0.0–1.0`.

For example, using hypothetical values:

```text
Tactic risk:           0.90
Asset criticality:     0.80
Prediction confidence: 0.91
```

The resulting score is:

\[
P = 0.45(0.90)+0.40(0.80)+0.15(0.91)=0.8715
\]

Therefore, the illustrative priority score is **0.8715**, or **87.15%** on a percentage-style display.

The corresponding severity label should be determined using the thresholds configured in the application.

**Design consideration:** Prediction confidence measures model certainty, not the actual severity of an incident. The priority engine should not treat a low-confidence prediction as proof that an incident is harmless. Unknown or incomplete inputs should be handled explicitly.

---

## 🧪 Testing and Evaluation

The project can be evaluated across machine learning performance, prioritization logic, and playbook relevance.

### Machine learning evaluation

Potential metrics include:

- Accuracy
- Precision
- Recall
- F1-score
- Confusion matrix
- Per-class performance

For imbalanced security-event datasets, per-class metrics and macro-averaged F1-score can provide useful information beyond overall accuracy.

### Priority engine evaluation

Test whether:

- Higher asset criticality changes priority as intended.
- Different tactic-risk values affect the score correctly.
- Confidence values are normalized consistently.
- Missing or invalid inputs are handled safely.
- Severity thresholds produce the intended labels.

### Playbook evaluation

Assess whether the recommended response procedure matches:

- The predicted tactic
- The incident context
- The affected asset
- The severity and priority
- Evidence preservation requirements

Use labeled test scenarios and document limitations. Model accuracy alone does not establish that the recommended response is operationally correct.

---

## 🖥️ Dashboard Preview

Place your project screenshots in the `assets/` directory and reference them here.

```markdown
![NEXUS IR Dashboard](./assets/dashboard.png)
```

Suggested screenshots:

- Main security dashboard
- Incident details and priority score
- MITRE ATT&CK tactic prediction
- Adaptive playbook recommendations
- Asset criticality view

Only include screenshots that correspond to actual application functionality.

---

## 🔐 Security and Responsible Response

NEXUS IR is designed as a decision-support platform for incident response and security operations.

Security considerations include:

- Validate and sanitize incoming API data.
- Restrict access to incident and asset records.
- Avoid logging credentials, tokens, or sensitive incident evidence.
- Protect stored model artifacts and datasets.
- Handle model-loading errors and invalid predictions.
- Preserve relevant evidence before recommending destructive actions.
- Require human approval before operational containment or remediation.
- Record analyst decisions and response outcomes where audit logging is implemented.

Automated recommendations should not independently isolate production systems, delete files, disable accounts, or perform other disruptive actions without appropriate safeguards and authorization.

---

## 🗺️ Roadmap

Potential future improvements:

- [ ] Expand and validate the labeled security-event dataset.
- [ ] Evaluate Random Forest performance across all supported tactic classes.
- [ ] Improve preprocessing and missing-feature handling.
- [ ] Add configurable asset criticality profiles.
- [ ] Calibrate prediction confidence.
- [ ] Validate and tune incident priority weights.
- [ ] Expand the adaptive playbook library.
- [ ] Add incident filtering and search.
- [ ] Integrate persistent incident storage.
- [ ] Add analyst feedback and response tracking.
- [ ] Add role-based access control.
- [ ] Add audit logging.
- [ ] Integrate authorized log sources for live event ingestion.
- [ ] Evaluate performance on unseen scenarios.

Roadmap items are planned improvements, not necessarily implemented features.

---

## 👥 Project Team

This project is developed collaboratively, with responsibilities divided across the main system components.

| Team member | Responsibility |
|---|---|
| Sarthak Anand | ATT&CK-aligned event simulation and preprocessing |
| Omprasad Tilak | Machine learning tactic prediction and evaluation |
| Aman Gupta | Asset criticality, risk assessment, and priority engine |
| Shreyash Ghare | Adaptive playbooks, Flask backend, and HTML dashboard integration |

---

## ⚠️ Disclaimer

NEXUS IR is an academic cybersecurity project intended for research, experimentation, and defensive security use.

Predictions and response recommendations are decision-support outputs. They may be incomplete or incorrect and should be validated by qualified analysts before operational use.

Use the platform only with authorized data and systems. Do not use it to conduct unauthorized monitoring, access, or disruptive response actions.

---

## 📜 License

Choose an open-source license appropriate for your repository and include the corresponding `LICENSE` file before claiming that the project is licensed under it.

---

<div align="center">

### 🛡️ Predict. Prioritize. Respond Intelligently.

**NEXUS IR — Adaptive Incident Response Platform**

`Security Events → ML Prediction → Risk Prioritization → Adaptive Playbooks → Analyst Review`

</div>
