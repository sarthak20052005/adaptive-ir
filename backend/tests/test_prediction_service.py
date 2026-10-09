"""
Prediction provider contract tests.

These verify the integration seam the ML team will plug into: the priority
engine must work with ANY provider implementing the PredictionProvider
protocol, not just the mock.

The ML section additionally proves end-to-end parity: features engineered from
raw event payloads must be identical to the rows of data/sequences.csv the
Random Forest was trained on, and the real model must satisfy the
TacticPrediction contract documented in docs/API_CONTRACT.md.
"""

from datetime import datetime
from pathlib import Path

import pandas as pd
import pytest

from app.config import settings
from app.core.constants import SUPPORTED_TACTICS
from app.services import playbook_generator, prediction_service, priority_engine
from app.services.prediction_provider import (
    BasePredictionService,
    MockPredictionService,
    MLPredictionService,
    TacticPrediction,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_EVENTS_FILE = REPO_ROOT / "data" / "demo_events.csv"
SEQUENCES_FILE = REPO_ROOT / "data" / "sequences.csv"


class FixedPredictionProvider(BasePredictionService):
    """Stand-in emulating a real model (team member 2) with configurable output."""

    name = "test-lstm"

    def __init__(self, tactic: str, confidence: float) -> None:
        self.tactic = tactic
        self.confidence = confidence

    def predict(self, incident_id, events) -> TacticPrediction:
        return TacticPrediction(
            incident_id=incident_id,
            predicted_tactic=self.tactic,
            confidence=self.confidence,
            top_predictions=[
                {"tactic": self.tactic, "confidence": self.confidence}
            ],
            model_name=self.name,
            model_version="9.9",
            inference_time_ms=42,
        )


# ---------------------------------------------------------------------------
# Mock provider
# ---------------------------------------------------------------------------

def test_mock_provider_matches_the_documented_contract():
    provider = MockPredictionService()
    prediction = provider.predict("INC-001", [])

    assert prediction.predicted_tactic == "Credential Access"
    assert prediction.confidence == 0.91
    assert prediction.model_name == "mock-tactic-classifier"
    assert prediction.model_version == "0.1"


def test_mock_provider_is_deterministic():
    provider = MockPredictionService()
    runs = {provider.predict("INC-001", []).model_dump_json() for _ in range(20)}
    assert len(runs) == 1


def test_mock_provider_returns_top_predictions():
    prediction = MockPredictionService().predict("INC-001", [])
    assert prediction.top_predictions[0]["tactic"] == "Credential Access"


def test_predict_from_events_accepts_dict_payloads():
    events = [{"technique_id": "T1003"}, {"technique_id": "T1110"}]
    result = MockPredictionService().predict_from_events("INC-001", events)
    assert result["predicted_tactic"] == "Credential Access"


def test_predict_from_events_adapts_orm_objects():
    """The adapter must accept SQLAlchemy rows as well as dicts."""

    class FakeEvent:
        def __init__(self):
            self.technique_id = "T1003"
            self.host = "DC-01"

        __table__ = type(
            "T",
            (),
            {"columns": (type("c", (), {"name": "technique_id"}),
                         type("c", (), {"name": "host"}))},
        )()

    result = MockPredictionService().predict_from_events(
        "INC-001", [FakeEvent()]
    )
    assert result["predicted_tactic"] == "Credential Access"


# ---------------------------------------------------------------------------
# Factory / backend selection
# ---------------------------------------------------------------------------

def test_factory_returns_mock_by_default():
    assert isinstance(
        prediction_service.get_prediction_service("mock"), MockPredictionService
    )


def test_factory_returns_ml_provider_when_requested():
    assert isinstance(
        prediction_service.get_prediction_service("ml"), MLPredictionService
    )


def test_factory_rejects_an_unknown_backend():
    with pytest.raises(ValueError):
        prediction_service.get_prediction_service("magic")


def test_configured_backend_is_valid():
    assert settings.prediction_backend in {"mock", "ml"}


# ---------------------------------------------------------------------------
# ML backend: feature parity with the training pipeline
# ---------------------------------------------------------------------------

def _demo_payloads(sequence_id: str = "DEMO-S01") -> list[dict]:
    """Load one demo sequence from data/demo_events.csv as SecurityEvent dicts."""
    events = pd.read_csv(DEMO_EVENTS_FILE, dtype=str, keep_default_na=False)
    rows = events[events["sequence_id"] == sequence_id]
    assert not rows.empty, f"no demo events for {sequence_id}"
    return [
        {
            "event_id": row["event_id"],
            "timestamp": datetime.fromisoformat(row["timestamp"]),
            "host": row["asset_id"],
            "event_type": row["event_type"],
            "username": row["user"],
            "process_name": row["process"],
            "command_line": row["command"],
            "source_ip": row["source_ip"],
            "destination_ip": row["destination_ip"],
        }
        for row in rows.to_dict("records")
    ]


def test_feature_builder_reproduces_training_dataset_row():
    """Live-event features must equal the sequences.csv row bit for bit."""
    from app.services.ml_feature_builder import MLFeatureBuilder

    features = MLFeatureBuilder().build(_demo_payloads())

    sequences = pd.read_csv(SEQUENCES_FILE)
    row = sequences[sequences["sequence_id"] == "DEMO-S01"].iloc[0]

    for column, value in features.items():
        assert float(row[column]) == pytest.approx(value, abs=1e-9), column


def test_feature_builder_requires_at_least_one_event():
    from app.services.ml_feature_builder import MLFeatureBuilder

    with pytest.raises(ValueError):
        MLFeatureBuilder().build([])


def test_ml_provider_predicts_a_valid_tactic_from_raw_events():
    provider = MLPredictionService()
    prediction = provider.predict("DEMO-S01", _demo_payloads())

    assert isinstance(prediction, TacticPrediction)
    assert prediction.incident_id == "DEMO-S01"
    assert prediction.predicted_tactic == "Execution"
    assert 0.0 < prediction.confidence <= 1.0
    assert prediction.model_name == "random-forest-tactic-classifier"
    assert prediction.model_version
    assert prediction.inference_time_ms is not None
    assert prediction.top_predictions[0]["tactic"] == prediction.predicted_tactic
    assert prediction.top_predictions[0]["confidence"] == pytest.approx(
        prediction.confidence, abs=1e-6
    )


def test_ml_provider_covers_every_model_feature_column():
    """The builder must be able to produce every feature the model expects."""
    provider = MLPredictionService()
    predictor = provider._load_predictor()
    features = provider._get_feature_builder().build(
        _demo_payloads(), feature_columns=predictor.feature_columns
    )

    missing = [c for c in predictor.feature_columns if c not in features]
    assert not missing, f"missing features: {missing}"


def test_ml_provider_rejects_an_incident_without_events():
    with pytest.raises(ValueError):
        MLPredictionService().predict("INC-001", [])


def test_ml_provider_fails_loudly_when_model_file_is_missing(tmp_path):
    provider = MLPredictionService(model_path=tmp_path / "missing.joblib")
    with pytest.raises(FileNotFoundError):
        provider.predict("INC-001", _demo_payloads())


def test_ml_provider_reuses_a_single_model_instance():
    provider = MLPredictionService()
    first = provider._load_predictor()
    assert provider._load_predictor() is first


# ---------------------------------------------------------------------------
# The priority engine is decoupled from any provider
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("tactic", SUPPORTED_TACTICS)
def test_priority_engine_consumes_any_provider_output(tactic):
    """Any tactic from the real model flows through unchanged."""
    provider = FixedPredictionProvider(tactic, 0.87)
    prediction = provider.predict("INC-001", [])

    expected_score, expected_risk = priority_engine.calculate_priority_score(
        tactic_risk=priority_engine.get_tactic_risk(prediction.predicted_tactic),
        asset_criticality=4,
        prediction_confidence=prediction.confidence,
    )

    playbook = playbook_generator.generate_playbook(
        predicted_tactic=prediction.predicted_tactic,
        confidence=prediction.confidence,
        asset={"asset_id": "DC-01", "hostname": "DC-01",
               "asset_type": "Domain Controller", "criticality": 4},
        incident={"incident_id": "INC-001"},
    )

    assert playbook["priority_score"] == expected_score
    assert playbook["risk_level"] == expected_risk


def test_ml_response_contract_example_is_accepted():
    """
    The exact payload shape documented for the ML team's service must satisfy
    the TacticPrediction model.
    """
    payload = {
        "incident_id": "INC-001",
        "predicted_tactic": "Lateral Movement",
        "confidence": 0.87,
        "top_predictions": [
            {"tactic": "Lateral Movement", "confidence": 0.87},
            {"tactic": "Credential Access", "confidence": 0.09},
        ],
        "model_name": "LSTM",
        "model_version": "1.0",
        "inference_time_ms": 42,
    }

    prediction = TacticPrediction(**payload)

    assert prediction.predicted_tactic == "Lateral Movement"
    assert len(prediction.top_predictions) == 2


def test_confidence_outside_zero_to_one_is_rejected():
    with pytest.raises(Exception):
        TacticPrediction(
            incident_id="INC-001",
            predicted_tactic="Impact",
            confidence=1.5,
            model_name="x",
            model_version="1",
        )


def test_low_confidence_ml_output_still_yields_a_safe_playbook():
    """A hesitant model must not be able to trigger containment at rank 1."""
    provider = FixedPredictionProvider("Impact", 0.30)
    prediction = provider.predict("INC-001", [])

    playbook = playbook_generator.generate_playbook(
        predicted_tactic=prediction.predicted_tactic,
        confidence=prediction.confidence,
        asset={"asset_id": "DC-01", "hostname": "DC-01",
               "asset_type": "Domain Controller", "criticality": 4},
        incident={"incident_id": "INC-001"},
    )

    first = playbook["recommended_actions"][0]
    assert first["requires_approval"] is False