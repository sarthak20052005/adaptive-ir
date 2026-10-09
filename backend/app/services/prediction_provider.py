import sys
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Protocol, Sequence

from pydantic import BaseModel, Field

from app.config import settings
from app.services.ml_feature_builder import DEFAULT_MODEL_FILE, PROJECT_ROOT


class TacticPrediction(BaseModel):
    """Normalised prediction contract returned by every PredictionService."""

    incident_id: str
    predicted_tactic: str
    confidence: float = Field(ge=0.0, le=1.0)
    top_predictions: List[Dict[str, Any]] = Field(default_factory=list)
    model_name: str
    model_version: str
    inference_time_ms: int | None = None

    def to_dict(self) -> Dict[str, Any]:
        return self.model_dump()


class PredictionProvider(Protocol):
    """
    Interface every prediction backend must satisfy.

    The response/application layer depends ONLY on this protocol. Swapping
    MockPredictionService for the real ML service (Omprasad) therefore requires
    no change to the priority engine, action ranker, playbook generator or any
    route handler.
    """

    name: str

    def predict(
        self, incident_id: str, events: Sequence[Dict[str, Any]]
    ) -> TacticPrediction: ...


class BasePredictionService(ABC):
    """Abstract base class providing the shared prediction workflow."""

    name: str = "base"

    @abstractmethod
    def predict(
        self, incident_id: str, events: Sequence[Dict[str, Any]]
    ) -> TacticPrediction:
        """Return a tactic prediction for the given incident events."""

    def predict_from_events(
        self, incident_id: str, events: Sequence[Any]
    ) -> Dict[str, Any]:
        """
        Convenience adapter used by the services layer.

        Accepts ORM SecurityEvent rows or plain dicts and always returns a plain
        dict so downstream services never depend on SQLAlchemy objects.
        """
        payloads = [self._to_payload(event) for event in events]
        prediction = self.predict(incident_id, payloads)
        return prediction.to_dict()

    @staticmethod
    def _to_payload(event: Any) -> Dict[str, Any]:
        if isinstance(event, dict):
            return event
        return {
            column.name: getattr(event, column.name, None)
            for column in event.__table__.columns
        }


class MockPredictionService(BasePredictionService):
    """
    Deterministic stand-in for the ML component.

    Research prototype only: it returns a fixed, plausible tactic/confidence
    pair so the downstream pipeline is fully testable before the real model
    exists. It is intentionally deterministic (no randomness) so unit tests and
    API tests are reproducible.
    """

    name = "mock-tactic-classifier"

    DEFAULT_TACTIC = "Credential Access"
    DEFAULT_CONFIDENCE = 0.91
    DEFAULT_VERSION = "0.1"
    DEFAULT_INFERENCE_TIME_MS = 12

    def __init__(
        self,
        predicted_tactic: str = DEFAULT_TACTIC,
        confidence: float = DEFAULT_CONFIDENCE,
        model_version: str = DEFAULT_VERSION,
    ) -> None:
        self.predicted_tactic = predicted_tactic
        self.confidence = confidence
        self.model_version = model_version

    def predict(
        self, incident_id: str, events: Sequence[Dict[str, Any]]
    ) -> TacticPrediction:
        return TacticPrediction(
            incident_id=incident_id,
            predicted_tactic=self.predicted_tactic,
            confidence=self.confidence,
            top_predictions=[
                {"tactic": self.predicted_tactic, "confidence": self.confidence}
            ],
            model_name=self.name,
            model_version=self.model_version,
            inference_time_ms=self.DEFAULT_INFERENCE_TIME_MS,
        )


class MLPredictionService(BasePredictionService):
    """
    In-process inference using the trained Random Forest from `ml/predict.py`.

    The model artifact (`models/random_forest_tactic_model.joblib`) and the
    training pipeline live in the same repository, so no separate inference
    server is needed: `POST /incidents/{id}/predict` loads the model lazily on
    first use, engineers the sequence features from the incident's raw events
    (see `services/ml_feature_builder.py`) and runs the classifier.

    Select it with PREDICTION_BACKEND=ml.
    """

    name = "random-forest-tactic-classifier"
    model_version = "1.0"

    def __init__(
        self,
        model_path: str | Path | None = None,
        feature_builder: "MLFeatureBuilder | None" = None,
    ) -> None:
        configured = model_path or settings.ml_model_path
        if configured:
            resolved = Path(configured).expanduser()
            # Allow repo-root-relative paths regardless of where the backend
            # process was launched from (model lives outside backend/).
            if not resolved.is_absolute() and not resolved.exists():
                rooted = PROJECT_ROOT / configured
                if rooted.exists():
                    resolved = rooted
            self.model_path = resolved.resolve()
        else:
            self.model_path = DEFAULT_MODEL_FILE
        self._feature_builder = feature_builder
        self._predictor: Any | None = None

    def _load_predictor(self) -> Any:
        """Load the model once; every later call reuses the same instance."""
        if self._predictor is not None:
            return self._predictor

        if not self.model_path.exists():
            raise FileNotFoundError(
                f"ML model not found: {self.model_path}. "
                "Train it first with `py ml/train_random_forest.py` from the "
                "repository root, or set ML_MODEL_PATH."
            )

        root = str(PROJECT_ROOT)
        if root not in sys.path:
            sys.path.insert(0, root)

        try:
            from ml.predict import TacticPredictor
        except ImportError as exc:
            raise RuntimeError(
                "Could not import ml/predict.py. The model code lives at "
                f"{PROJECT_ROOT / 'ml'}; set ML_MODEL_PATH or run the backend "
                "from a checkout that contains the ml/ folder."
            ) from exc

        self._predictor = TacticPredictor(model_path=self.model_path)
        return self._predictor

    def _get_feature_builder(self) -> "MLFeatureBuilder":
        if self._feature_builder is None:
            from app.services.ml_feature_builder import MLFeatureBuilder

            self._feature_builder = MLFeatureBuilder()
        return self._feature_builder

    def predict(
        self, incident_id: str, events: Sequence[Dict[str, Any]]
    ) -> TacticPrediction:
        if not events:
            raise ValueError(
                "Cannot generate a prediction: the incident has no events."
            )

        predictor = self._load_predictor()
        features = self._get_feature_builder().build(
            events, feature_columns=predictor.feature_columns
        )

        started = time.perf_counter()
        result = predictor.predict(
            incident_id=incident_id, features=features
        )
        inference_ms = int((time.perf_counter() - started) * 1000)

        return TacticPrediction(
            incident_id=result["incident_id"],
            predicted_tactic=result["predicted_tactic"],
            confidence=result["confidence"],
            top_predictions=result.get("top_2", []),
            model_name=self.name,
            model_version=self.model_version,
            inference_time_ms=inference_ms,
        )