"""
Dynamic model-artefact resolution.

The trained model lives OUTSIDE the backend folder (repo root/models/) and the
loader must find it regardless of the backend's launch directory or where the
backend code is nested, with ML_MODEL_PATH as the override.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

from app.services import ml_feature_builder  # noqa: E402
from app.services.prediction_provider import MLPredictionService  # noqa: E402


def test_repo_root_detected_outside_backend():
    root = ml_feature_builder.PROJECT_ROOT
    assert root.resolve() == REPO_ROOT.resolve()
    assert (root / "ml" / "predict.py").is_file()
    assert (root / "models").is_dir()
    assert "backend" not in root.parts


def test_default_model_file_points_outside_backend_and_exists():
    path = ml_feature_builder.DEFAULT_MODEL_FILE
    assert "backend" not in path.parts
    assert path == (
        ml_feature_builder.PROJECT_ROOT
        / "models"
        / "random_forest_tactic_model.joblib"
    )
    assert path.exists()


def test_relative_ml_model_path_resolves_against_repo_root():
    # Backend runs from backend/, where "models/..." does not exist - the
    # loader must still find the repo-root artefact.
    service = MLPredictionService(
        model_path="models/random_forest_tactic_model.joblib"
    )
    expected = (
        ml_feature_builder.PROJECT_ROOT
        / "models"
        / "random_forest_tactic_model.joblib"
    ).resolve()
    assert service.model_path == expected
    assert service.model_path.exists()


def test_absolute_ml_model_path_used_as_given():
    target = ml_feature_builder.DEFAULT_MODEL_FILE.resolve()
    service = MLPredictionService(model_path=str(target))
    assert service.model_path == target


def test_settings_default_ml_model_path_is_none():
    from app.config import settings

    # The env override starts unset so the dynamic repo-root default applies.
    assert settings.ml_model_path is None