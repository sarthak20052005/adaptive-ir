import json
import joblib
import pandas as pd
from pathlib import Path


# ============================================================
# PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

MODEL_FILE = BASE_DIR / "models" / "random_forest_tactic_model.joblib"
ASSET_MAPPING_FILE = BASE_DIR / "config" / "asset_id_mapping.json"


# ============================================================
# TACTIC PREDICTOR
# ============================================================

class TacticPredictor:

    def __init__(self, model_path=MODEL_FILE):

        if not Path(model_path).exists():
            raise FileNotFoundError(
                f"Model file not found: {model_path}"
            )

        saved_object = joblib.load(model_path)

        # Current model format:
        # {
        #     "model": RandomForestClassifier,
        #     "feature_columns": [...]
        # }

        if isinstance(saved_object, dict):

            if "model" not in saved_object:
                raise ValueError(
                    "Model file does not contain 'model'."
                )

            self.model = saved_object["model"]

            self.feature_columns = saved_object.get(
                "feature_columns"
            )

        else:
            # Backward compatibility
            self.model = saved_object
            self.feature_columns = None

    # ========================================================
    # ML PREDICTION
    # ========================================================

    def predict(self, incident_id, features):

        X = pd.DataFrame([features])

        # Make sure required features exist
        if self.feature_columns:

            missing = [
                column
                for column in self.feature_columns
                if column not in X.columns
            ]

            if missing:
                raise ValueError(
                    f"Missing required features: {missing}"
                )

            # Preserve training feature order
            X = X[self.feature_columns]

        # Predict tactic
        prediction = self.model.predict(X)[0]

        # Prediction probabilities
        probabilities = self.model.predict_proba(X)[0]

        classes = self.model.classes_

        # Rank probabilities
        ranked_indices = probabilities.argsort()[::-1]

        top1 = ranked_indices[0]
        top2 = ranked_indices[1]

        return {
            "incident_id": str(incident_id),

            "predicted_tactic": str(
                classes[top1]
            ),

            "confidence": round(
                float(probabilities[top1]),
                4
            ),

            "top_2": [
                {
                    "tactic": str(classes[top1]),
                    "confidence": round(
                        float(probabilities[top1]),
                        4
                    )
                },
                {
                    "tactic": str(classes[top2]),
                    "confidence": round(
                        float(probabilities[top2]),
                        4
                    )
                }
            ]
        }

    # ========================================================
    # ASSET ID MAPPING
    # ========================================================

    def load_asset_mapping(self):

        if not ASSET_MAPPING_FILE.exists():
            raise FileNotFoundError(
                f"Asset mapping file not found: "
                f"{ASSET_MAPPING_FILE}"
            )

        with open(
            ASSET_MAPPING_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            return json.load(file)

    def map_asset_id(self, asset_id):

        mapping = self.load_asset_mapping()

        asset_id = str(asset_id)

        mapped_asset = mapping.get(asset_id)

        if mapped_asset is None:
            raise ValueError(
                f"Unknown asset ID: {asset_id}"
            )

        return mapped_asset

    # ========================================================
    # ML → DECISION ENGINE
    # ========================================================

    def predict_and_prioritize(
        self,
        incident_id,
        features,
        asset_id
    ):
        """
        Complete pipeline:

        Features
            ↓
        Random Forest
            ↓
        Predicted MITRE ATT&CK Tactic
            ↓
        Confidence
            ↓
        Asset Mapping
            ↓
        Aman's PriorityEngine
            ↓
        Priority + Severity + Adaptive Decision
        """

        # ----------------------------------------------------
        # STEP 1 — ML PREDICTION
        # ----------------------------------------------------

        prediction = self.predict(
            incident_id=incident_id,
            features=features
        )

        # ----------------------------------------------------
        # STEP 2 — MAP DATASET ASSET ID
        # ----------------------------------------------------

        mapped_asset_id = self.map_asset_id(
            asset_id
        )

        # ----------------------------------------------------
        # STEP 3 — IMPORT AMAN'S ENGINE
        # ----------------------------------------------------

        from decision.priority_engine import PriorityEngine

        # ----------------------------------------------------
        # STEP 4 — CREATE ENGINE
        # ----------------------------------------------------

        engine = PriorityEngine()

        # ----------------------------------------------------
        # STEP 5 — CALCULATE PRIORITY
        # ----------------------------------------------------

        decision = engine.calculate_priority(
            incident_id=prediction["incident_id"],
            predicted_tactic=prediction["predicted_tactic"],
            confidence=prediction["confidence"],
            asset_id=mapped_asset_id
        )

        # ----------------------------------------------------
        # STEP 6 — COMBINE ML + DECISION OUTPUT
        # ----------------------------------------------------

        return {
            "incident_id": prediction["incident_id"],

            "ml_prediction": {
                "predicted_tactic": prediction[
                    "predicted_tactic"
                ],
                "confidence": prediction[
                    "confidence"
                ],
                "top_2": prediction["top_2"]
            },

            "asset": {
                "input_asset_id": str(asset_id),
                "mapped_asset_id": mapped_asset_id
            },

            "decision": decision
        }


# ============================================================
# SIMPLE HELPER
# ============================================================

def predict_incident(
    incident_id,
    features,
    asset_id
):

    predictor = TacticPredictor()

    return predictor.predict_and_prioritize(
        incident_id=incident_id,
        features=features,
        asset_id=asset_id
    )


# ============================================================
# DIRECT TEST
# ============================================================

if __name__ == "__main__":

    print("=" * 60)
    print("       ML → DECISION ENGINE")
    print("=" * 60)

    predictor = TacticPredictor()

    print("\n✓ Random Forest model loaded")
    print("✓ TacticPredictor initialized")

    print("\nRequired features:")

    if predictor.feature_columns:

        for feature in predictor.feature_columns:
            print(f"  - {feature}")

    print("\n✓ ML → Decision Engine integration ready")
    print("=" * 60)