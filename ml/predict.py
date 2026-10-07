import joblib
import pandas as pd
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent

MODEL_FILE = BASE_DIR / "models" / "random_forest_tactic_model.joblib"


class TacticPredictor:

    def __init__(self, model_path=MODEL_FILE):

        saved_object = joblib.load(model_path)

        if isinstance(saved_object, dict):
            self.model = saved_object["model"]
            self.feature_columns = saved_object["feature_columns"]
        else:
            self.model = saved_object
            self.feature_columns = None

    def predict(self, incident_id, features):

        """
        Predict MITRE ATT&CK tactic for one incident.

        Parameters
        ----------
        incident_id : str
            Unique incident identifier.

        features : dict
            ML feature dictionary.

        Returns
        -------
        dict
            Standardized ML output.
        """

        # Convert input dictionary to DataFrame
        X = pd.DataFrame([features])

        # Make sure feature order matches training
        if self.feature_columns:

            missing = [
                col for col in self.feature_columns
                if col not in X.columns
            ]

            if missing:
                raise ValueError(
                    f"Missing required features: {missing}"
                )

            X = X[self.feature_columns]

        # Prediction
        prediction = self.model.predict(X)[0]

        probabilities = self.model.predict_proba(X)[0]

        classes = self.model.classes_

        # Rank predictions
        ranked_indices = probabilities.argsort()[::-1]

        top1 = ranked_indices[0]
        top2 = ranked_indices[1]

        result = {
            "incident_id": incident_id,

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

        return result