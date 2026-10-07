#!/usr/bin/env python3
from pathlib import Path
import json
import joblib
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = ROOT / "models" / "random_forest_tactic_model.joblib"

bundle = joblib.load(MODEL_PATH)
model = bundle["model"]
features = bundle["feature_columns"]

df = pd.read_csv(ROOT / "data" / "sequences.csv")
row = df[df["sequence_id"] == "DEMO-S03"].copy()

X = row[features].copy()
for c in features:
    X[c] = pd.to_numeric(X[c], errors="coerce").fillna(0)

proba = model.predict_proba(X)[0]
order = proba.argsort()[::-1]

result = {
    "incident_id": "DEMO-S03",
    "predicted_tactic": str(model.classes_[order[0]]),
    "confidence": float(proba[order[0]]),
    "top_2": [
        {"tactic": str(model.classes_[j]), "confidence": float(proba[j])}
        for j in order[:2]
    ]
}

print(json.dumps(result, indent=2))
