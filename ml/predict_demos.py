import json
from pathlib import Path

import joblib
import pandas as pd


# ============================================================
# PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

DATA_FILE = BASE_DIR / "data" / "sequences.csv"
MODEL_FILE = BASE_DIR / "models" / "random_forest_tactic_model.joblib"
RESULTS_DIR = BASE_DIR / "results"
OUTPUT_FILE = RESULTS_DIR / "demo_predictions.csv"


# ============================================================
# COLUMNS NOT USED AS ML FEATURES
# ============================================================

DROP_COLS = [
    "sequence_id",
    "asset_id",
    "label_tactic",
    "label_id",
    "label_technique_seq",
    "label_tactic_seq",
    "split",

    # Sequence/text fields not used by the Random Forest baseline
    "event_type_seq",
    "process_seq",
    "command_seq",
    "last_command_norm",
    "last_process",
    "last_event_type",
]


# ============================================================
# LOAD DATA
# ============================================================

print("\nLoading dataset...")

df = pd.read_csv(DATA_FILE)

demo = df[df["split"] == "demo"].copy()

if demo.empty:
    raise ValueError("No demo scenarios found in sequences.csv")


# ============================================================
# LOAD MODEL
# ============================================================

print("Loading Random Forest model...")

saved_object = joblib.load(MODEL_FILE)

# The model was saved as:
# {
#     "model": RandomForestClassifier(...),
#     "feature_columns": [...]
# }

if isinstance(saved_object, dict):
    model = saved_object["model"]
    feature_columns = saved_object.get("feature_columns")
else:
    model = saved_object
    feature_columns = None


# ============================================================
# PREPARE FEATURES
# ============================================================

if feature_columns:
    # Use exactly the features used during training
    missing_features = [
        col for col in feature_columns
        if col not in demo.columns
    ]

    if missing_features:
        raise ValueError(
            f"Missing model features: {missing_features}"
        )

    X = demo[feature_columns].copy()

else:
    X = demo.drop(
        columns=DROP_COLS,
        errors="ignore"
    ).copy()


# ============================================================
# PREDICTION
# ============================================================

predictions = model.predict(X)
probabilities = model.predict_proba(X)

classes = model.classes_


# ============================================================
# BUILD RESULTS
# ============================================================

results = []

for i, (_, row) in enumerate(demo.iterrows()):

    probs = probabilities[i]

    # Sort probabilities from highest to lowest
    ranked_indices = probs.argsort()[::-1]

    top1_index = ranked_indices[0]
    top2_index = ranked_indices[1]

    predicted_tactic = classes[top1_index]
    confidence = float(probs[top1_index])

    top2_tactic = classes[top2_index]
    top2_confidence = float(probs[top2_index])

    actual_tactic = row["label_tactic"]

    correct = predicted_tactic == actual_tactic

    results.append({
        "incident_id": row["sequence_id"],
        "actual_tactic": actual_tactic,
        "predicted_tactic": predicted_tactic,
        "confidence": round(confidence, 4),
        "top2_tactic": top2_tactic,
        "top2_confidence": round(top2_confidence, 4),
        "correct": correct
    })


results_df = pd.DataFrame(results)


# ============================================================
# CALCULATE DEMO ACCURACY
# ============================================================

demo_accuracy = results_df["correct"].mean()

correct_count = int(results_df["correct"].sum())
total_count = len(results_df)


# ============================================================
# PRINT RESULTS
# ============================================================

print("\n" + "=" * 95)
print("                 ADAPTIVE IR - DEMO PREDICTIONS")
print("=" * 95)

print(
    f"{'Incident':<12}"
    f"{'Actual':<22}"
    f"{'Predicted':<22}"
    f"{'Confidence':<13}"
    f"{'Top-2':<22}"
    f"{'Result'}"
)

print("-" * 95)

for _, row in results_df.iterrows():

    result_symbol = "✓" if row["correct"] else "✗"

    print(
        f"{row['incident_id']:<12}"
        f"{row['actual_tactic']:<22}"
        f"{row['predicted_tactic']:<22}"
        f"{row['confidence']:<13.4f}"
        f"{row['top2_tactic']:<22}"
        f"{result_symbol}"
    )

print("=" * 95)

print(
    f"\nDemo Accuracy: "
    f"{correct_count}/{total_count} "
    f"({demo_accuracy * 100:.2f}%)"
)


# ============================================================
# SAVE CSV
# ============================================================

RESULTS_DIR.mkdir(parents=True, exist_ok=True)

results_df.to_csv(
    OUTPUT_FILE,
    index=False
)

print(f"\nResults saved to:")
print(OUTPUT_FILE)


# ============================================================
# SAVE JSON FOR BACKEND INTEGRATION
# ============================================================

json_output = RESULTS_DIR / "demo_predictions.json"

with open(json_output, "w", encoding="utf-8") as f:
    json.dump(
        {
            "demo_accuracy": round(demo_accuracy, 4),
            "correct": correct_count,
            "total": total_count,
            "predictions": results
        },
        f,
        indent=2
    )

print("JSON saved to:")
print(json_output)

print("\nDone.")