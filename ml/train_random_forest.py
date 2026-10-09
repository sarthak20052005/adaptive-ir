#!/usr/bin/env python3
from pathlib import Path
import json
import time
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, precision_recall_fscore_support,
    classification_report, top_k_accuracy_score, confusion_matrix
)

ROOT = Path(__file__).resolve().parent.parent
DATA_PATH = ROOT / "data" / "sequences.csv"
MODEL_DIR = ROOT / "models"
RESULTS_DIR = ROOT / "results"
MODEL_DIR.mkdir(exist_ok=True)
RESULTS_DIR.mkdir(exist_ok=True)

DROP_COLS = [
    "sequence_id", "asset_id",
    "label_tactic", "label_id",
    "label_technique_seq", "label_tactic_seq",
    "split",
    "event_type_seq", "process_seq", "command_seq",
    "last_command_norm", "last_process", "last_event_type",
]

df = pd.read_csv(DATA_PATH)
train_df = df[df["split"] == "train"].copy()
test_df = df[df["split"] == "test"].copy()

feature_cols = [c for c in df.columns if c not in DROP_COLS]
X_train = train_df[feature_cols].copy()
X_test = test_df[feature_cols].copy()
y_train = train_df["label_tactic"]
y_test = test_df["label_tactic"]

for c in feature_cols:
    X_train[c] = pd.to_numeric(X_train[c], errors="coerce").fillna(0)
    X_test[c] = pd.to_numeric(X_test[c], errors="coerce").fillna(0)

model = RandomForestClassifier(
    n_estimators=400,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced",
)

start = time.perf_counter()
model.fit(X_train, y_train)
train_time = time.perf_counter() - start

start = time.perf_counter()
pred = model.predict(X_test)
proba = model.predict_proba(X_test)
infer_time = time.perf_counter() - start

acc = accuracy_score(y_test, pred)
prec, rec, f1, _ = precision_recall_fscore_support(
    y_test, pred, average="macro", zero_division=0
)
top2 = top_k_accuracy_score(y_test, proba, k=2, labels=model.classes_)
report = classification_report(y_test, pred, output_dict=True, zero_division=0)

joblib.dump(
    {"model": model, "feature_columns": feature_cols},
    MODEL_DIR / "random_forest_tactic_model.joblib",
)

results = {
    "accuracy": acc,
    "macro_precision": prec,
    "macro_recall": rec,
    "macro_f1": f1,
    "top2_accuracy": top2,
    "train_time_sec": train_time,
    "test_inference_total_sec": infer_time,
    "test_inference_avg_ms": infer_time / len(X_test) * 1000,
    "n_train": len(train_df),
    "n_test": len(test_df),
    "n_features": len(feature_cols),
    "classes": list(model.classes_),
}
(RESULTS_DIR / "model_results.json").write_text(
    json.dumps(results, indent=2), encoding="utf-8"
)
(RESULTS_DIR / "classification_report.json").write_text(
    json.dumps(report, indent=2), encoding="utf-8"
)

# Confusion matrix as numbers (the dashboard renders it as a heatmap).
labels = list(model.classes_)
matrix = confusion_matrix(y_test, pred, labels=labels)
(RESULTS_DIR / "confusion_matrix.json").write_text(
    json.dumps(
        {
            "labels": labels,
            "matrix": matrix.tolist(),
            "n_test": int(len(y_test)),
        },
        indent=2,
    ),
    encoding="utf-8",
)

print("\n=== RANDOM FOREST TRAINING COMPLETE ===")
for k, v in results.items():
    print(f"{k}: {v}")
