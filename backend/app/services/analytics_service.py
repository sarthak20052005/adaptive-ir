"""
Analytics payload for the dashboard's Analytics page.

Reads the artefacts produced by ml/train_random_forest.py (results/ directory)
and computes a static-vs-adaptive comparison directly from the action ranker,
so the page always reflects the current engines.
"""

import csv
import json
from pathlib import Path
from typing import Any, Dict, List

from app.core.constants import SUPPORTED_TACTICS
from app.services import action_ranker, static_playbook

RESULTS_DIR = Path(__file__).resolve().parents[3] / "results"

MODEL_NAME = "random-forest-tactic-classifier"
MODEL_VERSION = "1.0"

# Confidence values used for the static-vs-adaptive demonstration grid.
COMPARISON_CONFIDENCE = 0.90
LOW_CONFIDENCE = 0.45


def _load_json(name: str) -> Any:
    path = RESULTS_DIR / name
    if not path.exists():
        return None
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _load_feature_importance(limit: int = 10) -> List[Dict[str, Any]]:
    path = RESULTS_DIR / "feature_importance.csv"
    if not path.exists():
        return []
    rows = []
    with open(path, "r", encoding="utf-8", newline="") as handle:
        for record in csv.DictReader(handle):
            rows.append(
                {
                    "feature": record.get("feature"),
                    "importance": float(record.get("importance", 0.0)),
                }
            )
            if len(rows) >= limit:
                break
    return rows


def compare_static_vs_adaptive() -> List[Dict[str, Any]]:
    """
    One row per (tactic, asset criticality): does the adaptive engine actually
    reorder the static SOP for that context?
    """
    rows: List[Dict[str, Any]] = []
    for tactic in SUPPORTED_TACTICS:
        static = static_playbook.static_order(tactic)
        for criticality in (1, 2, 3, 4):
            confidence = (
                LOW_CONFIDENCE if criticality == 4 else COMPARISON_CONFIDENCE
            )
            adaptive = [
                step["action"]
                for step in action_ranker.rank_actions(
                    tactic=tactic,
                    asset_criticality=criticality,
                    confidence=confidence,
                    priority_score=0.5,
                )
            ]
            rows.append(
                {
                    "tactic": tactic,
                    "asset_criticality": criticality,
                    "confidence": confidence,
                    "changed": bool(static) and static != adaptive,
                    "static_first": static[0] if static else None,
                    "adaptive_first": adaptive[0] if adaptive else None,
                    "static_order": static,
                    "adaptive_order": adaptive,
                }
            )
    return rows


def compute_analytics() -> Dict[str, Any]:
    """Return the full analytics payload (never raises on missing artefacts)."""
    metrics = _load_json("model_results.json") or {}
    report = _load_json("classification_report.json")
    matrix = _load_json("confusion_matrix.json")

    comparison = compare_static_vs_adaptive()
    changed = sum(1 for row in comparison if row["changed"])

    return {
        "model": {"name": MODEL_NAME, "version": MODEL_VERSION},
        "metrics": {
            "accuracy": metrics.get("accuracy"),
            "macro_precision": metrics.get("macro_precision"),
            "macro_recall": metrics.get("macro_recall"),
            "macro_f1": metrics.get("macro_f1"),
            "top2_accuracy": metrics.get("top2_accuracy"),
            "inference_avg_ms": metrics.get("test_inference_avg_ms"),
            "train_time_sec": metrics.get("train_time_sec"),
            "n_train": metrics.get("n_train"),
            "n_test": metrics.get("n_test"),
            "n_features": metrics.get("n_features"),
            "classes": metrics.get("classes", []),
        },
        "classification_report": report,
        "confusion_matrix": matrix,
        "feature_importance": _load_feature_importance(),
        "static_vs_adaptive": {
            "rows": comparison,
            "combinations": len(comparison),
            "changed": changed,
            "change_rate": round(changed / len(comparison), 4)
            if comparison
            else 0.0,
        },
    }
