import sys
from pathlib import Path

import pandas as pd

# Allow importing predict.py from the ml folder
sys.path.insert(0, str(Path(__file__).resolve().parent))

from predict import TacticPredictor


# ============================================================
# PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_FILE = BASE_DIR / "data" / "sequences.csv"


# ============================================================
# LOAD DATA
# ============================================================

df = pd.read_csv(DATA_FILE)

# Use one real demo incident
incident = df[df["sequence_id"] == "DEMO-S01"].iloc[0]


# ============================================================
# MODEL FEATURES
# ============================================================

DROP_COLS = [
    "sequence_id",
    "asset_id",
    "label_tactic",
    "label_id",
    "label_technique_seq",
    "label_tactic_seq",
    "split",
    "event_type_seq",
    "process_seq",
    "command_seq",
    "last_command_norm",
    "last_process",
    "last_event_type",
]

features = incident.drop(
    columns=DROP_COLS,
    errors="ignore"
).to_dict()


# ============================================================
# PREDICT
# ============================================================

predictor = TacticPredictor()

result = predictor.predict(
    incident_id=incident["sequence_id"],
    features=features
)


# ============================================================
# DISPLAY
# ============================================================

print("\n==============================================")
print("       ML PREDICTOR INTEGRATION TEST")
print("==============================================")

print(f"Incident ID       : {result['incident_id']}")
print(f"Actual Tactic     : {incident['label_tactic']}")
print(f"Predicted Tactic  : {result['predicted_tactic']}")
print(f"Confidence        : {result['confidence']}")
print("\nTop-2 Predictions:")

for item in result["top_2"]:
    print(
        f"  {item['tactic']:<22}"
        f"{item['confidence']:.4f}"
    )

print("==============================================")