import sys
from pathlib import Path

import pandas as pd

# ============================================================
# PROJECT ROOT
# ============================================================

BASE_DIR = Path(__file__).resolve().parent.parent

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))


# ============================================================
# IMPORTS
# ============================================================

from ml.predict import TacticPredictor
from decision.priority_engine import PriorityEngine


# ============================================================
# DATASET
# ============================================================

SEQUENCES_FILE = BASE_DIR / "data" / "sequences.csv"


# ============================================================
# MAIN
# ============================================================

def main():

    print("=" * 70)
    print("        ML → DECISION ENGINE INTEGRATION TEST")
    print("=" * 70)

    # --------------------------------------------------------
    # Load ML predictor
    # --------------------------------------------------------

    predictor = TacticPredictor()

    print("\n✓ Random Forest model loaded")

    # --------------------------------------------------------
    # Load Decision Engine
    # --------------------------------------------------------

    engine = PriorityEngine()

    print("✓ Priority Engine loaded")

    # --------------------------------------------------------
    # Load dataset
    # --------------------------------------------------------

    if not SEQUENCES_FILE.exists():
        raise FileNotFoundError(
            f"Dataset not found: {SEQUENCES_FILE}"
        )

    df = pd.read_csv(SEQUENCES_FILE)

    # Only test demo scenarios
    demos = df[df["split"] == "demo"].copy()

    if demos.empty:
        raise ValueError(
            "No demo scenarios found in sequences.csv"
        )

    print(
        f"✓ Demo scenarios loaded: {len(demos)}"
    )

    print("\n" + "-" * 70)

    passed = 0
    failed = 0

    # ========================================================
    # TEST EACH DEMO
    # ========================================================

    for _, row in demos.iterrows():

        incident_id = row["sequence_id"]
        dataset_asset_id = row["asset_id"]
        actual_tactic = row["label_tactic"]

        print(f"\n{incident_id}")
        print("-" * 40)

        try:

            # ------------------------------------------------
            # STEP 1 — PREPARE ML FEATURES
            # ------------------------------------------------

            features = {}

            for feature in predictor.feature_columns:

                if feature not in row.index:
                    raise ValueError(
                        f"Missing feature: {feature}"
                    )

                features[feature] = row[feature]

            # ------------------------------------------------
            # STEP 2 — ML PREDICTION
            # ------------------------------------------------

            prediction = predictor.predict(
                incident_id=incident_id,
                features=features
            )

            predicted_tactic = prediction[
                "predicted_tactic"
            ]

            confidence = prediction[
                "confidence"
            ]

            # ------------------------------------------------
            # STEP 3 — MAP ASSET ID
            # ------------------------------------------------

            mapped_asset_id = predictor.map_asset_id(
                dataset_asset_id
            )

            # ------------------------------------------------
            # STEP 4 — AMAN'S DECISION ENGINE
            # ------------------------------------------------

            decision = engine.calculate_priority(
                incident_id=incident_id,
                predicted_tactic=predicted_tactic,
                confidence=confidence,
                asset_id=mapped_asset_id
            )

            # ------------------------------------------------
            # DISPLAY
            # ------------------------------------------------

            print(
                f"Actual Tactic      : "
                f"{actual_tactic}"
            )

            print(
                f"Predicted Tactic   : "
                f"{predicted_tactic}"
            )

            print(
                f"Confidence         : "
                f"{confidence:.4f}"
            )

            print(
                f"Dataset Asset      : "
                f"{dataset_asset_id}"
            )

            print(
                f"Mapped Asset       : "
                f"{mapped_asset_id}"
            )

            print(
                f"Asset Criticality  : "
                f"{decision['asset_criticality']}"
            )

            print(
                f"Tactic Risk        : "
                f"{decision['tactic_risk']}"
            )

            print(
                f"Priority Score     : "
                f"{decision['priority_score']}"
            )

            print(
                f"Severity           : "
                f"{decision['severity']}"
            )

            adaptive = decision[
                "adaptive_decision"
            ]

            print(
                f"Action Level       : "
                f"{adaptive['action_level']}"
            )

            print(
                f"Analyst Approval   : "
                f"{adaptive['requires_analyst_approval']}"
            )

            passed += 1

            print("STATUS             : ✓ PASS")

        except Exception as error:

            failed += 1

            print(
                f"STATUS             : ✗ FAIL"
            )

            print(
                f"ERROR              : {error}"
            )

    # ========================================================
    # FINAL RESULT
    # ========================================================

    print("\n" + "=" * 70)

    print(
        f"SCENARIOS TESTED : {len(demos)}"
    )

    print(
        f"PASSED           : {passed}"
    )

    print(
        f"FAILED           : {failed}"
    )

    print("=" * 70)

    if failed == 0:

        print(
            "\n✅ ALL ML → DECISION ENGINE TESTS PASSED"
        )

    else:

        print(
            "\n❌ SOME INTEGRATION TESTS FAILED"
        )


# ============================================================
# RUN
# ============================================================

if __name__ == "__main__":
    main()