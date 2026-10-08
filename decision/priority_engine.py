from decision.asset_criticality import AssetCriticality
from decision.tactic_risk import TacticRisk
from decision.severity import Severity


class PriorityEngine:

    # Prototype weights defined in the project specification
    TACTIC_WEIGHT = 0.45
    ASSET_WEIGHT = 0.40
    CONFIDENCE_WEIGHT = 0.15

    def __init__(
        self,
        asset_config="config/assets.json",
        tactic_config="config/tactic_risk.json"
    ):
        self.asset_engine = AssetCriticality(asset_config)
        self.tactic_engine = TacticRisk(tactic_config)
        self.severity_engine = Severity()

    def calculate_priority(
        self,
        incident_id,
        predicted_tactic,
        confidence,
        asset_id
    ):
        """
        Calculate the adaptive incident priority.

        Inputs:
            incident_id       : Unique incident identifier
            predicted_tactic  : ML predicted MITRE ATT&CK tactic
            confidence        : ML prediction confidence (0-1)
            asset_id          : Affected asset identifier

        Returns:
            Dictionary containing all decision-engine outputs.
        """

        # Validate ML confidence
        if not 0 <= confidence <= 1:
            raise ValueError(
                "Prediction confidence must be between 0 and 1."
            )

        # Get asset information
        criticality = self.asset_engine.get_criticality(asset_id)

        normalized_criticality = (
            self.asset_engine.get_normalized_criticality(asset_id)
        )

        # Get risk associated with predicted tactic
        tactic_risk = self.tactic_engine.get_risk(
            predicted_tactic
        )

        # Calculate priority score
        priority_score = (
            self.TACTIC_WEIGHT * tactic_risk
            + self.ASSET_WEIGHT * normalized_criticality
            + self.CONFIDENCE_WEIGHT * confidence
        )

        # Determine severity
        severity = self.severity_engine.calculate(
            priority_score
        )

        # Create decision object
        result = {
            "incident_id": incident_id,
            "predicted_tactic": predicted_tactic,
            "confidence": round(confidence, 4),
            "asset_id": asset_id,
            "asset_criticality": criticality,
            "normalized_criticality": round(
                normalized_criticality, 4
            ),
            "tactic_risk": round(tactic_risk, 4),
            "priority_score": round(priority_score, 4),
            "severity": severity
        }

        # Add adaptive decision
        result["adaptive_decision"] = self.adaptive_decision(
            result
        )

        return result

    def adaptive_decision(self, result):
        """
        Determine the appropriate response priority
        based on calculated severity and asset criticality.

        Actions remain recommendations and require
        analyst approval.
        """

        severity = result["severity"]
        tactic = result["predicted_tactic"]
        criticality = result["asset_criticality"]

        if severity == "Critical":
            action_level = "Immediate analyst review"

        elif severity == "High":
            action_level = "High-priority analyst review"

        elif severity == "Medium":
            action_level = "Standard analyst investigation"

        else:
            action_level = "Low-priority monitoring"

        reason = (
            f"{tactic} detected on an asset with "
            f"criticality {criticality}; calculated "
            f"severity is {severity}."
        )

        return {
            "action_level": action_level,
            "reason": reason,
            "requires_analyst_approval": True
        }