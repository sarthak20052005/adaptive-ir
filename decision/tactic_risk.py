import json
from pathlib import Path


class TacticRisk:

    def __init__(self, config_path="config/tactic_risk.json"):
        self.config_path = Path(config_path)
        self.risks = self._load_risks()

    def _load_risks(self):
        if not self.config_path.exists():
            raise FileNotFoundError(
                f"Tactic risk configuration not found: {self.config_path}"
            )

        with open(self.config_path, "r", encoding="utf-8") as file:
            return json.load(file)

    def get_risk(self, tactic):
        if tactic not in self.risks:
            raise ValueError(f"Unknown tactic: {tactic}")

        return self.risks[tactic]