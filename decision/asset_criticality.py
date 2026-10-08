import json
from pathlib import Path


class AssetCriticality:
    def __init__(self, config_path="config/assets.json"):
        self.config_path = Path(config_path)
        self.assets = self._load_assets()

    def _load_assets(self):
        if not self.config_path.exists():
            raise FileNotFoundError(
                f"Asset configuration not found: {self.config_path}"
            )

        with open(self.config_path, "r", encoding="utf-8") as file:
            return json.load(file)

    def get_asset(self, asset_id):
        if asset_id not in self.assets:
            raise ValueError(f"Unknown asset: {asset_id}")

        return self.assets[asset_id]

    def get_criticality(self, asset_id):
        asset = self.get_asset(asset_id)
        return asset["criticality"]

    def normalize(self, criticality):
        """
        Convert criticality from 1-4 scale to 0-1 scale.
        """
        if not 1 <= criticality <= 4:
            raise ValueError(
                "Asset criticality must be between 1 and 4."
            )

        return (criticality - 1) / 3

    def get_normalized_criticality(self, asset_id):
        criticality = self.get_criticality(asset_id)
        return self.normalize(criticality)