"""
Sequence feature engineering for the Random Forest tactic classifier.

Mirrors `scripts/preprocessing.py::build_sequences` so that features computed
from live `SecurityEvent` rows are identical to the rows in
`data/sequences.csv` the model was trained on.

Only numeric feature columns are produced: label columns and free-text sequence
columns (`event_type_seq`, `process_seq`, `command_seq`, `last_*` strings) are
dropped by the training pipeline and are not needed here.

Categorical encoding uses `data/encoders.json` (0 = unknown), exactly like the
training pipeline, so the backend and the ML scripts encode identically.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

# Repository root holds `ml/` and `models/`; locate it without hard-coding the
# nesting depth of this file, and fall back when a checkout omits those folders.
_MODULE_DIR = Path(__file__).resolve().parent


def _resolve_repo_root(start: Path = _MODULE_DIR) -> Path:
    for candidate in (start, *start.parents):
        if (candidate / "ml" / "predict.py").is_file() and (
            candidate / "models"
        ).is_dir():
            return candidate
    return Path(__file__).resolve().parents[3]


PROJECT_ROOT = _resolve_repo_root()

DEFAULT_MODEL_FILE = PROJECT_ROOT / "models" / "random_forest_tactic_model.joblib"
DEFAULT_ENCODERS_FILE = PROJECT_ROOT / "data" / "encoders.json"
DEFAULT_SCENARIOS_FILE = PROJECT_ROOT / "data" / "attack_scenarios.json"
DEFAULT_ASSET_MAPPING_FILE = PROJECT_ROOT / "config" / "asset_id_mapping.json"


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _user_type(user: Any) -> int:
    """Same classifier as scripts/preprocessing.py::user_type."""
    value = _text(user).lower()
    if "system" in value:
        return 2
    if "adm" in value or "administrator" in value:
        return 1
    return 0


def _is_external_destination(destination_ip: Any) -> int:
    value = _text(destination_ip)
    if not value:
        return 0
    return int(not value.startswith("10."))


def _parse_timestamp(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value
    if value is None:
        return None
    try:
        return datetime.fromisoformat(_text(value))
    except ValueError:
        return None


class MLFeatureBuilder:
    """
    Converts a batch of SecurityEvent payloads (ORM rows or dicts) into the
    numeric feature vector expected by `models/random_forest_tactic_model.joblib`.

    Event field mapping (backend -> dataset):
        host -> asset_id, username -> user, process_name -> process,
        command_line -> command, event_type/timestamp/source_ip/destination_ip
        are identical names.
    """

    def __init__(
        self,
        encoders_file: Path = DEFAULT_ENCODERS_FILE,
        scenarios_file: Path = DEFAULT_SCENARIOS_FILE,
        asset_mapping_file: Path = DEFAULT_ASSET_MAPPING_FILE,
    ) -> None:
        encoders = self._load_json(encoders_file)
        scenarios = self._load_json(scenarios_file)
        asset_mapping = (
            self._load_json(asset_mapping_file)
            if asset_mapping_file.exists()
            else {}
        )

        self._event_type_vocab: Dict[str, int] = encoders.get("event_type", {})
        self._process_vocab: Dict[str, int] = encoders.get("process", {})
        self._event_types: List[str] = sorted(self._event_type_vocab)
        self._asset_ips = self._build_asset_ip_lookup(scenarios, asset_mapping)

    # ------------------------------------------------------------------
    # Loading helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _load_json(path: Path) -> Dict[str, Any]:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _build_asset_ip_lookup(
        scenarios: Dict[str, Any], asset_mapping: Dict[str, Any]
    ) -> Dict[str, str]:
        """
        Resolve any host spelling to the asset's IP.

        Accepts dataset ids (`WS-01`), FQDNs (`ws-01.corp.local`) and the
        backend-facing names (`WORKSTATION-01`) produced by
        config/asset_id_mapping.json.
        """
        lookup: Dict[str, str] = {}
        for asset in scenarios.get("assets", []):
            ip = _text(asset.get("ip"))
            if not ip:
                continue
            for alias in (asset.get("asset_id"), asset.get("hostname")):
                if alias:
                    lookup[_text(alias).upper()] = ip

        if isinstance(asset_mapping, dict):
            for dataset_id, mapped_id in asset_mapping.items():
                ip = lookup.get(_text(dataset_id).upper())
                if ip and mapped_id:
                    lookup.setdefault(_text(mapped_id).upper(), ip)
        return lookup

    def resolve_asset_ip(self, host: Any) -> str:
        return self._asset_ips.get(_text(host).upper(), "")

    # ------------------------------------------------------------------
    # Feature building
    # ------------------------------------------------------------------

    def build(
        self,
        events: Sequence[Dict[str, Any]],
        feature_columns: Optional[Sequence[str]] = None,
    ) -> Dict[str, float]:
        """Return the numeric feature vector for one incident's events."""
        if not events:
            raise ValueError(
                "Cannot build ML features: incident has no events."
            )

        rows = self._normalise_events(events)
        timestamps = [row["_timestamp"] for row in rows]
        if all(ts is not None for ts in timestamps):
            rows.sort(key=lambda row: row["_timestamp"])

        gaps = self._gaps(rows)
        seconds_since_start = self._seconds_since_start(rows)

        processes = [row["process"] for row in rows]
        users = [row["user"] for row in rows]
        last = rows[-1]

        features: Dict[str, float] = {
            "n_events": float(len(rows)),
            "duration_sec": round(max(seconds_since_start), 1),
            "mean_gap_sec": self._mean_gap(gaps),
            "max_gap_sec": round(max(gaps), 1),
            "n_unique_processes": float(len(set(processes))),
            "n_unique_users": float(len(set(users))),
            "n_external_dest": float(
                sum(_is_external_destination(row["destination_ip"]) for row in rows)
            ),
            "n_pivot_src_events": float(
                sum(self._is_pivot(row) for row in rows)
            ),
            "n_admin_user_events": float(
                sum(_user_type(row["user"]) == 1 for row in rows)
            ),
            "n_system_user_events": float(
                sum(_user_type(row["user"]) == 2 for row in rows)
            ),
            "last_event_type_id": float(
                self._event_type_vocab.get(last["event_type"], 0)
            ),
            "last_process_id": float(
                self._process_vocab.get(last["process"], 0)
            ),
            "last_gap_sec": round(gaps[-1], 1),
        }

        for event_type in self._event_types:
            features["count_" + event_type] = float(
                sum(row["event_type"] == event_type for row in rows)
            )

        if feature_columns:
            missing = [c for c in feature_columns if c not in features]
            unknown_counts = [
                c for c in missing if c.startswith("count_")
            ]
            still_missing = [c for c in missing if c not in unknown_counts]
            for column in unknown_counts:
                # An event type the encoder never saw at training time.
                features[column] = 0.0
            if still_missing:
                raise ValueError(
                    f"Model requires features the builder cannot produce: "
                    f"{still_missing}"
                )

        return features

    # ------------------------------------------------------------------
    # Event-level helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _normalise_events(
        events: Sequence[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        rows = []
        for event in events:
            rows.append(
                {
                    "event_type": _text(event.get("event_type")),
                    "process": _text(event.get("process_name")),
                    "user": _text(event.get("username")),
                    "host": event.get("host"),
                    "source_ip": _text(event.get("source_ip")),
                    "destination_ip": _text(event.get("destination_ip")),
                    "_timestamp": _parse_timestamp(event.get("timestamp")),
                }
            )
        return rows

    @staticmethod
    def _gaps(rows: List[Dict[str, Any]]) -> List[float]:
        """Seconds between consecutive events; the first event has gap 0."""
        gaps = [0.0]
        for previous, current in zip(rows, rows[1:]):
            prev_ts, curr_ts = previous["_timestamp"], current["_timestamp"]
            if prev_ts is None or curr_ts is None:
                gaps.append(0.0)
                continue
            delta = (curr_ts - prev_ts).total_seconds()
            gaps.append(round(max(delta, 0.0), 1))
        return gaps

    @staticmethod
    def _seconds_since_start(rows: List[Dict[str, Any]]) -> List[float]:
        known = [row["_timestamp"] for row in rows if row["_timestamp"]]
        if not known:
            return [0.0] * len(rows)
        start = min(known)
        return [
            round((row["_timestamp"] - start).total_seconds(), 1)
            if row["_timestamp"]
            else 0.0
            for row in rows
        ]

    @staticmethod
    def _mean_gap(gaps: List[float]) -> float:
        """Mean of the gaps after the first event (0.0 when only one event)."""
        tail = gaps[1:]
        if not tail:
            return 0.0
        return round(sum(tail) / len(tail), 1)

    def _is_pivot(self, row: Dict[str, Any]) -> int:
        """1 when the event source IP differs from the asset's own IP."""
        asset_ip = self.resolve_asset_ip(row["host"])
        if not asset_ip:
            return 0
        return int(row["source_ip"] != asset_ip)
