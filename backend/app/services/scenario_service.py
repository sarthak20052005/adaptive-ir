"""
Scenario service: the ten demonstration scenarios.

Scenarios are loaded from data/demo_incidents.json (Module 1 artefact) and run
through THE SAME pipeline as any other incident:

    events -> prediction provider -> asset criticality -> priority engine ->
    action ranker -> playbook -> investigation view

Nothing here hard-codes a severity or a playbook: running a scenario produces
whatever the engines actually compute.
"""

import csv
import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models.incident import Incident
from app.schemas.asset import AssetCreate
from app.schemas.event import SecurityEventCreate
from app.schemas.incident import IncidentCreate
from app.services import (
    analysis_service,
    asset_service,
    event_service,
    incident_service,
    investigation_service,
)

ROOT = Path(__file__).resolve().parents[3]
SCENARIOS_FILE = ROOT / "data" / "demo_incidents.json"
ASSETS_FILE = ROOT / "data" / "attack_scenarios.json"
DEMO_EVENTS_FILE = ROOT / "data" / "demo_events.csv"

# Display order expected by the dashboard (S1 .. S10).
ASSET_TYPE_BY_ID = {
    "WS-01": "Workstation",
    "DEV-01": "Development VM",
    "WEB-01": "Web Server",
    "FS-01": "File Server",
    "DB-01": "Database",
    "CDB-01": "Database",
    "DC-01": "Domain Controller",
}


class ScenarioNotFoundError(Exception):
    """Raised when a scenario id does not exist."""


@lru_cache(maxsize=1)
def _load_scenarios() -> List[Dict[str, Any]]:
    with open(SCENARIOS_FILE, "r", encoding="utf-8") as handle:
        return json.load(handle)


@lru_cache(maxsize=1)
def _load_assets() -> List[Dict[str, Any]]:
    with open(ASSETS_FILE, "r", encoding="utf-8") as handle:
        return json.load(handle)["assets"]


@lru_cache(maxsize=1)
def _load_event_labels() -> Dict[str, Dict[str, str]]:
    """event_id -> {technique, tactic} ground truth labels for the timeline."""
    labels: Dict[str, Dict[str, str]] = {}
    if not DEMO_EVENTS_FILE.exists():
        return labels
    with open(DEMO_EVENTS_FILE, "r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            labels[row["event_id"]] = {
                "technique": row.get("technique", ""),
                "tactic": row.get("tactic", ""),
            }
    return labels


def normalize_scenario_id(scenario_id: str) -> str:
    """Accept 'S1', 's01', 'S01' -> canonical display id 'S1'."""
    value = str(scenario_id).strip().upper()
    if not value.startswith("S"):
        raise ScenarioNotFoundError(f"Unknown scenario: {scenario_id!r}")
    try:
        number = int(value[1:])
    except ValueError as exc:
        raise ScenarioNotFoundError(f"Unknown scenario: {scenario_id!r}") from exc
    return f"S{number}"


def _canonical_number(scenario: Dict[str, Any]) -> int:
    return int(str(scenario["scenario_id"]).lstrip("Ss"))


def _find_scenario(scenario_id: str) -> Dict[str, Any]:
    canonical = normalize_scenario_id(scenario_id)
    for scenario in _load_scenarios():
        if f"S{_canonical_number(scenario)}" == canonical:
            return scenario
    raise ScenarioNotFoundError(f"Unknown scenario: {scenario_id!r}")


def list_scenarios() -> List[Dict[str, Any]]:
    """Summary of every demo scenario (S1 .. S10), sorted by number."""
    scenarios = sorted(_load_scenarios(), key=_canonical_number)
    return [
        {
            "scenario_id": f"S{_canonical_number(scenario)}",
            "name": scenario["name"],
            "expected_tactic": scenario["expected_tactic"],
            "expected_priority": scenario["expected_priority"],
            "asset_id": scenario["asset_id"],
            "incident_id": scenario["incident_id"],
            "event_count": len(scenario["events"]),
            "techniques": _unique_techniques(scenario),
        }
        for scenario in scenarios
    ]


def get_scenario(scenario_id: str) -> Dict[str, Any]:
    """Full scenario definition including its event sequence."""
    scenario = _find_scenario(scenario_id)
    asset_meta = next(
        (a for a in _load_assets() if a["asset_id"] == scenario["asset_id"]),
        {},
    )
    labels = _load_event_labels()
    events = []
    for event in scenario["events"]:
        label = labels.get(event["event_id"], {})
        enriched = dict(event)
        enriched.setdefault("technique", label.get("technique", ""))
        enriched.setdefault("tactic", label.get("tactic", ""))
        events.append(enriched)

    return {
        "scenario_id": f"S{_canonical_number(scenario)}",
        "name": scenario["name"],
        "expected_tactic": scenario["expected_tactic"],
        "expected_priority": scenario["expected_priority"],
        "asset_id": scenario["asset_id"],
        "asset_name": asset_meta.get("name"),
        "incident_id": scenario["incident_id"],
        "event_count": len(events),
        "techniques": _unique_techniques(scenario),
        "events": events,
    }


def _unique_techniques(scenario: Dict[str, Any]) -> List[str]:
    labels = _load_event_labels()
    techniques: List[str] = []
    for event in scenario["events"]:
        technique = event.get("technique") or labels.get(
            event["event_id"], {}
        ).get("technique", "")
        if technique and technique not in techniques:
            techniques.append(technique)
    return techniques


# ---------------------------------------------------------------------------
# Asset bootstrap
# ---------------------------------------------------------------------------

def ensure_demo_assets(db: Session) -> Dict[str, Any]:
    """Create any dataset assets that are missing from the registry."""
    created, existing = [], []
    for asset in _load_assets():
        if asset_service.get_asset(db, asset["asset_id"]) is not None:
            existing.append(asset["asset_id"])
            continue
        created.append(
            asset_service.create_asset(
                db,
                AssetCreate(
                    asset_id=asset["asset_id"],
                    hostname=asset.get("hostname", asset["asset_id"]),
                    asset_type=ASSET_TYPE_BY_ID.get(
                        asset["asset_id"], "Unknown"
                    ),
                    business_role=asset.get("name"),
                    owner="soc-team",
                    environment="production",
                    criticality=int(asset.get("criticality_hint", 2)),
                    location="datacenter-1",
                    is_active=True,
                ),
            ).asset_id,
        )
    return {"created": created, "existing": existing}


# ---------------------------------------------------------------------------
# Scenario run
# ---------------------------------------------------------------------------

def run_scenario(db: Session, scenario_id: str, user_id: int) -> Dict[str, Any]:
    """
    Execute a demonstration scenario end to end.

    Idempotent: a scenario that has already been analyzed returns its existing
    investigation instead of creating duplicate predictions/playbooks.
    """
    scenario = _find_scenario(scenario_id)
    ensure_demo_assets(db)

    incident = incident_service.get_incident(db, scenario["incident_id"])
    if incident is None:
        asset = asset_service.get_asset(db, scenario["asset_id"])
        incident = incident_service.create_incident(
            db,
            IncidentCreate(
                incident_id=scenario["incident_id"],
                scenario_id=f"S{_canonical_number(scenario)}",
                title=scenario["name"],
                description=(
                    f"Demonstration scenario S{_canonical_number(scenario)} "
                    f"from the attack-simulation dataset."
                ),
                status="NEW",
                asset_id=asset.id if asset else None,
            ),
        )

    if not incident.events:
        _ingest_scenario_events(db, incident, scenario)

    if not incident.predicted_tactic:
        analysis = analysis_service.analyze_incident(
            db=db, incident=incident, user_id=user_id
        )
        if analysis.get("risk_level"):
            incident.severity = analysis["risk_level"].title()
            db.commit()
            db.refresh(incident)

    db.refresh(incident)
    return investigation_service.build_investigation(db, incident)


def _ingest_scenario_events(
    db: Session, incident: Incident, scenario: Dict[str, Any]
) -> None:
    labels = _load_event_labels()
    payloads = []
    for event in scenario["events"]:
        label = labels.get(event["event_id"], {})
        technique = event.get("technique") or label.get("technique") or None
        payloads.append(
            SecurityEventCreate(
                incident_id=incident.id,
                event_id=event["event_id"],
                timestamp=event["timestamp"],
                host=event["asset_id"],
                event_type=event["event_type"],
                username=event["user"],
                process_name=event["process"],
                command_line=event["command"],
                source_ip=event["source_ip"],
                destination_ip=event.get("destination_ip") or None,
                technique_id=technique if technique else None,
                tactic=label.get("tactic") or None,
            )
        )
    event_service.create_events_bulk(db=db, events=payloads)


def get_investigation_for_scenario(
    db: Session, scenario_id: str
) -> Optional[Dict[str, Any]]:
    """Investigation for a scenario's incident, or None if never run."""
    scenario = _find_scenario(scenario_id)
    incident = incident_service.get_incident(db, scenario["incident_id"])
    if incident is None:
        return None
    return investigation_service.build_investigation(db, incident)
