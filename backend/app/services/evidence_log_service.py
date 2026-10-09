"""
Evidence log upload: parse a raw log/CSV/JSON file into dataset-shaped events,
run it through the exact same engine pipeline as any other incident, and return
the investigation object (prediction + static & adaptive playbooks).

Supported formats (detected by file extension, then content):
  .csv / .tsv   — delimited files with a header row of dataset-style columns
  .json         — {"events": [...]} or a plain array of event objects
  .jsonl/.ndjson— one JSON event object per line
  .txt / .log   — headerless plain text, or a delimited file with a header
"""

import csv
import io
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.schemas.asset import AssetCreate
from app.schemas.event import SecurityEventCreate
from app.schemas.incident import IncidentCreate
from app.services import (
    analysis_service,
    asset_service,
    audit_service,
    event_service,
    incident_service,
    investigation_service,
)

MAX_EVIDENCE_EVENTS = 2000

# Amounts applied when the upload does not reference an existing asset.
DEFAULT_ASSET_TYPE = "Security Log Source"
DEFAULT_CRITICALITY = 2
DEFAULT_BUSINESS_ROLE = "Uploaded evidence source"

_INCIDENT_ID_PREFIX = "EV-"

_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

_COLUMN_ALIASES: Dict[str, tuple] = {
    "event_id": ("event_id", "id", "eventid", "event"),
    "timestamp": ("timestamp", "time", "date", "datetime", "@timestamp"),
    "asset_id": ("asset_id", "host", "hostname", "src_host", "machine", "device"),
    "event_type": ("event_type", "eventtype", "type", "category", "log_source"),
    "source": ("source", "log_source", "src"),
    "user": ("user", "username", "user_name", "account", "principal", "domain\\user"),
    "process": ("process", "process_name", "image", "exe", "proc"),
    "command": (
        "command", "command_line", "commandline", "cmdline", "cmd", "arguments",
    ),
    "source_ip": ("source_ip", "src_ip", "host_ip", "sourceaddress", "ip"),
    "destination_ip": ("destination_ip", "dest_ip", "dst_ip", "destinationaddress"),
    "technique": ("technique", "technique_id", "techniqueid"),
    "tactic": ("tactic", "tactic_name", "mitre_tactic"),
}

_PRIMARY_COLUMNS = (
    "timestamp", "event_type", "process", "command", "user", "source_ip",
)


def _value(record: Dict[str, str], field: str) -> Optional[str]:
    """First non-empty value for a dataset field across its accepted aliases."""
    lower = {str(key).strip().lower(): value for key, value in record.items()}
    for alias in _COLUMN_ALIASES[field]:
        value = lower.get(alias.lower())
        if value is not None and str(value).strip():
            return str(value).strip()
    return None


def _sanitise_technique(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    value = value.strip()
    return value if _TECHNIQUE_RE.match(value) else None


def _normalise_row(record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    row = {
        "event_id": _value(record, "event_id"),
        "timestamp": _value(record, "timestamp"),
        "asset_id": _value(record, "asset_id"),
        "event_type": _value(record, "event_type"),
        "source": _value(record, "source"),
        "user": _value(record, "user"),
        "process": _value(record, "process"),
        "command": _value(record, "command"),
        "source_ip": _value(record, "source_ip"),
        "destination_ip": _value(record, "destination_ip"),
        "technique": _sanitise_technique(_value(record, "technique")),
        "tactic": _value(record, "tactic"),
    }
    has_signal = any(row[column] for column in _PRIMARY_COLUMNS)
    if not has_signal:
        return None
    row["timestamp"] = _value(record, "timestamp")
    return row


def _merge_nested(record: Dict[str, Any]) -> Dict[str, Any]:
    """JSON events may nest fields (log, event) or use keys with a prefix."""
    merged: Dict[str, Any] = {}
    for key, value in record.items():
        merged[key] = value
    return merged


def _parse_delimited(text: str) -> List[Dict[str, Any]]:
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return []

    has_tab = any("\t" in line for line in lines[:6])
    has_comma = any("," in line for line in lines[:6])
    delim = "\t" if has_tab and not has_comma else ","

    reader = csv.DictReader(io.StringIO(text), delimiter=delim)
    if not reader.fieldnames:
        return []

    header = {str(header).strip().lower() for header in reader.fieldnames if header}
    known = {alias for aliases in _COLUMN_ALIASES.values() for alias in aliases}
    if not header & known:
        return []

    rows = []
    for record in reader:
        row = _normalise_row(record)
        if row:
            rows.append(row)
    return rows


def _wrap_plain_line(line: str) -> Dict[str, Any]:
    row: Dict[str, Any] = {
        "event_type": "log_line",
        "source": "Uploaded Log",
        "command": line[:2000],
    }
    return row


def _parse_plain_text(text: str) -> List[Dict[str, Any]]:
    line = next((ln for ln in text.splitlines() if ln.strip()), "")
    header_candidate = line.split("\t" if "\t" in line else ",")
    known = {alias for aliases in _COLUMN_ALIASES.values() for alias in aliases}
    if any(token.strip().lower() in known for token in header_candidate):
        return _parse_delimited(text)

    rows = []
    for raw_line in text.splitlines():
        raw_line = raw_line.strip()
        if not raw_line:
            continue
        if raw_line.startswith("{"):
            try:
                record = json.loads(raw_line)
                if isinstance(record, dict):
                    row = _normalise_row(_merge_nested(record))
                    if row:
                        rows.append(row)
                        continue
            except json.JSONDecodeError:
                pass
        rows.append(_wrap_plain_line(raw_line))
    return rows


def parse_log(text: str, filename: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Parse raw upload content into a list of dataset-shaped events.

    Raises ValueError with a user-facing message when nothing usable is found.
    """
    name = (filename or "evidence").lower()
    ext = name.rsplit(".", 1)[-1] if "." in name else ""
    content = text.lstrip("\ufeff")
    if not content.strip():
        raise ValueError("Empty file: no log content was provided.")

    if ext in ("json",):
        try:
            payload = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ValueError(f"File is not valid JSON: {exc.msg}") from exc
        records: List[Dict[str, Any]]
        if isinstance(payload, list):
            records = payload
        elif isinstance(payload, dict):
            nested = payload.get("events") or payload.get("logs") or payload.get("data")
            records = nested if isinstance(nested, list) else [payload]
        else:
            raise ValueError("JSON file must be an array of events or an objects list.")
        rows = []
        for record in records:
            if not isinstance(record, dict):
                candidate = {"command": str(record)[:2000], "event_type": "log_line"}
            else:
                candidate = record
            row = _normalise_row(_merge_nested(candidate))
            if row:
                rows.append(row)
        return _check_limit(rows)

    if ext in ("jsonl", "ndjson"):
        rows = []
        for raw_line in content.splitlines():
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            try:
                record = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line: {exc.msg}") from exc
            row = _normalise_row(_merge_nested(record))
            if row:
                rows.append(row)
        return _check_limit(rows)

    if ext in ("txt", "log"):
        return _check_limit(_parse_plain_text(content))

    rows = _parse_delimited(content)
    if rows:
        return _check_limit(rows)
    if ext in ("csv", "tsv"):
        raise ValueError(
            "No events could be parsed. Use a header row with columns such as "
            "timestamp, asset_id, event_type, user, process, command, "
            "source_ip, destination_ip."
        )
    return _check_limit(_parse_plain_text(content))


def _check_limit(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not rows:
        raise ValueError("No security events could be parsed from the file.")
    if len(rows) > MAX_EVIDENCE_EVENTS:
        raise ValueError(
            f"File contains {len(rows)} events; limit is "
            f"{MAX_EVIDENCE_EVENTS} per upload."
        )
    return rows


def _parse_timestamp(value: Optional[str]):
    if not value:
        return None
    value = str(value).strip()
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%d/%m/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
    ):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _generate_incident_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    suffix = uuid.uuid4().hex[:6].upper()
    return f"{_INCIDENT_ID_PREFIX}{stamp}-{suffix}"


def _resolve_asset(
    db: Session, asset_id: Optional[str], events: List[Dict[str, Any]]
):
    """Reuse a named asset, match one by event host, else mint an ad-hoc one."""
    if asset_id:
        asset = asset_service.get_asset(db, asset_id)
        if asset is None:
            raise ValueError(f"Asset '{asset_id}' was not found.")
        return asset

    hosts = [e.get("asset_id") for e in events if e.get("asset_id")]
    host = hosts[0] if hosts else None
    if host:
        matched = asset_service.get_asset(db, host)
        if matched:
            return matched

    asset_key = host or "EVIDENCE-UPLOAD"
    try:
        return asset_service.create_asset(
            db,
            AssetCreate(
                asset_id=asset_key,
                hostname=host or "evidence-upload",
                asset_type=DEFAULT_ASSET_TYPE,
                business_role=DEFAULT_BUSINESS_ROLE,
                owner="Uploaded Evidence",
                environment="Uploaded",
                criticality=DEFAULT_CRITICALITY,
            ),
        )
    except Exception:  # noqa: BLE001 - asset_id race with a concurrent upload
        existing = asset_service.get_asset(db, asset_key)
        if existing:
            return existing
        raise


def run_evidence_analysis(
    db: Session,
    *,
    filename: str,
    content: str,
    incident_id: Optional[str],
    title: Optional[str],
    asset_id: Optional[str],
    user_id: int,
) -> Dict[str, Any]:
    """
    Full pipeline for an uploaded evidence file:

        parse -> incident + asset -> ingest events -> analyze
          (prediction -> priority -> static & adaptive playbook) -> investigation
    """
    events = parse_log(content, filename)
    if not events:
        raise ValueError("No security events could be parsed from the file.")

    asset = _resolve_asset(db, asset_id, events)

    resolved_id = incident_id.strip() if incident_id and incident_id.strip() else _generate_incident_id()
    resolved_title = title.strip() if title and title.strip() else f"Uploaded evidence: {filename[:80]}"

    if incident_service.get_incident(db, resolved_id):
        raise ValueError(f"Incident '{resolved_id}' already exists.")

    db_incident = incident_service.create_incident(
        db,
        IncidentCreate(
            incident_id=resolved_id,
            title=resolved_title,
            description=(
                f"{len(events)} events parsed from uploaded evidence "
                f"{filename[:120]}."
            ),
            status="NEW",
            asset_id=asset.id,
        ),
    )

    batch = []
    for index, event in enumerate(events):
        batch.append(
            SecurityEventCreate(
                incident_id=db_incident.id,
                timestamp=_parse_timestamp(event.get("timestamp")),
                host=event.get("asset_id"),
                username=event.get("user"),
                event_id=event.get("event_id") or f"EV-{db_incident.id}-{index + 1:05d}",
                event_type=event.get("event_type"),
                process_name=event.get("process"),
                command_line=event.get("command"),
                source_ip=event.get("source_ip"),
                destination_ip=event.get("destination_ip"),
                technique_id=event.get("technique"),
                tactic=event.get("tactic"),
            )
        )
    event_service.create_events_bulk(db, batch)

    analysis_service.analyze_incident(db, db_incident, user_id)

    audit_service.create_audit_log(
        db,
        user_id=user_id,
        incident_id=db_incident.id,
        action="EVIDENCE_UPLOAD",
        details=(
            f"filename={filename[:120]}, events={len(batch)}, "
            f"tactic={db_incident.predicted_tactic}, "
            f"risk={db_incident.risk_level}"
        ),
    )

    return investigation_service.build_investigation(db, db_incident)