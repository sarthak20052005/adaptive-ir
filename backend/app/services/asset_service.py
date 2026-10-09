from typing import List, Optional

from sqlalchemy.orm import Session

from app.core.constants import (
    ASSET_CRITICALITY_MAPPING,
    HIGH_CRITICALITY_THRESHOLD,
)
from app.models.asset import Asset
from app.schemas.asset import AssetCreate, AssetUpdate


def normalize_criticality(criticality: int) -> float:
    """
    Map raw criticality (1-4) to the 0-1 range used by the priority engine.

    1 -> 0.25 (LOW), 2 -> 0.50 (MEDIUM), 3 -> 0.75 (HIGH), 4 -> 1.00 (CRITICAL)
    """
    if criticality not in ASSET_CRITICALITY_MAPPING:
        raise ValueError(
            f"criticality must be one of {sorted(ASSET_CRITICALITY_MAPPING)}, "
            f"got {criticality!r}"
        )
    return ASSET_CRITICALITY_MAPPING[criticality]


def is_high_criticality(criticality: int) -> bool:
    """True when the asset is HIGH or CRITICAL (a high-value target)."""
    return criticality >= HIGH_CRITICALITY_THRESHOLD


def create_asset(db: Session, asset: AssetCreate) -> Asset:
    """Persist an asset, deriving the normalised criticality when not supplied."""
    normalized = asset.criticality_normalized
    if normalized is None:
        normalized = normalize_criticality(asset.criticality)

    db_asset = Asset(
        asset_id=asset.asset_id,
        hostname=asset.hostname,
        asset_type=asset.asset_type,
        business_role=asset.business_role,
        owner=asset.owner,
        environment=asset.environment,
        criticality=asset.criticality,
        criticality_normalized=normalized,
        location=asset.location,
        is_active=asset.is_active,
    )
    db.add(db_asset)
    db.commit()
    db.refresh(db_asset)
    return db_asset


def get_asset(db: Session, asset_id: str) -> Optional[Asset]:
    """Fetch an asset by its business identifier (e.g. DC-01)."""
    return db.query(Asset).filter(Asset.asset_id == asset_id).first()


def get_asset_by_id(db: Session, db_id: int) -> Optional[Asset]:
    return db.query(Asset).filter(Asset.id == db_id).first()


def list_assets(
    db: Session,
    skip: int = 0,
    limit: int = 100,
    is_active: Optional[bool] = None,
) -> List[Asset]:
    query = db.query(Asset)
    if is_active is not None:
        query = query.filter(Asset.is_active == is_active)
    return query.order_by(Asset.asset_id.asc()).offset(skip).limit(limit).all()


def update_asset(
    db: Session, asset_id: str, payload: AssetUpdate
) -> Optional[Asset]:
    """Apply a partial update, recomputing normalised criticality if needed."""
    db_asset = get_asset(db, asset_id)
    if db_asset is None:
        return None

    changes = payload.model_dump(exclude_unset=True)
    if "criticality" in changes and changes["criticality"] is not None:
        changes["criticality_normalized"] = normalize_criticality(
            changes["criticality"]
        )

    for field, value in changes.items():
        setattr(db_asset, field, value)

    db.commit()
    db.refresh(db_asset)
    return db_asset