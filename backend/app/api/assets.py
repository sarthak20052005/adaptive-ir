from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.rbac import require_analyst
from app.db.database import get_db
from app.models.user import User
from app.schemas.asset import AssetCreate, AssetResponse, AssetUpdate
from app.services import asset_service, audit_service

router = APIRouter()

ACTION_CREATE_ASSET = "CREATE_ASSET"
ACTION_UPDATE_ASSET = "UPDATE_ASSET"


@router.post(
    "",
    response_model=AssetResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register an asset with its criticality",
)
async def create_asset(
    asset: AssetCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AssetResponse:
    """
    Register an asset. Asset records are normally supplied by the
    asset-criticality component (team member 3).
    """
    if asset_service.get_asset(db, asset.asset_id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Asset '{asset.asset_id}' already exists",
        )

    created = asset_service.create_asset(db=db, asset=asset)

    audit_service.create_audit_log(
        db=db,
        user_id=current_user.id,
        action=ACTION_CREATE_ASSET,
        details=(
            f"asset_id={created.asset_id}, "
            f"criticality={created.criticality}, "
            f"normalized={created.criticality_normalized}"
        ),
    )
    return created


@router.get("", response_model=list[AssetResponse], summary="List assets")
async def list_assets(
    skip: int = 0,
    limit: int = 100,
    is_active: Optional[bool] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> list[AssetResponse]:
    return asset_service.list_assets(db, skip=skip, limit=limit, is_active=is_active)


@router.get("/{asset_id}", response_model=AssetResponse, summary="Get an asset")
async def get_asset(
    asset_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AssetResponse:
    asset = asset_service.get_asset(db, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    return asset


@router.patch(
    "/{asset_id}",
    response_model=AssetResponse,
    summary="Update an asset (e.g. revised criticality)",
)
async def update_asset(
    asset_id: str,
    payload: AssetUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
) -> AssetResponse:
    asset = asset_service.update_asset(db, asset_id, payload)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")

    audit_service.create_audit_log(
        db=db,
        user_id=current_user.id,
        action=ACTION_UPDATE_ASSET,
        details=(
            f"asset_id={asset_id}, fields="
            + ",".join(sorted(payload.model_dump(exclude_unset=True)))
        ),
    )
    return asset