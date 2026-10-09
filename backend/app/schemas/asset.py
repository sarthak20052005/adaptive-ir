from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

CRITICALITY_MIN = 1
CRITICALITY_MAX = 4

CRITICALITY_LABELS = {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}


def _validate_criticality(value: int | None) -> int | None:
    if value is None:
        return value
    if value < CRITICALITY_MIN or value > CRITICALITY_MAX:
        raise ValueError(
            f"criticality must be between {CRITICALITY_MIN} and {CRITICALITY_MAX} "
            f"(1=LOW, 2=MEDIUM, 3=HIGH, 4=CRITICAL), got {value}"
        )
    return value


class AssetBase(BaseModel):
    asset_id: str = Field(min_length=1, max_length=50)
    hostname: str = Field(min_length=1, max_length=100)
    asset_type: str = Field(min_length=1, max_length=100)
    business_role: str | None = Field(default=None, max_length=100)
    owner: str | None = Field(default=None, max_length=100)
    environment: str | None = Field(default=None, max_length=50)
    criticality: int = Field(
        ge=CRITICALITY_MIN, le=CRITICALITY_MAX,
        description="1=LOW, 2=MEDIUM, 3=HIGH, 4=CRITICAL",
    )
    location: str | None = Field(default=None, max_length=100)

    _check = field_validator("criticality")(_validate_criticality)


class AssetCreate(AssetBase):
    is_active: bool = True
    criticality_normalized: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description=(
            "Optional override. Normally derived from `criticality` "
            "(1->0.25, 2->0.50, 3->0.75, 4->1.00)."
        ),
    )


class AssetUpdate(BaseModel):
    hostname: str | None = Field(default=None, max_length=100)
    asset_type: str | None = Field(default=None, max_length=100)
    business_role: str | None = Field(default=None, max_length=100)
    owner: str | None = Field(default=None, max_length=100)
    environment: str | None = Field(default=None, max_length=50)
    criticality: int | None = Field(
        default=None, ge=CRITICALITY_MIN, le=CRITICALITY_MAX
    )
    location: str | None = Field(default=None, max_length=100)
    is_active: bool | None = None

    _check = field_validator("criticality")(_validate_criticality)


class AssetResponse(AssetBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    criticality_normalized: float | None = None
    is_active: bool = True
    created_at: Any
    updated_at: Any