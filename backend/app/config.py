"""
Application configuration.

All settings are environment-driven (12-factor) and validated by Pydantic
Settings. `.env.example` documents every variable.
"""

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- Database -----------------------------------------------------------
    database_url: str = Field(
        default="sqlite:///./incident_response.db",
        description="SQLAlchemy URL. PostgreSQL in deployment, SQLite locally.",
    )

    # --- JWT ----------------------------------------------------------------
    secret_key: str = Field(
        default="development-secret-key-change-in-production",
        description="HMAC signing key for access tokens.",
    )
    algorithm: str = Field(default="HS256", description="JWT signing algorithm.")
    access_token_expire_minutes: int = Field(default=30, ge=1)

    # --- CORS ---------------------------------------------------------------
    allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://localhost:5173"],
        description="Origins permitted to call the API from a browser.",
    )

    # --- App ----------------------------------------------------------------
    environment: str = Field(default="development")
    log_level: str = Field(default="INFO")
    api_prefix: str = Field(default="/api")
    debug: bool = Field(default=False)

    # --- Prediction backend -------------------------------------------------
    prediction_backend: str = Field(
        default="mock",
        description="'mock' today; switch to 'ml' once the ML service is delivered.",
    )
    ml_service_url: str | None = Field(
        default=None, description="Base URL of the ML inference service (future)."
    )
    ml_model_path: str | None = Field(
        default=None,
        description=(
            "Path to the trained Random Forest artifact. Defaults to "
            "<repo>/models/random_forest_tactic_model.joblib."
        ),
    )

    # --- Domain tuning ------------------------------------------------------
    @field_validator("prediction_backend")
    @classmethod
    def validate_prediction_backend(cls, value: str) -> str:
        allowed = {"mock", "ml"}
        if value not in allowed:
            raise ValueError(
                f"prediction_backend must be one of {sorted(allowed)}, got {value!r}"
            )
        return value

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def split_origins(cls, value: object) -> object:
        """Accept a comma-separated string for ALLOWED_ORIGINS."""
        if isinstance(value, str):
            origins = [item.strip() for item in value.split(",") if item.strip()]
            return origins or ["http://localhost:3000"]
        return value

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in {"production", "prod"}


@lru_cache
def get_settings() -> Settings:
    """Return the cached Settings instance."""
    return Settings()


settings = get_settings()