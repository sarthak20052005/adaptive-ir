from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

from app.api.router import api_router
from app.config import settings
from app.logging_config import setup_logging

logger = setup_logging(settings.log_level)

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "Frontend"
FRONTEND_HTML = FRONTEND_DIR / "nexus-ir-v3.html"


def _safe_db_label(database_url: str) -> str:
    """Return a database label with credentials stripped so it is safe to log."""
    if "@" not in database_url:
        return database_url
    scheme, rest = database_url.split("://", 1)
    _, host = rest.rsplit("@", 1)
    return f"{scheme}://***@{host}"


@asynccontextmanager
async def lifespan(application: FastAPI):
    logger.info(
        "application.startup",
        environment=settings.environment,
        api_prefix=settings.api_prefix,
        database_url=_safe_db_label(settings.database_url),
    )
    yield
    logger.info("application.shutdown")


app = FastAPI(
    title="Adaptive Incident Response Playbook Generator",
    description=(
        "Academic PBL research prototype. Recommends and prioritises incident "
        "response actions for SOC analysts using the predicted MITRE ATT&CK "
        "tactic, asset criticality and model confidence.\n\n"
        "This service does NOT execute response actions autonomously. It ranks "
        "and explains recommended actions, and flags irreversible or high-impact "
        "actions as requiring explicit analyst approval (human-in-the-loop)."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix=settings.api_prefix)


@app.get("/", include_in_schema=False)
async def serve_frontend() -> FileResponse:
    """Serve the single-page dashboard so it calls the API same-origin."""
    return FileResponse(FRONTEND_HTML)