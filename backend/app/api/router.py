from fastapi import APIRouter

from app.api import (
    actions,
    analysis,
    analytics,
    assets,
    audit,
    auth,
    configuration,
    evidence,
    events,
    health,
    incident_subresources,
    incidents,
    playbooks,
    predict,
    predictions,
    scenarios,
    statistics,
)

api_router = APIRouter()

# --- Health -----------------------------------------------------------------
api_router.include_router(health.router, prefix="/health", tags=["Health"])

# --- Authentication ---------------------------------------------------------
api_router.include_router(auth.router, prefix="/auth", tags=["Auth"])

# --- Incidents --------------------------------------------------------------
api_router.include_router(incidents.router, prefix="/incidents", tags=["Incidents"])

# --- Nested incident sub-resources (timeline, audit) ------------------------
api_router.include_router(
    incident_subresources.router, prefix="/incidents", tags=["Incident Timeline"]
)

# --- Global audit trail ------------------------------------------------------
api_router.include_router(audit.router, tags=["Audit"])

# --- Event ingestion (attack-simulation pipeline) ---------------------------
api_router.include_router(events.router, prefix="/events", tags=["Events"])

# --- Assets (asset criticality) ---------------------------------------------
api_router.include_router(assets.router, prefix="/assets", tags=["Assets"])

# --- ML predictions ---------------------------------------------------------
api_router.include_router(predictions.router, tags=["Predictions"])

# --- Core adaptive analysis pipeline -----------------------------------------
api_router.include_router(analysis.router, tags=["Analysis"])

# --- Playbooks and human-in-the-loop approvals -------------------------------
api_router.include_router(playbooks.router, tags=["Playbooks"])

# --- Action library ---------------------------------------------------------
api_router.include_router(actions.router, tags=["Actions"])

# --- Dashboard surface (spec sections 5-12) ----------------------------------
api_router.include_router(predict.router, tags=["Predict"])

api_router.include_router(scenarios.router, tags=["Scenarios"])

api_router.include_router(statistics.router, tags=["Statistics"])

api_router.include_router(analytics.router, tags=["Analytics"])

api_router.include_router(configuration.router, tags=["Configuration"])

# --- Evidence log upload ------------------------------------------------------
api_router.include_router(evidence.router, prefix="/evidence", tags=["Evidence"])