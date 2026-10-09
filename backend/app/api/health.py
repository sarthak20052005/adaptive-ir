from datetime import datetime, timezone

from fastapi import APIRouter

from app.config import settings

router = APIRouter()


@router.get("")
async def health_check():
    """
    Liveness / readiness probe.

    Deliberately unauthenticated so container orchestrators and load balancers
    can call it without credentials. It exposes no sensitive data.
    """
    return {
        "status": "healthy",
        "service": "incident-response-playbook-generator",
        "version": "1.0.0",
        "environment": settings.environment,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }