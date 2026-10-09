"""
API layer.

Route modules stay thin: they validate input via Pydantic, delegate to the
service layer, and translate domain errors into HTTP responses. No business
rules live here.
"""

from app.api.router import api_router

__all__ = ["api_router"]