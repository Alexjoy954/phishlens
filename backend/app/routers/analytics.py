"""Dashboard and analytics endpoints backed by real SQLite data."""

from fastapi import APIRouter

from app.database import get_dashboard_analytics


router = APIRouter(prefix="/api/analytics", tags=["Analytics"])


@router.get("/dashboard")
def dashboard_analytics():
    """Return aggregated scan statistics, risk distribution, top indicators, and timeline."""
    return get_dashboard_analytics()
