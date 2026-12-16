"""System health, threat intel status, ML metrics, and scoring weight settings endpoints."""

from fastapi import APIRouter

from app.config import DEFAULT_INDICATOR_WEIGHTS, INDICATOR_DESCRIPTIONS, settings
from app.database import get_weights, save_weights
from app.ml.predictor import get_ml_metrics
from app.models import WeightUpdateRequest


router = APIRouter(prefix="/api", tags=["System"])


@router.get("/health")
def health_check():
    """Service health check."""
    return {"status": "ok", "service": settings.app_name, "environment": settings.app_env}


@router.get("/threat-intel/status")
def threat_intel_status():
    """Return configuration status of optional external threat intelligence providers (never exposes keys)."""
    return {
        "providers": [
            {
                "name": "VirusTotal",
                "configured": bool(settings.virustotal_api_key.strip()),
                "env_var": "VIRUSTOTAL_API_KEY",
                "description": "Multi-engine URL reputation and vendor detection counts (v3 API).",
            },
            {
                "name": "Google Safe Browsing",
                "configured": bool(settings.google_safe_browsing_api_key.strip()),
                "env_var": "GOOGLE_SAFE_BROWSING_API_KEY",
                "description": "Google Safe Browsing v4 social engineering and malware list matching.",
            },
            {
                "name": "URLhaus (abuse.ch)",
                "configured": bool(settings.urlhaus_auth_key.strip()),
                "env_var": "URLHAUS_AUTH_KEY",
                "description": "abuse.ch URLhaus malware distribution URL feed.",
            },
            {
                "name": "PhishTank",
                "configured": bool(settings.phishtank_api_key.strip()),
                "env_var": "PHISHTANK_API_KEY",
                "description": "Community-verified phishing URL database.",
            },
        ]
    }


@router.get("/ml/metrics")
def ml_metrics():
    """Return genuine ML model evaluation metrics or unavailable notice."""
    return get_ml_metrics()


@router.get("/settings/weights")
def read_weights():
    """Get active risk scoring indicator weights and descriptions."""
    weights = get_weights()
    return {
        "weights": weights,
        "defaults": DEFAULT_INDICATOR_WEIGHTS,
        "descriptions": INDICATOR_DESCRIPTIONS,
    }


@router.put("/settings/weights")
def update_weights(payload: WeightUpdateRequest):
    """Update configurable risk scoring weights in SQLite."""
    updated = save_weights(payload.weights)
    return {"weights": updated}
