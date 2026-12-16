"""Load trained Joblib model (if available) and run URL classification."""

import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

import joblib
import numpy as np

from app.config import settings
from app.models import MLPredictionResult

# Ensure repo root is importable for shared ml.features
REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ml.features import FEATURE_DESCRIPTIONS, FEATURE_NAMES, extract_url_features  # noqa: E402


_CACHED_BUNDLE: Optional[Dict[str, Any]] = None
_CACHED_METRICS: Optional[Dict[str, Any]] = None


def _load_artifacts() -> None:
    global _CACHED_BUNDLE, _CACHED_METRICS
    model_path = Path(settings.ml_model_path)
    metrics_path = Path(settings.ml_metrics_path)

    if model_path.exists() and _CACHED_BUNDLE is None:
        _CACHED_BUNDLE = joblib.load(model_path)

    if metrics_path.exists() and _CACHED_METRICS is None:
        _CACHED_METRICS = json.loads(metrics_path.read_text(encoding="utf-8"))


def get_ml_metrics() -> Dict[str, Any]:
    """Return genuine evaluation metrics from metrics.json, or unavailable status."""
    _load_artifacts()
    if _CACHED_METRICS is not None:
        return _CACHED_METRICS
    return {
        "available": False,
        "message": (
            "No trained ML model is currently loaded. Run 'python -m ml.train --dataset <path>' "
            "with a public phishing/legitimate URL dataset to enable ML predictions."
        ),
    }


def predict_url(url: str) -> MLPredictionResult:
    """Run ML prediction on a URL, or cleanly report unavailability if no model is trained."""
    _load_artifacts()
    if _CACHED_BUNDLE is None:
        return MLPredictionResult(
            available=False,
            limitation_note=(
                "Machine learning prediction is disabled because no trained model artifact "
                "(model.joblib) was found. Rule-based risk scoring remains fully operational."
            ),
        )

    model = _CACHED_BUNDLE["model"]
    model_name = _CACHED_BUNDLE.get("model_name", "Trained Classifier")
    features = np.array([extract_url_features(url)], dtype=float)

    pred_class = int(model.predict(features)[0])
    prob: Optional[float] = None
    if hasattr(model, "predict_proba"):
        prob = round(float(model.predict_proba(features)[0][1]), 4)

    top_features = []
    if _CACHED_METRICS and "top_features" in _CACHED_METRICS:
        feat_map = dict(zip(FEATURE_NAMES, features[0].tolist()))
        for item in _CACHED_METRICS["top_features"][:5]:
            fname = item["feature"]
            top_features.append(
                {
                    "feature": fname,
                    "description": FEATURE_DESCRIPTIONS.get(fname, fname),
                    "importance": item["importance"],
                    "observed_value": feat_map.get(fname),
                }
            )

    return MLPredictionResult(
        available=True,
        model_name=model_name,
        prediction="phishing" if pred_class == 1 else "legitimate",
        phishing_probability=prob,
        top_features=top_features,
        limitation_note=(
            "ML prediction is based solely on lexical URL patterns and is kept separate from "
            "the deterministic rule-based risk score."
        ),
    )
