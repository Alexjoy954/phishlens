"""
Train and evaluate PhishLens phishing URL classifiers with domain-aware splitting.

Usage:
    python -m ml.train --dataset ml/datasets/your_dataset.csv
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ml.features import FEATURE_DESCRIPTIONS, FEATURE_NAMES, extract_registered_domain, extract_url_features


ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"


def _evaluate_model(name: str, model: Any, X_test: np.ndarray, y_test: np.ndarray) -> Dict[str, Any]:
    """Compute genuine classification metrics on the held-out domain-grouped test set."""
    y_pred = model.predict(X_test)
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    return {
        "model_name": name,
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
    }


def _extract_feature_importance(model: Any) -> list[dict[str, Any]]:
    """Extract normalized feature importance / coefficient magnitudes."""
    if isinstance(model, Pipeline):
        clf = model.named_steps.get("clf")
        if hasattr(clf, "coef_"):
            raw = np.abs(clf.coef_[0])
        elif hasattr(clf, "feature_importances_"):
            raw = clf.feature_importances_
        else:
            raw = np.zeros(len(FEATURE_NAMES))
    elif hasattr(model, "feature_importances_"):
        raw = model.feature_importances_
    else:
        raw = np.zeros(len(FEATURE_NAMES))

    total = float(np.sum(raw)) or 1.0
    items = [
        {
            "feature": name,
            "description": FEATURE_DESCRIPTIONS.get(name, name),
            "importance": round(float(val / total), 4),
        }
        for name, val in zip(FEATURE_NAMES, raw)
    ]
    items.sort(key=lambda x: x["importance"], reverse=True)
    return items


def train_and_save(dataset_path: Path, output_dir: Path = ARTIFACTS_DIR) -> Dict[str, Any]:
    """Load dataset, clean, deduplicate, split by domain, train LR & RF, and persist best model."""
    if not dataset_path.exists():
        raise FileNotFoundError(f"Dataset not found: {dataset_path}")

    df = pd.read_csv(dataset_path)
    if "url" not in df.columns or "label" not in df.columns:
        raise ValueError("Dataset CSV must contain 'url' and 'label' columns (0=legitimate, 1=phishing).")

    # Cleaning & deduplication
    df = df[["url", "label"]].dropna()
    df["url"] = df["url"].astype(str).str.strip()
    df = df[df["url"].str.startswith(("http://", "https://"))]
    df["label"] = df["label"].astype(int)
    df = df[df["label"].isin([0, 1])]
    df = df.drop_duplicates(subset=["url"]).reset_index(drop=True)

    if len(df) < 40:
        raise ValueError(f"Dataset too small after cleaning ({len(df)} rows). Provide at least 40 valid URLs.")

    # Domain-aware grouping to prevent data leakage
    df["domain_group"] = df["url"].apply(extract_registered_domain)

    X = np.array([extract_url_features(u) for u in df["url"]], dtype=float)
    y = df["label"].to_numpy(dtype=int)
    groups = df["domain_group"].to_numpy()

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(splitter.split(X, y, groups=groups))

    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    lr_pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)),
    ])
    rf_model = RandomForestClassifier(
        n_estimators=200,
        max_depth=16,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )

    lr_pipeline.fit(X_train, y_train)
    rf_model.fit(X_train, y_train)

    lr_metrics = _evaluate_model("Logistic Regression", lr_pipeline, X_test, y_test)
    rf_metrics = _evaluate_model("Random Forest", rf_model, X_test, y_test)

    if rf_metrics["f1_score"] >= lr_metrics["f1_score"]:
        best_model = rf_model
        best_metrics = rf_metrics
    else:
        best_model = lr_pipeline
        best_metrics = lr_metrics

    top_features = _extract_feature_importance(best_model)

    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / "model.joblib"
    metrics_path = output_dir / "metrics.json"

    joblib.dump(
        {
            "model": best_model,
            "model_name": best_metrics["model_name"],
            "feature_names": FEATURE_NAMES,
        },
        model_path,
    )

    summary = {
        "available": True,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_file": dataset_path.name,
        "total_samples": int(len(df)),
        "train_samples": int(len(train_idx)),
        "test_samples": int(len(test_idx)),
        "unique_domains": int(df["domain_group"].nunique()),
        "split_strategy": "GroupShuffleSplit by registered_domain (prevents domain leakage)",
        "selected_model": best_metrics["model_name"],
        "models": {
            "logistic_regression": lr_metrics,
            "random_forest": rf_metrics,
        },
        "top_features": top_features,
    }

    metrics_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train PhishLens URL classification models.")
    parser.add_argument("--dataset", required=True, help="Path to CSV with 'url' and 'label' columns")
    args = parser.parse_args()
    result = train_and_save(Path(args.dataset))
    print(json.dumps(result, indent=2))
