"""Unit tests for ML feature extraction and domain-aware splitting."""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from ml.features import FEATURE_NAMES, extract_registered_domain, extract_url_features  # noqa: E402


def test_feature_vector_length_matches_feature_names():
    vec = extract_url_features("https://secure.example.com/login?id=42")
    assert len(vec) == len(FEATURE_NAMES)
    assert all(isinstance(v, float) for v in vec)


def test_extract_registered_domain_groups_subdomains_together():
    d1 = extract_registered_domain("https://login.example.com/a")
    d2 = extract_registered_domain("https://portal.example.com/b")
    assert d1 == "example.com"
    assert d1 == d2
