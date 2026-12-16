"""Unit tests for the deterministic risk scoring engine."""

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.analyzers.lexical import analyze_lexical  # noqa: E402
from app.models import DomainIntelResult, SSLTLSResult, ThreatIntelProviderResult, ThreatIntelSummary  # noqa: E402
from app.scoring.engine import classify_risk, compute_risk_assessment  # noqa: E402
from app.security import validate_and_normalize_url  # noqa: E402


def test_risk_classification_boundaries():
    assert classify_risk(0) == "Low Risk"
    assert classify_risk(24) == "Low Risk"
    assert classify_risk(25) == "Moderate Risk"
    assert classify_risk(49) == "Moderate Risk"
    assert classify_risk(50) == "High Risk"
    assert classify_risk(74) == "High Risk"
    assert classify_risk(75) == "Critical Risk"
    assert classify_risk(100) == "Critical Risk"


def test_single_weak_indicator_remains_low_risk():
    long_url = "https://www.example.com/articles/" + ("a" * 80)
    vurl = validate_and_normalize_url(long_url)
    lexical = analyze_lexical(vurl)
    dom = DomainIntelResult(status="available", domain_age_days=2000, dns_resolved=True)
    ssl_res = SSLTLSResult(uses_https=True, status="valid", encryption_note="ok")
    ti = ThreatIntelSummary(providers=[])

    score, classification, confidence, _, indicators, _ = compute_risk_assessment(
        lexical, dom, ssl_res, ti
    )
    assert score <= 24
    assert classification == "Low Risk"
    assert confidence >= 80
    assert len(indicators) == 1


def test_missing_rdap_reduces_confidence_without_adding_risk():
    vurl = validate_and_normalize_url("https://www.example.com/")
    lexical = analyze_lexical(vurl)
    dom_missing = DomainIntelResult(status="unavailable", dns_resolved=True)
    ssl_res = SSLTLSResult(uses_https=True, status="valid", encryption_note="ok")
    ti = ThreatIntelSummary(providers=[])

    score, _, confidence, _, _, _ = compute_risk_assessment(lexical, dom_missing, ssl_res, ti)
    assert score == 0
    assert confidence < 80


def test_confirmed_threat_intel_drives_high_or_critical_score():
    vurl = validate_and_normalize_url("http://paypa1-login.xyz/verify")
    lexical = analyze_lexical(vurl)
    dom = DomainIntelResult(status="available", domain_age_days=3, dns_resolved=True)
    ssl_res = SSLTLSResult(uses_https=False, status="not_applicable", encryption_note="http")
    ti = ThreatIntelSummary(
        confirmed_malicious=True,
        providers=[
            ThreatIntelProviderResult(
                provider="VirusTotal", configured=True, status="malicious", details="5 vendors"
            )
        ],
    )

    score, classification, _, _, _, _ = compute_risk_assessment(lexical, dom, ssl_res, ti)
    assert score >= 75
    assert classification == "Critical Risk"


def test_ephemeral_tunnel_domain_raises_moderate_or_higher_risk():
    vurl = validate_and_normalize_url("https://fairfield-committee-calendars-burton.trycloudflare.com/")
    lexical = analyze_lexical(vurl)
    dom = DomainIntelResult(status="available", domain_age_days=3083, dns_resolved=True)
    ssl_res = SSLTLSResult(uses_https=True, status="valid", encryption_note="ok")
    ti = ThreatIntelSummary(providers=[])

    score, classification, _, _, indicators, _ = compute_risk_assessment(lexical, dom, ssl_res, ti)
    assert score >= 25
    assert classification in ("Moderate Risk", "High Risk", "Critical Risk")
    assert any(ind.id == "ephemeral_tunnel_service" for ind in indicators)
