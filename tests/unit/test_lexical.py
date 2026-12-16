"""Unit tests for lexical URL structure analyzer."""

import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.analyzers.lexical import analyze_lexical  # noqa: E402
from app.security import validate_and_normalize_url  # noqa: E402


def test_benign_url_has_minimal_indicators():
    vurl = validate_and_normalize_url("https://www.example.com/docs/getting-started")
    res = analyze_lexical(vurl)
    assert res.uses_ip_address is False
    assert res.has_at_symbol is False
    assert res.has_punycode is False
    assert res.is_shortener is False
    assert res.brand_impersonation_matches == []


def test_detects_ip_at_punycode_and_brand_impersonation():
    vurl = validate_and_normalize_url("http://user@paypa1-verify.xyz/login/secure")
    res = analyze_lexical(vurl)
    assert res.has_at_symbol is True
    assert res.suspicious_tld == "xyz"
    assert "login" in res.suspicious_keywords
    assert len(res.brand_impersonation_matches) >= 1


def test_detects_punycode_and_shortener():
    v1 = validate_and_normalize_url("https://xn--pple-43d.com/signin")
    assert analyze_lexical(v1).has_punycode is True

    v2 = validate_and_normalize_url("https://bit.ly/3synthetic")
    assert analyze_lexical(v2).is_shortener is True

    v3 = validate_and_normalize_url("https://random-demo-tunnel.trycloudflare.com/")
    assert analyze_lexical(v3).is_ephemeral_tunnel is True
