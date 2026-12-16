"""Unit tests verifying graceful handling of external network failures with mocks."""

import socket
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.analyzers.domain_intel import analyze_domain_intel  # noqa: E402
from app.analyzers.ssl_tls import analyze_ssl_tls  # noqa: E402
from app.analyzers.threat_intel import analyze_threat_intel  # noqa: E402
from app.security import validate_and_normalize_url  # noqa: E402


def test_domain_intel_handles_rdap_timeout_gracefully(monkeypatch):
    import asyncio

    vurl = validate_and_normalize_url("https://example.com/login")
    monkeypatch.setattr(
        "app.analyzers.domain_intel.resolve_public_ips",
        lambda host, timeout_sec=3.0: (["93.184.216.34"], False, None),
    )
    monkeypatch.setattr(
        "app.analyzers.domain_intel._query_dns_records",
        lambda domain, timeout_sec=3.0: (["ns1.example.com"], []),
    )

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value.get = AsyncMock(side_effect=httpx.TimeoutException("timeout"))

    with patch("app.analyzers.domain_intel.httpx.AsyncClient", return_value=mock_client):
        res = asyncio.run(analyze_domain_intel(vurl))

    assert res.status == "partial"
    assert res.dns_resolved is True
    assert "timed out" in (res.notes or "").lower()


def test_ssl_tls_handles_handshake_timeout_gracefully(monkeypatch):
    vurl = validate_and_normalize_url("https://example.com/")
    monkeypatch.setattr(
        "app.analyzers.ssl_tls.resolve_public_ips",
        lambda host, timeout_sec=3.0: (["93.184.216.34"], False, None),
    )
    with patch("app.analyzers.ssl_tls.socket.create_connection", side_effect=socket.timeout("timed out")):
        res = analyze_ssl_tls(vurl)

    assert res.uses_https is True
    assert res.status == "unavailable"
    assert "timed out" in res.encryption_note.lower()


def test_threat_intel_handles_provider_errors_gracefully():
    import asyncio

    vurl = validate_and_normalize_url("https://example.com/path")
    mock_client = AsyncMock()
    mock_client.__aenter__.return_value.get = AsyncMock(side_effect=httpx.ConnectError("network error"))
    mock_client.__aenter__.return_value.post = AsyncMock(side_effect=httpx.ConnectError("network error"))

    with patch("app.analyzers.threat_intel.httpx.AsyncClient", return_value=mock_client):
        res = asyncio.run(analyze_threat_intel(vurl, consent_external_ti=True))

    assert res.confirmed_malicious is False
    assert len(res.providers) == 4
    assert all(p.status in ("unavailable", "error") for p in res.providers)
