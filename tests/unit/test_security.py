"""Unit tests for input validation, URL normalization, redaction, and SSRF protection."""

import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.security import (  # noqa: E402
    is_public_ip,
    is_ssrf_blocked_host,
    validate_and_normalize_url,
)


def test_rejects_non_http_schemes():
    for bad in ("javascript:alert(1)", "file:///etc/passwd", "ftp://example.com/file", "data:text/html,hi"):
        with pytest.raises(ValueError):
            validate_and_normalize_url(bad)


def test_redacts_sensitive_query_parameters():
    vurl = validate_and_normalize_url(
        "https://example.com/reset?token=secret123&email=user@example.com&page=2"
    )
    assert "secret123" not in vurl.redacted_url
    assert "user%40example.com" not in vurl.redacted_url
    assert "REDACTED" in vurl.redacted_url
    assert "page=2" in vurl.redacted_url
    assert "token" in vurl.sensitive_params_found
    assert "email" in vurl.sensitive_params_found


def test_ssrf_blocks_private_loopback_and_metadata_ips():
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("10.0.0.5") is False
    assert is_public_ip("172.16.0.1") is False
    assert is_public_ip("192.168.1.10") is False
    assert is_public_ip("169.254.169.254") is False
    assert is_public_ip("::1") is False
    assert is_public_ip("93.184.216.34") is True  # example.com public IP


def test_ssrf_blocks_localhost_and_internal_hostnames():
    for host in ("localhost", "metadata.google.internal", "169.254.169.254", "printer.local"):
        blocked, _ = is_ssrf_blocked_host(host)
        assert blocked is True
