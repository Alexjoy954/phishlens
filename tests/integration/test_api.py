"""Integration tests for FastAPI endpoints, SSRF protection, SQLite history, PDF, and security headers."""

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import settings  # noqa: E402
from app.database import init_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_phishlens.db"
    monkeypatch.setattr(settings, "database_path", str(db_file))
    init_db()
    with TestClient(app) as c:
        yield c


def test_health_and_security_headers(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"


def test_scan_rejects_invalid_scheme(client):
    res = client.post("/api/scan", json={"url": "javascript:alert(1)"})
    assert res.status_code == 400


def test_scan_blocks_ssrf_on_localhost_and_persists_history_and_pdf(client):
    # Submitting localhost must NOT make outbound requests; domain_intel.status == blocked_ssrf
    res = client.post("/api/scan", json={"url": "http://127.0.0.1:8080/admin?token=abc123"})
    assert res.status_code == 200
    body = res.json()
    assert body["domain_intel"]["status"] == "blocked_ssrf"
    assert "abc123" not in body["submitted_url_redacted"]
    assert "REDACTED" in body["submitted_url_redacted"]

    scan_id = body["scan_id"]

    # History & Dashboard
    hist = client.get("/api/history")
    assert hist.status_code == 200
    assert hist.json()["total"] == 1

    dash = client.get("/api/analytics/dashboard")
    assert dash.status_code == 200
    assert dash.json()["total_scans"] == 1

    # PDF generation
    pdf_res = client.get(f"/api/scans/{scan_id}/pdf")
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content.startswith(b"%PDF")

    # Export CSV & JSON
    csv_res = client.get("/api/history/export?format=csv")
    assert csv_res.status_code == 200
    assert "scan_id" in csv_res.text

    # Delete scan
    del_res = client.delete(f"/api/history/{scan_id}")
    assert del_res.status_code == 200
    assert client.get("/api/history").json()["total"] == 0
