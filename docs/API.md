# PhishLens API Documentation

Base URL: `http://127.0.0.1:8000/api`

## Endpoints

### `GET /api/health`
Returns service health and environment status.

### `POST /api/scan`
Validates, normalizes, and analyzes a URL.
- **Request Body:**
  ```json
  {
    "url": "https://example.com/login",
    "consent_external_ti": false
  }
  ```
- **Responses:**
  - `200 OK`: Full `ScanResult` JSON object (risk score, indicators, domain intel, SSL/TLS, threat intel, ML prediction, recommendations).
  - `400 Bad Request`: Invalid scheme or malformed URL.
  - `429 Too Many Requests`: Rate limit exceeded.

### `GET /api/scans/{scan_id}/pdf`
Generates and returns an `application/pdf` security assessment report for a stored scan.

### `GET /api/history`
Lists scan history with optional query parameters: `domain`, `risk_level`, `date_from`, `date_to`, `limit`, `offset`.

### `GET /api/history/{scan_id}`
Returns the full `ScanResult` JSON for a historical scan.

### `DELETE /api/history/{scan_id}`
Deletes an individual scan record.

### `DELETE /api/history?confirm=true`
Clears all scan history (requires `confirm=true`).

### `GET /api/history/export?format=csv|json`
Exports filtered scan history as CSV or JSON with sensitive query parameters redacted.

### `GET /api/analytics/dashboard`
Returns real-time SQLite statistics: total scans, risk distribution, top indicators, scan timeline, threat intel match count, and recent scans.

### `GET /api/threat-intel/status`
Returns configuration status (`configured: true/false`) for VirusTotal, Google Safe Browsing, URLhaus, and PhishTank without exposing API keys.

### `GET /api/ml/metrics`
Returns genuine evaluation metrics from `ml/artifacts/metrics.json`, or `{ "available": false }` if no model is trained.

### `GET /api/settings/weights` & `PUT /api/settings/weights`
Reads or updates configurable risk scoring weights in SQLite.
