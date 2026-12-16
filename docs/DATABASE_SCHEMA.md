# Database Schema Documentation

PhishLens uses **SQLite** with foreign key enforcement (`PRAGMA foreign_keys = ON`) and parameterized queries.

## Tables

### `scans`
Stores completed scan summaries and full JSON payloads.
- `scan_id` (`TEXT PRIMARY KEY`): UUID v4 identifier.
- `submitted_url_redacted` (`TEXT NOT NULL`): Normalized URL with sensitive query parameters replaced by `[REDACTED]`.
- `normalized_domain` (`TEXT NOT NULL`): Registered domain extracted via `tldextract`.
- `risk_score` (`INTEGER NOT NULL`): Deterministic score (0–100).
- `risk_classification` (`TEXT NOT NULL`): `Low Risk`, `Moderate Risk`, `High Risk`, or `Critical Risk`.
- `confidence_score` (`INTEGER NOT NULL`): Data-availability confidence (0–100).
- `indicator_count` (`INTEGER NOT NULL`): Number of triggered indicators.
- `confirmed_threat_intel` (`INTEGER NOT NULL DEFAULT 0`): `1` if any external TI provider confirmed malicious.
- `scan_timestamp` (`TEXT NOT NULL`): UTC ISO-8601 timestamp.
- `result_json` (`TEXT NOT NULL`): Full serialized `ScanResult` JSON.

### `indicator_events`
Normalized table for fast analytics aggregation.
- `id` (`INTEGER PRIMARY KEY AUTOINCREMENT`)
- `scan_id` (`TEXT NOT NULL`, `FOREIGN KEY` -> `scans.scan_id ON DELETE CASCADE`)
- `indicator_id` (`TEXT NOT NULL`)
- `indicator_name` (`TEXT NOT NULL`)
- `category` (`TEXT NOT NULL`)
- `severity` (`TEXT NOT NULL`)
- `contribution` (`INTEGER NOT NULL`)

### `app_settings`
Stores user-configured risk weights as JSON.
- `key` (`TEXT PRIMARY KEY`)
- `value_json` (`TEXT NOT NULL`)
