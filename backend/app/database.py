"""SQLite persistence layer with parameterized queries."""

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import DEFAULT_INDICATOR_WEIGHTS, settings
from app.models import ScanHistoryItem, ScanResult


def _get_connection() -> sqlite3.Connection:
    db_path = Path(settings.database_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    """Create database tables and indexes if they do not exist."""
    with _get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                scan_id TEXT PRIMARY KEY,
                submitted_url_redacted TEXT NOT NULL,
                normalized_domain TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_classification TEXT NOT NULL,
                confidence_score INTEGER NOT NULL,
                indicator_count INTEGER NOT NULL,
                confirmed_threat_intel INTEGER NOT NULL DEFAULT 0,
                scan_timestamp TEXT NOT NULL,
                result_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(normalized_domain);
            CREATE INDEX IF NOT EXISTS idx_scans_risk ON scans(risk_classification);
            CREATE INDEX IF NOT EXISTS idx_scans_timestamp ON scans(scan_timestamp);

            CREATE TABLE IF NOT EXISTS indicator_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                indicator_id TEXT NOT NULL,
                indicator_name TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                contribution INTEGER NOT NULL,
                FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_ind_id ON indicator_events(indicator_id);

            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );
            """
        )


def get_weights() -> Dict[str, int]:
    """Load configurable risk weights from SQLite, falling back to defaults."""
    with _get_connection() as conn:
        row = conn.execute("SELECT value_json FROM app_settings WHERE key = ?", ("indicator_weights",)).fetchone()
        if row:
            try:
                stored = json.loads(row["value_json"])
                return {**DEFAULT_INDICATOR_WEIGHTS, **{k: int(v) for k, v in stored.items()}}
            except Exception:
                pass
    return dict(DEFAULT_INDICATOR_WEIGHTS)


def save_weights(weights: Dict[str, int]) -> Dict[str, int]:
    """Persist validated risk weights in SQLite."""
    cleaned: Dict[str, int] = {}
    for k, default_val in DEFAULT_INDICATOR_WEIGHTS.items():
        val = int(weights.get(k, default_val))
        cleaned[k] = max(0, min(100, val))

    with _get_connection() as conn:
        conn.execute(
            """
            INSERT INTO app_settings (key, value_json)
            VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json
            """,
            ("indicator_weights", json.dumps(cleaned)),
        )
    return cleaned


def save_scan(result: ScanResult) -> None:
    """Save a completed scan and its indicator events using parameterized queries."""
    with _get_connection() as conn:
        conn.execute(
            """
            INSERT INTO scans (
                scan_id, submitted_url_redacted, normalized_domain, risk_score,
                risk_classification, confidence_score, indicator_count,
                confirmed_threat_intel, scan_timestamp, result_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                result.scan_id,
                result.submitted_url_redacted,
                result.normalized_domain,
                result.risk_score,
                result.risk_classification,
                result.confidence_score,
                len(result.indicators),
                1 if result.threat_intel.confirmed_malicious else 0,
                result.scan_timestamp,
                result.model_dump_json(),
            ),
        )
        for ind in result.indicators:
            conn.execute(
                """
                INSERT INTO indicator_events (
                    scan_id, indicator_id, indicator_name, category, severity, contribution
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (result.scan_id, ind.id, ind.name, ind.category, ind.severity, ind.contribution),
            )


def get_scan_by_id(scan_id: str) -> Optional[ScanResult]:
    """Retrieve a full ScanResult by scan_id."""
    with _get_connection() as conn:
        row = conn.execute("SELECT result_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        return ScanResult.model_validate_json(row["result_json"])


def list_scans(
    domain: Optional[str] = None,
    risk_level: Optional[str] = None,
    date_from: Optional[str] = None,
    date_to: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
) -> Tuple[List[ScanHistoryItem], int]:
    """Query scan history with optional domain, risk level, and date range filters."""
    clauses: List[str] = []
    params: List[Any] = []

    if domain:
        clauses.append("normalized_domain LIKE ?")
        params.append(f"%{domain.strip().lower()}%")
    if risk_level and risk_level != "All":
        clauses.append("risk_classification = ?")
        params.append(risk_level)
    if date_from:
        clauses.append("substr(scan_timestamp, 1, 10) >= ?")
        params.append(date_from)
    if date_to:
        clauses.append("substr(scan_timestamp, 1, 10) <= ?")
        params.append(date_to)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with _get_connection() as conn:
        total_row = conn.execute(f"SELECT COUNT(*) AS cnt FROM scans {where_sql}", params).fetchone()
        total = int(total_row["cnt"]) if total_row else 0

        rows = conn.execute(
            f"""
            SELECT scan_id, submitted_url_redacted, normalized_domain, risk_score,
                   risk_classification, confidence_score, indicator_count,
                   confirmed_threat_intel, scan_timestamp
            FROM scans
            {where_sql}
            ORDER BY scan_timestamp DESC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        ).fetchall()

        items = [
            ScanHistoryItem(
                scan_id=r["scan_id"],
                submitted_url_redacted=r["submitted_url_redacted"],
                normalized_domain=r["normalized_domain"],
                risk_score=r["risk_score"],
                risk_classification=r["risk_classification"],
                confidence_score=r["confidence_score"],
                indicator_count=r["indicator_count"],
                confirmed_threat_intel=bool(r["confirmed_threat_intel"]),
                scan_timestamp=r["scan_timestamp"],
            )
            for r in rows
        ]
    return items, total


def delete_scan(scan_id: str) -> bool:
    """Delete an individual scan by ID. Returns True if a row was deleted."""
    with _get_connection() as conn:
        cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
        return cur.rowcount > 0


def clear_all_scans() -> int:
    """Delete all scans from history. Returns number of deleted rows."""
    with _get_connection() as conn:
        cur = conn.execute("DELETE FROM scans")
        return cur.rowcount


def get_dashboard_analytics() -> Dict[str, Any]:
    """Compute real database statistics for the Dashboard and Analytics pages."""
    with _get_connection() as conn:
        total_row = conn.execute("SELECT COUNT(*) AS total FROM scans").fetchone()
        total_scans = int(total_row["total"]) if total_row else 0

        risk_rows = conn.execute(
            "SELECT risk_classification, COUNT(*) AS cnt FROM scans GROUP BY risk_classification"
        ).fetchall()
        risk_counts = {
            "Low Risk": 0,
            "Moderate Risk": 0,
            "High Risk": 0,
            "Critical Risk": 0,
        }
        for r in risk_rows:
            if r["risk_classification"] in risk_counts:
                risk_counts[r["risk_classification"]] = int(r["cnt"])

        ti_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM scans WHERE confirmed_threat_intel = 1"
        ).fetchone()
        threat_intel_matches = int(ti_row["cnt"]) if ti_row else 0

        avg_row = conn.execute("SELECT AVG(risk_score) AS avg_score FROM scans").fetchone()
        avg_risk_score = round(float(avg_row["avg_score"]), 1) if avg_row and avg_row["avg_score"] is not None else 0.0

        top_ind_rows = conn.execute(
            """
            SELECT indicator_name, category, COUNT(*) AS cnt
            FROM indicator_events
            GROUP BY indicator_id, indicator_name, category
            ORDER BY cnt DESC
            LIMIT 8
            """
        ).fetchall()
        top_indicators = [
            {"name": r["indicator_name"], "category": r["category"], "count": int(r["cnt"])}
            for r in top_ind_rows
        ]

        timeline_rows = conn.execute(
            """
            SELECT substr(scan_timestamp, 1, 10) AS date,
                   COUNT(*) AS total,
                   SUM(CASE WHEN risk_score >= 50 THEN 1 ELSE 0 END) AS high_or_critical
            FROM scans
            GROUP BY substr(scan_timestamp, 1, 10)
            ORDER BY date ASC
            LIMIT 30
            """
        ).fetchall()
        scan_timeline = [
            {
                "date": r["date"],
                "total": int(r["total"]),
                "high_or_critical": int(r["high_or_critical"] or 0),
            }
            for r in timeline_rows
        ]

        recent_rows = conn.execute(
            """
            SELECT scan_id, submitted_url_redacted, normalized_domain, risk_score,
                   risk_classification, confidence_score, indicator_count,
                   confirmed_threat_intel, scan_timestamp
            FROM scans
            ORDER BY scan_timestamp DESC
            LIMIT 6
            """
        ).fetchall()
        recent_scans = [
            ScanHistoryItem(
                scan_id=r["scan_id"],
                submitted_url_redacted=r["submitted_url_redacted"],
                normalized_domain=r["normalized_domain"],
                risk_score=r["risk_score"],
                risk_classification=r["risk_classification"],
                confidence_score=r["confidence_score"],
                indicator_count=r["indicator_count"],
                confirmed_threat_intel=bool(r["confirmed_threat_intel"]),
                scan_timestamp=r["scan_timestamp"],
            ).model_dump()
            for r in recent_rows
        ]

    return {
        "total_scans": total_scans,
        "risk_counts": risk_counts,
        "threat_intel_matches": threat_intel_matches,
        "average_risk_score": avg_risk_score,
        "top_indicators": top_indicators,
        "scan_timeline": scan_timeline,
        "recent_scans": recent_scans,
    }
