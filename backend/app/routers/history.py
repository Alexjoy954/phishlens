"""Scan history, filtering, deletion, and CSV/JSON export endpoints."""

import csv
import io
import json
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response

from app.database import clear_all_scans, delete_scan, get_scan_by_id, list_scans
from app.models import ScanResult


router = APIRouter(prefix="/api/history", tags=["History"])


@router.get("")
def get_history(
    domain: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    """List scan history with optional domain, risk level, and date filters."""
    items, total = list_scans(
        domain=domain,
        risk_level=risk_level,
        date_from=date_from,
        date_to=date_to,
        limit=limit,
        offset=offset,
    )
    return {"items": [item.model_dump() for item in items], "total": total}


@router.get("/export")
def export_history(
    format: str = Query(default="csv", pattern="^(csv|json)$"),
    domain: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
):
    """Export filtered scan history as CSV or JSON (with sensitive params already redacted)."""
    items, _ = list_scans(
        domain=domain,
        risk_level=risk_level,
        date_from=date_from,
        date_to=date_to,
        limit=1000,
        offset=0,
    )

    if format == "json":
        payload = json.dumps([i.model_dump() for i in items], indent=2)
        return Response(
            content=payload,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="phishlens-history.json"'},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "scan_id",
            "submitted_url_redacted",
            "normalized_domain",
            "risk_score",
            "risk_classification",
            "confidence_score",
            "indicator_count",
            "confirmed_threat_intel",
            "scan_timestamp",
        ]
    )
    for item in items:
        writer.writerow(
            [
                item.scan_id,
                item.submitted_url_redacted,
                item.normalized_domain,
                item.risk_score,
                item.risk_classification,
                item.confidence_score,
                item.indicator_count,
                item.confirmed_threat_intel,
                item.scan_timestamp,
            ]
        )

    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="phishlens-history.csv"'},
    )


@router.get("/{scan_id}", response_model=ScanResult)
def get_scan_detail(scan_id: str) -> ScanResult:
    """Retrieve full details for a previous scan."""
    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


@router.delete("/{scan_id}")
def remove_scan(scan_id: str):
    """Delete an individual scan from history."""
    deleted = delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return {"deleted": True, "scan_id": scan_id}


@router.delete("")
def clear_history(confirm: bool = Query(default=False)):
    """Clear all scan history (requires confirm=true)."""
    if not confirm:
        raise HTTPException(status_code=400, detail="Confirmation required (confirm=true) to clear scan history.")
    count = clear_all_scans()
    return {"cleared": True, "deleted_count": count}
