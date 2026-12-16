"""URL scan and PDF report endpoints."""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response

from app.analyzers.domain_intel import analyze_domain_intel
from app.analyzers.lexical import analyze_lexical
from app.analyzers.ssl_tls import analyze_ssl_tls
from app.analyzers.threat_intel import analyze_threat_intel
from app.database import get_scan_by_id, get_weights, save_scan
from app.ml.predictor import predict_url
from app.models import ScanRequest, ScanResult
from app.reports.pdf_generator import generate_scan_pdf
from app.scoring.engine import SCORE_DISCLAIMER, compute_risk_assessment
from app.security import validate_and_normalize_url


router = APIRouter(prefix="/api", tags=["Scan"])


@router.post("/scan", response_model=ScanResult)
async def scan_url(payload: ScanRequest) -> ScanResult:
    """Validate, analyze, score, and persist a URL security scan."""
    try:
        vurl = validate_and_normalize_url(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    lexical = analyze_lexical(vurl)
    domain_intel = await analyze_domain_intel(vurl)
    ssl_tls = analyze_ssl_tls(vurl)
    threat_intel = await analyze_threat_intel(vurl, payload.consent_external_ti)
    weights = get_weights()

    (
        risk_score,
        risk_classification,
        confidence_score,
        confidence_level,
        indicators,
        recommendations,
    ) = compute_risk_assessment(lexical, domain_intel, ssl_tls, threat_intel, weights=weights)

    ml_prediction = predict_url(vurl.redacted_url)

    scan_result = ScanResult(
        scan_id=str(uuid.uuid4()),
        submitted_url_redacted=vurl.redacted_url,
        normalized_url_redacted=vurl.redacted_url,
        normalized_domain=vurl.registered_domain,
        scheme=vurl.scheme,
        scan_timestamp=datetime.now(timezone.utc).isoformat(),
        risk_score=risk_score,
        risk_classification=risk_classification,
        confidence_score=confidence_score,
        confidence_level=confidence_level,
        score_disclaimer=SCORE_DISCLAIMER,
        indicators=indicators,
        lexical=lexical,
        domain_intel=domain_intel,
        ssl_tls=ssl_tls,
        threat_intel=threat_intel,
        ml_prediction=ml_prediction,
        recommendations=recommendations,
    )

    save_scan(scan_result)
    return scan_result


@router.get("/scans/{scan_id}/pdf")
def download_scan_pdf(scan_id: str) -> Response:
    """Generate and download a PDF security assessment report for a saved scan."""
    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan report not found.")

    pdf_bytes = generate_scan_pdf(scan)
    filename = f"phishlens-report-{scan.normalized_domain}-{scan.scan_id[:8]}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
