"""Optional external Threat Intelligence integrations (VirusTotal, Google Safe Browsing, URLhaus, PhishTank)."""

import base64
from typing import List

import httpx

from app.config import settings
from app.models import ThreatIntelProviderResult, ThreatIntelSummary
from app.security import ValidatedURL, is_ssrf_blocked_host


async def _check_virustotal(url_to_check: str) -> ThreatIntelProviderResult:
    """Query VirusTotal v3 URL analysis report (requires VIRUSTOTAL_API_KEY)."""
    api_key = settings.virustotal_api_key.strip()
    if not api_key:
        return ThreatIntelProviderResult(
            provider="VirusTotal",
            configured=False,
            status="unavailable",
            details="Not configured (set VIRUSTOTAL_API_KEY in backend .env).",
        )

    url_id = base64.urlsafe_b64encode(url_to_check.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    try:
        async with httpx.AsyncClient(timeout=settings.threat_intel_timeout_seconds) as client:
            resp = await client.get(endpoint, headers={"x-apikey": api_key})
            if resp.status_code == 404:
                return ThreatIntelProviderResult(
                    provider="VirusTotal",
                    configured=True,
                    status="clean",
                    details="URL not found in VirusTotal database (no prior detections).",
                )
            if resp.status_code == 429:
                return ThreatIntelProviderResult(
                    provider="VirusTotal",
                    configured=True,
                    status="error",
                    details="VirusTotal API rate limit exceeded.",
                )
            if resp.status_code != 200:
                return ThreatIntelProviderResult(
                    provider="VirusTotal",
                    configured=True,
                    status="error",
                    details=f"VirusTotal API returned HTTP {resp.status_code}.",
                )

            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            harmless = int(stats.get("harmless", 0))

            if malicious >= 2:
                return ThreatIntelProviderResult(
                    provider="VirusTotal",
                    configured=True,
                    status="malicious",
                    details=f"Flagged malicious by {malicious} security vendors ({suspicious} suspicious, {harmless} harmless).",
                    reference_url=f"https://www.virustotal.com/gui/url/{url_id}",
                )
            if malicious == 1 or suspicious >= 1:
                return ThreatIntelProviderResult(
                    provider="VirusTotal",
                    configured=True,
                    status="suspicious",
                    details=f"Flagged by {malicious} malicious and {suspicious} suspicious vendor(s).",
                    reference_url=f"https://www.virustotal.com/gui/url/{url_id}",
                )
            return ThreatIntelProviderResult(
                provider="VirusTotal",
                configured=True,
                status="clean",
                details=f"0 malicious detections across vendors ({harmless} harmless).",
                reference_url=f"https://www.virustotal.com/gui/url/{url_id}",
            )
    except Exception:
        return ThreatIntelProviderResult(
            provider="VirusTotal",
            configured=True,
            status="error",
            details="VirusTotal lookup timed out or failed.",
        )


async def _check_google_safe_browsing(url_to_check: str) -> ThreatIntelProviderResult:
    """Query Google Safe Browsing v4 threatMatches (requires GOOGLE_SAFE_BROWSING_API_KEY)."""
    api_key = settings.google_safe_browsing_api_key.strip()
    if not api_key:
        return ThreatIntelProviderResult(
            provider="Google Safe Browsing",
            configured=False,
            status="unavailable",
            details="Not configured (set GOOGLE_SAFE_BROWSING_API_KEY in backend .env).",
        )

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = {
        "client": {"clientId": "phishlens", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url_to_check}],
        },
    }

    try:
        async with httpx.AsyncClient(timeout=settings.threat_intel_timeout_seconds) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code != 200:
                return ThreatIntelProviderResult(
                    provider="Google Safe Browsing",
                    configured=True,
                    status="error",
                    details=f"Google Safe Browsing returned HTTP {resp.status_code}.",
                )
            matches = resp.json().get("matches", [])
            if matches:
                threat_types = sorted({m.get("threatType", "UNKNOWN") for m in matches})
                return ThreatIntelProviderResult(
                    provider="Google Safe Browsing",
                    configured=True,
                    status="malicious",
                    details=f"Matched threat list(s): {', '.join(threat_types)}.",
                )
            return ThreatIntelProviderResult(
                provider="Google Safe Browsing",
                configured=True,
                status="clean",
                details="No Safe Browsing threat matches found.",
            )
    except Exception:
        return ThreatIntelProviderResult(
            provider="Google Safe Browsing",
            configured=True,
            status="error",
            details="Google Safe Browsing lookup timed out or failed.",
        )


async def _check_urlhaus(url_to_check: str) -> ThreatIntelProviderResult:
    """Query abuse.ch URLhaus API (works with optional URLHAUS_AUTH_KEY)."""
    auth_key = settings.urlhaus_auth_key.strip()
    headers = {"Auth-Key": auth_key} if auth_key else {}
    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"

    try:
        async with httpx.AsyncClient(timeout=settings.threat_intel_timeout_seconds) as client:
            resp = await client.post(endpoint, data={"url": url_to_check}, headers=headers)
            if resp.status_code == 401:
                return ThreatIntelProviderResult(
                    provider="URLhaus (abuse.ch)",
                    configured=bool(auth_key),
                    status="unavailable",
                    details="URLhaus requires an Auth-Key (set URLHAUS_AUTH_KEY in backend .env).",
                )
            if resp.status_code != 200:
                return ThreatIntelProviderResult(
                    provider="URLhaus (abuse.ch)",
                    configured=True,
                    status="error",
                    details=f"URLhaus returned HTTP {resp.status_code}.",
                )
            data = resp.json()
            q_status = data.get("query_status")
            if q_status == "ok":
                threat = data.get("threat", "malware_distribution")
                return ThreatIntelProviderResult(
                    provider="URLhaus (abuse.ch)",
                    configured=True,
                    status="malicious",
                    details=f"Listed in URLhaus database (threat: {threat}).",
                    reference_url=data.get("urlhaus_reference"),
                )
            return ThreatIntelProviderResult(
                provider="URLhaus (abuse.ch)",
                configured=True,
                status="clean",
                details="Not listed in URLhaus database.",
            )
    except Exception:
        return ThreatIntelProviderResult(
            provider="URLhaus (abuse.ch)",
            configured=bool(auth_key),
            status="error",
            details="URLhaus lookup timed out or failed.",
        )


async def _check_phishtank(url_to_check: str) -> ThreatIntelProviderResult:
    """Query PhishTank checkurl API (optional PHISHTANK_API_KEY)."""
    api_key = settings.phishtank_api_key.strip()
    if not api_key:
        return ThreatIntelProviderResult(
            provider="PhishTank",
            configured=False,
            status="unavailable",
            details="Not configured (set PHISHTANK_API_KEY in backend .env).",
        )

    endpoint = "https://checkurl.phishtank.com/checkurl/"
    data = {"url": url_to_check, "format": "json", "app_key": api_key}

    try:
        async with httpx.AsyncClient(timeout=settings.threat_intel_timeout_seconds) as client:
            resp = await client.post(
                endpoint,
                data=data,
                headers={"User-Agent": "phishtank/phishlens-scanner"},
            )
            if resp.status_code != 200:
                return ThreatIntelProviderResult(
                    provider="PhishTank",
                    configured=True,
                    status="error",
                    details=f"PhishTank returned HTTP {resp.status_code}.",
                )
            results = resp.json().get("results", {})
            in_db = results.get("in_database", False)
            verified = results.get("verified", False)
            valid = results.get("valid", False)
            if in_db and valid and verified:
                return ThreatIntelProviderResult(
                    provider="PhishTank",
                    configured=True,
                    status="malicious",
                    details="Confirmed verified phishing URL in PhishTank.",
                    reference_url=results.get("phish_detail_page"),
                )
            if in_db:
                return ThreatIntelProviderResult(
                    provider="PhishTank",
                    configured=True,
                    status="suspicious",
                    details="Present in PhishTank (unverified/pending).",
                    reference_url=results.get("phish_detail_page"),
                )
            return ThreatIntelProviderResult(
                provider="PhishTank",
                configured=True,
                status="clean",
                details="Not found in PhishTank database.",
            )
    except Exception:
        return ThreatIntelProviderResult(
            provider="PhishTank",
            configured=True,
            status="error",
            details="PhishTank lookup timed out or failed.",
        )


async def analyze_threat_intel(vurl: ValidatedURL, consent_external_ti: bool) -> ThreatIntelSummary:
    """
    Run configured external threat intelligence checks.
    Never submits URLs containing sensitive parameters without explicit user consent,
    and never submits internal/SSRF-blocked hosts.
    """
    blocked, _ = is_ssrf_blocked_host(vurl.hostname)
    if blocked:
        return ThreatIntelSummary(
            providers=[
                ThreatIntelProviderResult(
                    provider=name,
                    configured=False,
                    status="skipped",
                    details="Skipped: internal or non-public host is not submitted to external services.",
                )
                for name in ("VirusTotal", "Google Safe Browsing", "URLhaus (abuse.ch)", "PhishTank")
            ]
        )

    if vurl.sensitive_params_found and not consent_external_ti:
        return ThreatIntelSummary(
            skipped_due_to_sensitive_params=True,
            providers=[
                ThreatIntelProviderResult(
                    provider=name,
                    configured=True,
                    status="skipped",
                    details=(
                        f"Skipped to protect sensitive query parameters ({', '.join(vurl.sensitive_params_found)}). "
                        "Enable explicit consent to submit redacted URL."
                    ),
                )
                for name in ("VirusTotal", "Google Safe Browsing", "URLhaus (abuse.ch)", "PhishTank")
            ],
        )

    # Always use the redacted URL for external submission
    target_url = vurl.redacted_url

    providers: List[ThreatIntelProviderResult] = [
        await _check_virustotal(target_url),
        await _check_google_safe_browsing(target_url),
        await _check_urlhaus(target_url),
        await _check_phishtank(target_url),
    ]

    confirmed_malicious = any(p.status == "malicious" for p in providers)
    suspicious_flagged = any(p.status == "suspicious" for p in providers)

    return ThreatIntelSummary(
        providers=providers,
        confirmed_malicious=confirmed_malicious,
        suspicious_flagged=suspicious_flagged,
        skipped_due_to_sensitive_params=False,
    )
