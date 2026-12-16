"""Transparent, deterministic 0-100 risk scoring engine for PhishLens."""

from typing import Dict, List, Tuple

from app.config import DEFAULT_INDICATOR_WEIGHTS, INDICATOR_DESCRIPTIONS
from app.models import (
    DomainIntelResult,
    IndicatorResult,
    LexicalAnalysisResult,
    SSLTLSResult,
    ThreatIntelSummary,
)


SCORE_DISCLAIMER = (
    "This risk score (0–100) is a deterministic composite of heuristic URL indicators, "
    "domain/TLS observations, and external threat intelligence matches. It is NOT a "
    "calibrated statistical probability of phishing."
)


def classify_risk(score: int) -> str:
    """Map 0-100 risk score to standard risk classification."""
    if score <= 24:
        return "Low Risk"
    if score <= 49:
        return "Moderate Risk"
    if score <= 74:
        return "High Risk"
    return "Critical Risk"


def _add_indicator(
    indicators: List[IndicatorResult],
    weights: Dict[str, int],
    indicator_id: str,
    name: str,
    category: str,
    signal_type: str,
    observed_evidence: str,
    severity: str,
    recommended_action: str,
    multiplier: float = 1.0,
) -> None:
    """Append an IndicatorResult using configured weight."""
    base_weight = int(weights.get(indicator_id, DEFAULT_INDICATOR_WEIGHTS.get(indicator_id, 5)))
    contribution = max(0, round(base_weight * multiplier))
    if contribution == 0 and base_weight > 0:
        return
    indicators.append(
        IndicatorResult(
            id=indicator_id,
            name=name,
            category=category,
            signal_type=signal_type,
            description=INDICATOR_DESCRIPTIONS.get(indicator_id, name),
            observed_evidence=observed_evidence,
            severity=severity,
            weight_configured=base_weight,
            contribution=contribution,
            recommended_action=recommended_action,
        )
    )


def compute_risk_assessment(
    lexical: LexicalAnalysisResult,
    domain_intel: DomainIntelResult,
    ssl_tls: SSLTLSResult,
    threat_intel: ThreatIntelSummary,
    weights: Dict[str, int] | None = None,
) -> Tuple[int, str, int, str, List[IndicatorResult], List[str]]:
    """
    Compute deterministic risk score, classification, confidence, indicators, and recommendations.
    Missing data never adds risk points; instead it reduces analysis confidence.
    """
    active_weights = {**DEFAULT_INDICATOR_WEIGHTS, **(weights or {})}
    indicators: List[IndicatorResult] = []

    # 1. Confirmed / Suspicious Threat Intelligence
    malicious_providers = [p for p in threat_intel.providers if p.status == "malicious"]
    suspicious_providers = [p for p in threat_intel.providers if p.status == "suspicious"]

    if malicious_providers:
        names = ", ".join(p.provider for p in malicious_providers)
        _add_indicator(
            indicators,
            active_weights,
            "threat_intel_confirmed",
            "Confirmed Threat Intelligence Match",
            "threat_intel",
            "confirmed_threat_intel",
            f"Confirmed malicious by: {names}",
            "critical",
            "Do not visit this URL. Block the domain/URL at your web proxy or DNS filter and report to your security team.",
            multiplier=1.0 if len(malicious_providers) == 1 else 1.35,
        )
    elif suspicious_providers:
        names = ", ".join(p.provider for p in suspicious_providers)
        _add_indicator(
            indicators,
            active_weights,
            "threat_intel_suspicious",
            "Suspicious Threat Intelligence Flag",
            "threat_intel",
            "confirmed_threat_intel",
            f"Flagged suspicious by: {names}",
            "high",
            "Treat with caution and verify the destination through an official channel before interacting.",
        )

    # 2. Lexical / URL Structure Indicators
    if lexical.uses_ip_address:
        _add_indicator(
            indicators,
            active_weights,
            "ip_address_host",
            "IP Address Used as Hostname",
            "lexical",
            "heuristic",
            "URL targets a raw IP address instead of a registered domain name.",
            "high",
            "Avoid entering credentials on raw IP URLs; legitimate services use registered domains.",
        )

    if lexical.has_at_symbol:
        _add_indicator(
            indicators,
            active_weights,
            "at_symbol_in_url",
            "Embedded '@' Symbol in URL",
            "lexical",
            "heuristic",
            "URL contains '@' before path/query, which can obscure the actual destination host.",
            "high",
            "Inspect the hostname to the right of '@' and do not trust the prefix.",
        )

    if lexical.has_punycode:
        _add_indicator(
            indicators,
            active_weights,
            "punycode_idn",
            "Punycode / Internationalized Domain",
            "lexical",
            "heuristic",
            "Hostname contains 'xn--' Punycode or non-ASCII characters (potential homograph attack).",
            "high",
            "Verify the exact Unicode rendering and domain ownership before trusting the link.",
        )

    if lexical.brand_impersonation_matches:
        _add_indicator(
            indicators,
            active_weights,
            "brand_impersonation",
            "Potential Brand Impersonation / Typosquatting",
            "lexical",
            "heuristic",
            "; ".join(lexical.brand_impersonation_matches[:3]),
            "high",
            "Navigate directly to the official brand domain via a bookmark rather than this link.",
        )

    if lexical.is_shortener:
        _add_indicator(
            indicators,
            active_weights,
            "url_shortener",
            "URL Shortening Service",
            "lexical",
            "heuristic",
            "Domain is a known URL shortener that masks the final destination.",
            "moderate",
            "Expand the shortened URL using a safe preview service before clicking.",
        )

    if lexical.is_ephemeral_tunnel:
        _add_indicator(
            indicators,
            active_weights,
            "ephemeral_tunnel_service",
            "Ephemeral Tunnel / Temporary Proxy Host",
            "lexical",
            "heuristic",
            "URL uses an ephemeral developer tunnel subdomain, which masks the true operator and inherits the parent domain's age and TLS certificate.",
            "high",
            "Do not enter credentials or sensitive data on temporary tunnel URLs (e.g., trycloudflare.com, ngrok) unless you directly initiated the tunnel.",
        )

    if lexical.suspicious_tld:
        _add_indicator(
            indicators,
            active_weights,
            "suspicious_tld",
            "Abuse-Prone Top-Level Domain",
            "lexical",
            "heuristic",
            f"TLD '.{lexical.suspicious_tld}' is frequently abused in phishing campaigns (weak signal alone).",
            "low",
            "Corroborate with domain age and brand verification; uncommon TLDs alone are not proof of phishing.",
        )

    if lexical.suspicious_keywords:
        kw_sample = ", ".join(lexical.suspicious_keywords[:5])
        _add_indicator(
            indicators,
            active_weights,
            "suspicious_keywords",
            "Credential / Urgency Keywords in URL",
            "lexical",
            "heuristic",
            f"Detected keywords: {kw_sample} (contextual signal only).",
            "low",
            "Verify whether the site legitimately requires authentication on this exact domain.",
        )

    if lexical.subdomain_count >= 3:
        _add_indicator(
            indicators,
            active_weights,
            "excessive_subdomains",
            "Excessive Subdomain Depth",
            "lexical",
            "heuristic",
            f"URL contains {lexical.subdomain_count} subdomain levels.",
            "low",
            "Check the rightmost registered domain rather than trusting subdomain prefixes.",
        )

    if lexical.hyphen_count >= 3:
        _add_indicator(
            indicators,
            active_weights,
            "excessive_hyphens",
            "Excessive Hyphens in Hostname",
            "lexical",
            "heuristic",
            f"Hostname contains {lexical.hyphen_count} hyphens.",
            "low",
            "Confirm the hyphenated domain matches the organization's official domain.",
        )

    if lexical.encoded_char_count >= 3:
        _add_indicator(
            indicators,
            active_weights,
            "url_encoding",
            "Multiple Percent-Encoded Characters",
            "lexical",
            "heuristic",
            f"URL contains {lexical.encoded_char_count} percent-encoded sequences.",
            "low",
            "Decode and inspect the URL path/query to ensure no obfuscation is occurring.",
        )

    if lexical.unusual_chars:
        _add_indicator(
            indicators,
            active_weights,
            "unusual_special_chars",
            "Unusual Characters or Non-Standard Port",
            "lexical",
            "heuristic",
            f"Detected: {', '.join(lexical.unusual_chars)}",
            "moderate",
            "Verify why non-standard ports or special characters are present.",
        )

    if lexical.url_length > 75:
        _add_indicator(
            indicators,
            active_weights,
            "long_url",
            "Unusually Long URL",
            "lexical",
            "heuristic",
            f"URL length is {lexical.url_length} characters (weak signal alone).",
            "low",
            "Long URLs are common in legitimate tracking links; evaluate alongside stronger indicators.",
        )

    # 3. Domain Intelligence Indicators (only when data is available; missing != malicious)
    if domain_intel.domain_age_days is not None:
        if domain_intel.domain_age_days < 30:
            _add_indicator(
                indicators,
                active_weights,
                "newly_registered_domain",
                "Newly Registered Domain (< 30 Days)",
                "domain",
                "heuristic",
                f"Domain age is {domain_intel.domain_age_days} day(s) (created {domain_intel.creation_date}).",
                "high",
                "Exercise high caution with newly registered domains requesting credentials or payments.",
            )
        elif domain_intel.domain_age_days < 180:
            _add_indicator(
                indicators,
                active_weights,
                "young_domain",
                "Recently Registered Domain (< 180 Days)",
                "domain",
                "heuristic",
                f"Domain age is {domain_intel.domain_age_days} day(s).",
                "moderate",
                "Verify the legitimacy of the organization behind this relatively young domain.",
            )

    if domain_intel.status != "blocked_ssrf" and not domain_intel.dns_resolved:
        _add_indicator(
            indicators,
            active_weights,
            "dns_resolution_failed",
            "DNS Resolution Failed",
            "domain",
            "heuristic",
            "Domain did not resolve to any public IPv4/IPv6 address.",
            "moderate",
            "The domain may be parked, taken down, or misconfigured.",
        )

    # 4. SSL/TLS Indicators
    if not ssl_tls.uses_https:
        _add_indicator(
            indicators,
            active_weights,
            "no_https",
            "Unencrypted HTTP Protocol",
            "ssl",
            "heuristic",
            "URL uses HTTP instead of HTTPS; traffic is not encrypted in transit.",
            "moderate",
            "Never enter passwords or sensitive information on an unencrypted HTTP page.",
        )
    elif ssl_tls.status in ("invalid", "expired"):
        _add_indicator(
            indicators,
            active_weights,
            "tls_invalid_or_expired",
            "Invalid or Expired TLS Certificate",
            "ssl",
            "heuristic",
            f"TLS certificate status is '{ssl_tls.status}'.",
            "high",
            "Do not bypass browser certificate warnings or submit data to this host.",
        )

    # Sort indicators by contribution descending
    indicators.sort(key=lambda x: x.contribution, reverse=True)

    raw_score = sum(ind.contribution for ind in indicators)
    risk_score = min(100, max(0, raw_score))
    risk_classification = classify_risk(risk_score)

    # Confidence calculation (0-100) based on data availability
    # Lexical: 35 pts (always available)
    # DNS: 20 pts
    # RDAP: 20 pts
    # TLS: 15 pts (if HTTPS and checked, or N/A for HTTP)
    # Threat Intel: 10 pts (at least one provider returned clean/malicious/suspicious)
    confidence = 35
    if domain_intel.dns_resolved:
        confidence += 20
    if domain_intel.status == "available":
        confidence += 20
    elif domain_intel.status == "partial":
        confidence += 8

    if not ssl_tls.uses_https or ssl_tls.status in ("valid", "invalid", "expired"):
        confidence += 15

    ti_checked = any(p.status in ("clean", "malicious", "suspicious") for p in threat_intel.providers)
    if ti_checked:
        confidence += 10

    confidence = min(100, max(0, confidence))
    if confidence >= 80:
        confidence_level = "High"
    elif confidence >= 55:
        confidence_level = "Moderate"
    else:
        confidence_level = "Low"

    # Build deduplicated recommendations
    recommendations: List[str] = []
    for ind in indicators:
        if ind.recommended_action not in recommendations:
            recommendations.append(ind.recommended_action)
    if not recommendations:
        recommendations.append(
            "No major phishing indicators were detected. Continue to verify the sender and domain context before entering sensitive data."
        )

    return risk_score, risk_classification, confidence, confidence_level, indicators, recommendations
