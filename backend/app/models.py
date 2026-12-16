"""Pydantic data models for PhishLens API requests and responses."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    """Request payload for scanning a URL."""

    url: str = Field(..., min_length=4, max_length=2048, description="HTTP or HTTPS URL to analyze")
    consent_external_ti: bool = Field(
        default=False,
        description="Explicit user consent to send redacted URL to external Threat Intelligence APIs when sensitive parameters are detected",
    )


class IndicatorResult(BaseModel):
    """Individual security indicator detected during analysis."""

    id: str
    name: str
    category: str  # lexical, domain, ssl, threat_intel
    signal_type: str  # heuristic | confirmed_threat_intel
    description: str
    observed_evidence: str
    severity: str  # low, moderate, high, critical
    weight_configured: int
    contribution: int
    recommended_action: str


class LexicalAnalysisResult(BaseModel):
    """Structured output from the URL lexical analyzer."""

    url_length: int
    subdomain_count: int
    uses_ip_address: bool
    has_at_symbol: bool
    has_punycode: bool
    is_shortener: bool
    is_ephemeral_tunnel: bool = False
    suspicious_tld: Optional[str] = None
    suspicious_keywords: List[str] = Field(default_factory=list)
    encoded_char_count: int
    hyphen_count: int
    unusual_chars: List[str] = Field(default_factory=list)
    brand_impersonation_matches: List[str] = Field(default_factory=list)
    sensitive_params_redacted: List[str] = Field(default_factory=list)


class DomainIntelResult(BaseModel):
    """Domain registration (RDAP) and DNS resolution intelligence."""

    status: str  # available, partial, unavailable, blocked_ssrf
    registered_domain: Optional[str] = None
    registrar: Optional[str] = None
    creation_date: Optional[str] = None
    expiration_date: Optional[str] = None
    domain_age_days: Optional[int] = None
    dns_resolved: bool = False
    resolved_ips: List[str] = Field(default_factory=list)
    nameservers: List[str] = Field(default_factory=list)
    mx_records: List[str] = Field(default_factory=list)
    rdap_source: Optional[str] = None
    notes: Optional[str] = None


class SSLTLSResult(BaseModel):
    """SSL/TLS certificate and encryption indicators."""

    uses_https: bool
    status: str  # valid, invalid, expired, not_applicable, unavailable, blocked_ssrf
    issuer: Optional[str] = None
    subject: Optional[str] = None
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    days_until_expiry: Optional[int] = None
    san_count: Optional[int] = None
    encryption_note: str


class ThreatIntelProviderResult(BaseModel):
    """Result from a single external threat intelligence provider."""

    provider: str
    configured: bool
    status: str  # clean, malicious, suspicious, unavailable, skipped, error
    details: str
    reference_url: Optional[str] = None


class ThreatIntelSummary(BaseModel):
    """Aggregated threat intelligence results across all providers."""

    providers: List[ThreatIntelProviderResult] = Field(default_factory=list)
    confirmed_malicious: bool = False
    suspicious_flagged: bool = False
    skipped_due_to_sensitive_params: bool = False


class MLPredictionResult(BaseModel):
    """Machine learning classification output (separate from rule-based score)."""

    available: bool
    model_name: Optional[str] = None
    prediction: Optional[str] = None  # phishing | legitimate
    phishing_probability: Optional[float] = None
    top_features: List[Dict[str, Any]] = Field(default_factory=list)
    limitation_note: str


class ScanResult(BaseModel):
    """Complete scan assessment returned by /api/scan and stored in SQLite."""

    scan_id: str
    submitted_url_redacted: str
    normalized_url_redacted: str
    normalized_domain: str
    scheme: str
    scan_timestamp: str

    risk_score: int = Field(..., ge=0, le=100)
    risk_classification: str  # Low Risk, Moderate Risk, High Risk, Critical Risk
    confidence_score: int = Field(..., ge=0, le=100)
    confidence_level: str  # Low, Moderate, High
    score_disclaimer: str

    indicators: List[IndicatorResult] = Field(default_factory=list)
    lexical: LexicalAnalysisResult
    domain_intel: DomainIntelResult
    ssl_tls: SSLTLSResult
    threat_intel: ThreatIntelSummary
    ml_prediction: MLPredictionResult
    recommendations: List[str] = Field(default_factory=list)


class ScanHistoryItem(BaseModel):
    """Compact scan summary for history table and dashboard recent scans."""

    scan_id: str
    submitted_url_redacted: str
    normalized_domain: str
    risk_score: int
    risk_classification: str
    confidence_score: int
    indicator_count: int
    confirmed_threat_intel: bool
    scan_timestamp: str


class WeightUpdateRequest(BaseModel):
    """Request to update configurable indicator weights."""

    weights: Dict[str, int]
