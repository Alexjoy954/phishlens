"""Application configuration and default risk scoring weights."""

from pathlib import Path
from typing import Dict, List
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    app_name: str = "PhishLens"
    app_env: str = "development"
    log_level: str = "INFO"

    database_path: str = str(BASE_DIR / "data" / "phishlens.db")
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    rate_limit_scan_per_min: int = 30
    rate_limit_read_per_min: int = 120

    dns_timeout_seconds: float = 3.0
    rdap_timeout_seconds: float = 5.0
    tls_timeout_seconds: float = 3.0
    threat_intel_timeout_seconds: float = 6.0

    # Optional Threat Intelligence API keys (never exposed to frontend)
    virustotal_api_key: str = ""
    google_safe_browsing_api_key: str = ""
    urlhaus_auth_key: str = ""
    phishtank_api_key: str = ""

    ml_model_path: str = str(BASE_DIR.parent / "ml" / "artifacts" / "model.joblib")
    ml_metrics_path: str = str(BASE_DIR.parent / "ml" / "artifacts" / "metrics.json")

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR.parent / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origins(self) -> List[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]


DEFAULT_INDICATOR_WEIGHTS: Dict[str, int] = {
    # Confirmed Threat Intelligence (high impact)
    "threat_intel_confirmed": 45,
    "threat_intel_suspicious": 20,
    # High-signal lexical & impersonation indicators
    "ip_address_host": 18,
    "at_symbol_in_url": 16,
    "punycode_idn": 15,
    "brand_impersonation": 20,
    "ephemeral_tunnel_service": 28,
    "url_shortener": 10,
    # Moderate-signal domain & SSL indicators
    "newly_registered_domain": 18,
    "young_domain": 10,
    "no_https": 12,
    "tls_invalid_or_expired": 16,
    "dns_resolution_failed": 12,
    # Weak / contextual lexical indicators (never definitive alone)
    "suspicious_tld": 8,
    "suspicious_keywords": 8,
    "excessive_subdomains": 7,
    "excessive_hyphens": 6,
    "url_encoding": 6,
    "unusual_special_chars": 6,
    "long_url": 5,
}

INDICATOR_DESCRIPTIONS: Dict[str, str] = {
    "threat_intel_confirmed": "Confirmed malicious/phishing match from external threat intelligence",
    "threat_intel_suspicious": "Suspicious verdict reported by external threat intelligence",
    "ip_address_host": "Raw IP address used instead of a registered domain name",
    "at_symbol_in_url": "Presence of '@' symbol which can obscure the true destination host",
    "punycode_idn": "Internationalized domain name (Punycode xn--) that may enable homograph attacks",
    "brand_impersonation": "Potential brand impersonation or typosquatting detected in domain/path",
    "ephemeral_tunnel_service": "Ephemeral developer tunnel or temporary proxy domain frequently abused to host transient phishing pages while inheriting a trusted parent domain's age and TLS",
    "url_shortener": "Known URL shortening service hiding the final destination",
    "newly_registered_domain": "Domain registered within the last 30 days",
    "young_domain": "Domain registered within the last 180 days",
    "no_https": "URL uses unencrypted HTTP rather than HTTPS",
    "tls_invalid_or_expired": "TLS certificate is expired, self-signed, or mismatched",
    "dns_resolution_failed": "Domain failed to resolve via DNS A/AAAA records",
    "suspicious_tld": "Top-level domain frequently abused in phishing campaigns (weak signal alone)",
    "suspicious_keywords": "Credential, banking, or urgency keywords present in URL (weak signal alone)",
    "excessive_subdomains": "Unusually deep subdomain hierarchy",
    "excessive_hyphens": "Multiple hyphens in domain name",
    "url_encoding": "Percent-encoded characters in URL structure",
    "unusual_special_chars": "Uncommon special characters or non-standard port in URL",
    "long_url": "URL exceeds typical length threshold (weak signal alone)",
}

settings = Settings()
