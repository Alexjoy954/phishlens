"""Shared deterministic URL feature extraction for ML training and inference."""

import ipaddress
import math
import re
from collections import Counter
from typing import Dict, List
from urllib.parse import urlparse

import tldextract


FEATURE_NAMES: List[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "subdomain_count",
    "dot_count",
    "hyphen_count",
    "underscore_count",
    "slash_count",
    "digit_count",
    "digit_ratio",
    "has_at_symbol",
    "uses_ip_address",
    "uses_https",
    "has_punycode",
    "percent_encoded_count",
    "suspicious_keyword_count",
    "hostname_entropy",
]

FEATURE_DESCRIPTIONS: Dict[str, str] = {
    "url_length": "Total character length of the URL",
    "hostname_length": "Character length of the hostname",
    "path_length": "Character length of the URL path",
    "query_length": "Character length of the query string",
    "subdomain_count": "Number of subdomain labels",
    "dot_count": "Total number of '.' characters in URL",
    "hyphen_count": "Number of '-' characters in hostname",
    "underscore_count": "Number of '_' characters in URL",
    "slash_count": "Number of '/' characters in URL",
    "digit_count": "Total numeric digits in URL",
    "digit_ratio": "Proportion of digits to total URL length",
    "has_at_symbol": "Presence of '@' symbol in URL (1=yes, 0=no)",
    "uses_ip_address": "Hostname is an IPv4/IPv6 literal (1=yes, 0=no)",
    "uses_https": "URL uses HTTPS scheme (1=yes, 0=no)",
    "has_punycode": "Hostname contains 'xn--' Punycode prefix (1=yes, 0=no)",
    "percent_encoded_count": "Count of %XX percent-encoded sequences",
    "suspicious_keyword_count": "Count of common phishing/credential keywords",
    "hostname_entropy": "Shannon entropy of the hostname string",
}

ML_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "confirm",
    "password",
    "wallet",
    "paypal",
    "billing",
    "suspended",
)

PERCENT_RE = re.compile(r"%[0-9a-fA-F]{2}")


def _shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_registered_domain(url: str) -> str:
    """Extract registered domain for domain-aware train/test splitting."""
    parsed = urlparse(url.strip())
    hostname = (parsed.hostname or "").lower()
    ext = tldextract.extract(hostname)
    return ext.registered_domain or hostname or "unknown"


def extract_url_features(url: str) -> List[float]:
    """Extract numeric feature vector in fixed FEATURE_NAMES order."""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    ext = tldextract.extract(hostname)
    sub_labels = [s for s in (ext.subdomain or "").split(".") if s]

    uses_ip = 0
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        uses_ip = 1
    except ValueError:
        uses_ip = 0

    url_len = len(cleaned)
    digit_count = sum(ch.isdigit() for ch in cleaned)
    lowered = cleaned.lower()
    kw_count = sum(1 for kw in ML_KEYWORDS if kw in lowered)

    return [
        float(url_len),
        float(len(hostname)),
        float(len(path)),
        float(len(query)),
        float(len(sub_labels)),
        float(cleaned.count(".")),
        float(hostname.count("-")),
        float(cleaned.count("_")),
        float(cleaned.count("/")),
        float(digit_count),
        float(digit_count / url_len) if url_len > 0 else 0.0,
        1.0 if "@" in cleaned.split("?")[0] else 0.0,
        float(uses_ip),
        1.0 if parsed.scheme.lower() == "https" else 0.0,
        1.0 if "xn--" in hostname else 0.0,
        float(len(PERCENT_RE.findall(cleaned))),
        float(kw_count),
        round(_shannon_entropy(hostname), 4),
    ]
