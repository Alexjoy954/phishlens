"""Lexical URL structure analyzer for phishing indicators."""

import ipaddress
import re
from typing import Dict, List, Optional, Tuple

from app.models import LexicalAnalysisResult
from app.security import ValidatedURL


URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "adf.ly",
    "bit.do",
    "mcaf.ee",
    "su.pr",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "rb.gy",
    "lnkd.in",
    "s.id",
    "v.gd",
}

EPHEMERAL_TUNNEL_DOMAINS = {
    "trycloudflare.com",
    "ngrok-free.app",
    "ngrok-free.dev",
    "ngrok.io",
    "ngrok.app",
    "serveo.net",
    "loca.lt",
    "localtunnel.me",
    "zrok.io",
    "pinggy.link",
    "bore.pub",
}

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "club",
    "work",
    "click",
    "link",
    "buzz",
    "live",
    "icu",
    "cam",
    "rest",
    "support",
    "zip",
    "mov",
    "cfd",
    "sbs",
}

SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "verify",
    "verification",
    "update",
    "secure",
    "security",
    "account",
    "banking",
    "confirm",
    "password",
    "credential",
    "wallet",
    "unlock",
    "suspended",
    "urgent",
    "billing",
    "invoice",
    "webscr",
    "cmd=",
    "recover",
]

# Brand name -> official registered domains
PROTECTED_BRANDS: Dict[str, Tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com", "azure.com"),
    "google": ("google.com", "gmail.com", "youtube.com", "accounts.google.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.in", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com", "meta.com"),
    "instagram": ("instagram.com",),
    "linkedin": ("linkedin.com",),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "bankofamerica": ("bankofamerica.com",),
    "citibank": ("citibank.com", "citi.com"),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "github": ("github.com",),
    "coinbase": ("coinbase.com",),
    "binance": ("binance.com",),
    "stripe": ("stripe.com",),
}

PERCENT_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")
UNUSUAL_CHAR_RE = re.compile(r"[~$^`|\\<>\"{}]")

# Common homoglyph / leet substitutions used in typosquatting
HOMOGLYPH_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
})


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


def _detect_brand_impersonation(vurl: ValidatedURL) -> List[str]:
    """
    Detect potential brand impersonation or typosquatting.
    Checks:
    1. Official brand keyword in subdomain or path while registered_domain is NOT an official domain.
    2. Typosquatting / homoglyph similarity to protected brand names in the SLD.
    """
    matches: List[str] = []
    reg_domain = vurl.registered_domain.lower()
    sld = reg_domain.split(".")[0] if "." in reg_domain else reg_domain
    sld_normalized = sld.translate(HOMOGLYPH_MAP)
    sub_and_path = f"{vurl.subdomain}.{vurl.path}".lower()

    for brand, official_domains in PROTECTED_BRANDS.items():
        if reg_domain in official_domains:
            continue

        # Check 1: Brand name in subdomain, SLD, or path on an unofficial domain
        if brand in sld or brand in sld_normalized:
            matches.append(f"Domain '{reg_domain}' embeds brand '{brand}'")
            continue
        if brand in sub_and_path:
            matches.append(f"Subdomain/path references '{brand}' on unofficial domain '{reg_domain}'")
            continue

        # Check 2: Close typosquatting (edit distance == 1 for brands >= 5 chars)
        if len(brand) >= 5:
            dist = _levenshtein(sld_normalized, brand)
            if dist == 1:
                matches.append(f"Domain '{sld}' closely resembles '{brand}' (typosquatting candidate)")

    return matches


def analyze_lexical(vurl: ValidatedURL) -> LexicalAnalysisResult:
    """Perform deterministic lexical analysis on a validated URL."""
    url_str = vurl.raw_url
    url_length = len(url_str)

    # Subdomain count (split non-empty subdomain labels)
    subdomain_labels = [lbl for lbl in vurl.subdomain.split(".") if lbl]
    subdomain_count = len(subdomain_labels)

    # IP address check
    uses_ip_address = False
    stripped_host = vurl.hostname.strip("[]")
    try:
        ipaddress.ip_address(stripped_host)
        uses_ip_address = True
    except ValueError:
        uses_ip_address = False

    # @ symbol check
    has_at_symbol = vurl.had_userinfo_at_symbol

    # Punycode / IDN check
    has_punycode = "xn--" in vurl.hostname or any(ord(ch) > 127 for ch in vurl.hostname)

    # URL shortener check
    is_shortener = vurl.registered_domain.lower() in URL_SHORTENERS

    # Ephemeral developer tunnel check (frequently abused to mask phishing origin & inherit parent domain age/TLS)
    is_ephemeral_tunnel = (
        vurl.registered_domain.lower() in EPHEMERAL_TUNNEL_DOMAINS
        and bool(vurl.subdomain)
    )

    # Suspicious TLD check
    tld_lower = vurl.tld.lower().lstrip(".")
    suspicious_tld: Optional[str] = tld_lower if tld_lower in SUSPICIOUS_TLDS else None

    # Suspicious keywords in full URL (excluding scheme)
    target_text = f"{vurl.hostname}{vurl.path}?{vurl.query}".lower()
    found_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in target_text]

    # Percent encoding count
    encoded_matches = PERCENT_ENCODING_RE.findall(url_str)
    encoded_char_count = len(encoded_matches)

    # Hyphens in hostname
    hyphen_count = vurl.hostname.count("-")

    # Unusual special characters or non-standard port
    unusual_chars = sorted(set(UNUSUAL_CHAR_RE.findall(url_str)))
    if vurl.port and vurl.port not in (80, 443):
        unusual_chars.append(f"port:{vurl.port}")
    if "//" in vurl.path.lstrip("/"):
        unusual_chars.append("double-slash-in-path")

    # Brand impersonation
    brand_matches = _detect_brand_impersonation(vurl)

    return LexicalAnalysisResult(
        url_length=url_length,
        subdomain_count=subdomain_count,
        uses_ip_address=uses_ip_address,
        has_at_symbol=has_at_symbol,
        has_punycode=has_punycode,
        is_shortener=is_shortener,
        is_ephemeral_tunnel=is_ephemeral_tunnel,
        suspicious_tld=suspicious_tld,
        suspicious_keywords=found_keywords,
        encoded_char_count=encoded_char_count,
        hyphen_count=hyphen_count,
        unusual_chars=unusual_chars,
        brand_impersonation_matches=brand_matches,
        sensitive_params_redacted=vurl.sensitive_params_found,
    )
